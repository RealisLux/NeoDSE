// File purpose: Persists display schedules and their last executed occurrences.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/RealisLux/NeoDSE/internal/instruction"
)

// Schedule is the complete durable schedule record.
type Schedule struct {
	TenantID              string   `json:"-"`
	ID                    string   `json:"-"`
	AgentID               string   `json:"-"`
	Days                  []string `json:"days"`
	PowerOn               string   `json:"power_on"`
	PowerOff              string   `json:"power_off"`
	Enabled               bool     `json:"enabled"`
	ReminderEnabled       bool     `json:"reminder_enabled"`
	LastOnOccurrence      string   `json:"last_on_occurrence,omitempty"`
	LastOffOccurrence     string   `json:"last_off_occurrence,omitempty"`
	LastWarningOccurrence string   `json:"-"`
}

const selectSchedules = `SELECT tenant_id,id,agent_id,days,power_on,power_off,enabled,reminder_enabled,
	COALESCE(last_on_occurrence,''),COALESCE(last_off_occurrence,''),COALESCE(last_warning_occurrence,'') FROM schedules`

// Schedules returns an agent's single optional schedule in stable identifier order.
func (store *Store) Schedules(ctx context.Context, tenant, agentID string) ([]Schedule, error) {
	return store.querySchedules(ctx, selectSchedules+` WHERE tenant_id=? AND agent_id=? ORDER BY id`, tenant, agentID)
}

// EnabledSchedules returns all jobs considered by the scheduler.
func (store *Store) EnabledSchedules(ctx context.Context) ([]Schedule, error) {
	return store.querySchedules(ctx, selectSchedules+` WHERE enabled=1 ORDER BY id`)
}

// UpsertSchedule creates or replaces the schedule identified by its agent ID.
func (store *Store) UpsertSchedule(ctx context.Context, schedule Schedule) error {
	return upsertSchedule(ctx, store.db, schedule)
}

type scheduleWriter interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func upsertSchedule(ctx context.Context, db scheduleWriter, schedule Schedule) error {
	days, err := json.Marshal(schedule.Days)
	if err != nil {
		return err
	}
	result, err := db.ExecContext(ctx, `INSERT INTO schedules(tenant_id,id,agent_id,days,power_on,power_off,enabled,reminder_enabled) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(agent_id) DO UPDATE SET days=excluded.days,power_on=excluded.power_on,power_off=excluded.power_off,enabled=excluded.enabled,reminder_enabled=excluded.reminder_enabled WHERE tenant_id=excluded.tenant_id`,
		schedule.TenantID, schedule.AgentID, schedule.AgentID, string(days), schedule.PowerOn, schedule.PowerOff, schedule.Enabled, schedule.ReminderEnabled)
	return requireChanged(result, err)
}

// DeleteSchedule removes one agent-owned schedule.
func (store *Store) DeleteSchedule(ctx context.Context, tenant, agentID, id string) error {
	result, err := store.db.ExecContext(ctx, `DELETE FROM schedules WHERE tenant_id=? AND id=? AND agent_id=?`, tenant, id, agentID)
	return requireChanged(result, err)
}

// ApplyScheduledWarning atomically checkpoints and queues one expiring banner.
func (store *Store) ApplyScheduledWarning(ctx context.Context, job Schedule, occurrence, eventID string, command instruction.Command, now, expiresAt time.Time) (PendingCommand, error) {
	if eventID == "" || len(eventID) > 128 || !expiresAt.After(now) {
		return PendingCommand{}, errorsInvalid("scheduled warning metadata is incomplete")
	}
	if command.Type() != instruction.CommandBanner || command.Validate() != nil {
		return PendingCommand{}, errorsInvalid("scheduled warning command is invalid")
	}
	return store.applyOccurrence(ctx, job, updateWarning, occurrence, eventID, command, now, expiresAt)
}

// ApplyScheduledDisplay queues an expiring HDMI-CEC command with its occurrence checkpoint.
func (store *Store) ApplyScheduledDisplay(ctx context.Context, job Schedule, kind, occurrence, eventID string, display instruction.DisplayOperation, now time.Time) (PendingCommand, error) {
	if !display.Valid() {
		return PendingCommand{}, errorsInvalid("scheduled display mode is invalid")
	}
	var update string
	switch kind {
	case "on":
		update = updateOn
	case "off":
		update = updateOff
	default:
		return PendingCommand{}, errorsInvalid("schedule occurrence kind is invalid")
	}
	command := instruction.NewCommand(instruction.DisplayCommand{Operation: display})
	// Bound an unclaimed record. Dispatch rejects offline power operations immediately.
	return store.applyOccurrence(ctx, job, update, occurrence, eventID, command, now, now.Add(5*time.Minute))
}

// Check the selected schedule still matches while recording its checkpoint.
const (
	matchSchedule = ` WHERE tenant_id=? AND id=? AND agent_id=? AND enabled=1 AND days=? AND power_on=? AND power_off=? AND reminder_enabled=?`
	updateOn      = `UPDATE schedules SET last_on_occurrence=?` + matchSchedule + ` AND COALESCE(last_on_occurrence,'')<>?`
	updateOff     = `UPDATE schedules SET last_off_occurrence=?` + matchSchedule + ` AND COALESCE(last_off_occurrence,'')<>?`
	updateWarning = `UPDATE schedules SET last_warning_occurrence=?` + matchSchedule + ` AND COALESCE(last_warning_occurrence,'')<>?`
)

func (store *Store) applyOccurrence(ctx context.Context, job Schedule, update, occurrence, eventID string, command instruction.Command, now, expiresAt time.Time) (PendingCommand, error) {
	days, err := json.Marshal(job.Days)
	if err != nil {
		return PendingCommand{}, err
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return PendingCommand{}, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, update, occurrence, job.TenantID, job.ID, job.AgentID, string(days), job.PowerOn, job.PowerOff, job.ReminderEnabled, occurrence)
	if err != nil {
		return PendingCommand{}, err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return PendingCommand{}, err
	}
	if count == 0 {
		return PendingCommand{}, ErrConflict
	}
	records, err := queueCommands(ctx, tx, job.TenantID, eventID, "schedule:"+job.ID, []string{job.AgentID}, command, now, expiresAt)
	if err != nil {
		return PendingCommand{}, err
	}
	if err = tx.Commit(); err != nil {
		return PendingCommand{}, err
	}
	return records[0], nil
}

// querySchedules decodes normalized schedule rows from a fixed query.
func (store *Store) querySchedules(ctx context.Context, query string, arguments ...any) ([]Schedule, error) {
	rows, err := store.db.QueryContext(ctx, query, arguments...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	schedules := make([]Schedule, 0)
	for rows.Next() {
		var schedule Schedule
		var days string
		if err := rows.Scan(&schedule.TenantID, &schedule.ID, &schedule.AgentID, &days, &schedule.PowerOn, &schedule.PowerOff, &schedule.Enabled, &schedule.ReminderEnabled, &schedule.LastOnOccurrence, &schedule.LastOffOccurrence, &schedule.LastWarningOccurrence); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(days), &schedule.Days); err != nil {
			return nil, err
		}
		schedules = append(schedules, schedule)
	}
	return schedules, rows.Err()
}
