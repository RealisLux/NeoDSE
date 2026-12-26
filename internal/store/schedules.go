// File purpose: Persists display schedules and their last executed occurrences.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/RealisLux/NeoDSE/internal/instruction"
)

// Schedule is the complete durable schedule record.
type Schedule struct {
	TenantID              string   `json:"-"`
	AgentID               string   `json:"-"`
	Days                  []string `json:"days"`
	PowerOn               string   `json:"power_on"`
	PowerOff              string   `json:"power_off"`
	Enabled               bool     `json:"enabled"`
	ReminderEnabled       bool     `json:"reminder_enabled"`
	LastOnOccurrence      string   `json:"last_on_occurrence,omitempty"`
	LastOffOccurrence     string   `json:"last_off_occurrence,omitempty"`
	LastWarningOccurrence string   `json:"-"`
	Version               string   `json:"version,omitempty"`
	LastPowerEvent        string   `json:"last_power_event,omitempty"`
	LastPowerStatus       string   `json:"last_power_status,omitempty"`
	LastPowerReason       string   `json:"last_power_reason,omitempty"`
}

const selectSchedules = `SELECT schedules.tenant_id,schedules.agent_id,days,power_on,power_off,enabled,reminder_enabled,
    COALESCE(last_on_occurrence,''),COALESCE(last_off_occurrence,''),COALESCE(last_warning_occurrence,''), version,
    COALESCE(last_power_event,''),COALESCE(delivery_status,''),COALESCE(delivery_reason,'')
    FROM schedules LEFT JOIN event_targets ON event_targets.event_id=schedules.last_power_event AND event_targets.agent_id=schedules.agent_id`

// Schedule returns nil if the display has no weekly schedule.
func (s *Store) Schedule(ctx context.Context, tenant, agentID string) (*Schedule, error) {
	job, err := scanSchedule(s.db.QueryRowContext(ctx, selectSchedules+` WHERE schedules.tenant_id=? AND schedules.agent_id=?`, tenant, agentID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return job, err
}

func scanSchedule(row rowScanner) (*Schedule, error) {
	var job Schedule
	var days string
	if err := row.Scan(&job.TenantID, &job.AgentID, &days, &job.PowerOn, &job.PowerOff, &job.Enabled, &job.ReminderEnabled,
		&job.LastOnOccurrence, &job.LastOffOccurrence, &job.LastWarningOccurrence, &job.Version,
		&job.LastPowerEvent, &job.LastPowerStatus, &job.LastPowerReason); err != nil {
		return nil, err
	}
	return &job, json.Unmarshal([]byte(days), &job.Days)
}

// EnabledSchedules returns all jobs considered by the scheduler.
func (s *Store) EnabledSchedules(ctx context.Context) ([]Schedule, error) {
	rows, err := s.db.QueryContext(ctx, selectSchedules+` WHERE enabled=1 ORDER BY schedules.agent_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var jobs []Schedule
	for rows.Next() {
		job, err := scanSchedule(rows)
		if err != nil {
			return nil, err
		}
		jobs = append(jobs, *job)
	}
	return jobs, rows.Err()
}

func upsertSchedule(ctx context.Context, db *sql.Tx, schedule Schedule) error {
	days, err := json.Marshal(schedule.Days)
	if err != nil {
		return err
	}
	result, err := db.ExecContext(ctx, `INSERT INTO schedules(tenant_id,agent_id,days,power_on,power_off,enabled,reminder_enabled) VALUES(?,?,?,?,?,?,?) ON CONFLICT(agent_id) DO UPDATE SET version=excluded.version, days=excluded.days,power_on=excluded.power_on,power_off=excluded.power_off,enabled=excluded.enabled,reminder_enabled=excluded.reminder_enabled WHERE tenant_id=excluded.tenant_id`,
		schedule.TenantID, schedule.AgentID, string(days), schedule.PowerOn, schedule.PowerOff, schedule.Enabled, schedule.ReminderEnabled)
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
	matchSchedule = ` WHERE tenant_id=? AND agent_id=? AND enabled=1 AND days=? AND power_on=? AND power_off=? AND reminder_enabled=?`
	updateOn      = `UPDATE schedules SET last_power_event=?1,last_on_occurrence=?` + matchSchedule + ` AND COALESCE(last_on_occurrence,'')<>?`
	updateOff     = `UPDATE schedules SET last_power_event=?1,last_off_occurrence=?` + matchSchedule + ` AND COALESCE(last_off_occurrence,'')<>?`
	updateWarning = `UPDATE schedules SET last_warning_occurrence=?2` + matchSchedule + ` AND COALESCE(last_warning_occurrence,'')<>?`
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
	result, err := tx.ExecContext(ctx, update, eventID, occurrence, job.TenantID, job.AgentID, string(days), job.PowerOn, job.PowerOff, job.ReminderEnabled, occurrence)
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
	records, err := queueCommands(ctx, tx, job.TenantID, eventID, "schedule", []string{job.AgentID}, command, now, expiresAt, nil)
	if err != nil {
		return PendingCommand{}, err
	}
	if err = tx.Commit(); err != nil {
		return PendingCommand{}, err
	}
	return records[0], nil
}
