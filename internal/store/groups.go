// File purpose: Persists tenant display groups and applies saved configuration on membership changes.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/instruction"
)

type Group struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Revision int64    `json:"revision"`
	Members  []string `json:"members"`
}

func (s *Store) Groups(ctx context.Context, tenant string) ([]Group, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,revision,(SELECT json_group_array(agent_id ORDER BY agent_id)
 FROM group_members WHERE tenant_id=g.tenant_id AND group_id=g.id)
 FROM display_groups g WHERE tenant_id=? ORDER BY name`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Group{}
	for rows.Next() {
		var g Group
		var raw string
		if err = rows.Scan(&g.ID, &g.Name, &g.Revision, &raw); err != nil {
			return nil, err
		}
		if err = json.Unmarshal([]byte(raw), &g.Members); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// Scope selects one group at a reviewed membership revision, or the entire tenant.
type Scope struct {
	GroupID  string
	Revision int64
}

func (q Scope) targets(ctx context.Context, tx *sql.Tx, tenant string) ([]string, error) {
	if q.GroupID == "" {
		return collectStrings(tx.QueryContext(ctx, "SELECT agent_id FROM agent_credentials WHERE tenant_id=? ORDER BY agent_id", tenant))
	}
	var rev int64
	if err := tx.QueryRowContext(ctx, "SELECT revision FROM display_groups WHERE tenant_id=? AND id=?", tenant, q.GroupID).Scan(&rev); err != nil {
		return nil, mapSQLError(err)
	}
	if rev != q.Revision {
		return nil, ErrConflict
	}
	return collectStrings(tx.QueryContext(ctx, "SELECT agent_id FROM group_members WHERE tenant_id=? AND group_id=? ORDER BY agent_id", tenant, q.GroupID))
}

func (s *Store) DeleteGroup(ctx context.Context, tenant string, q Scope) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = q.targets(ctx, tx, tenant); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM display_groups WHERE tenant_id=? AND id=?", tenant, q.GroupID); err != nil {
		return err
	}
	return tx.Commit()
}

// SaveGroup changes only actual joins and departures. An explicit source group
// is required to move an agent, so a stale inventory cannot steal a new member.
func (s *Store) SaveGroup(ctx context.Context, tenant string, g Group, from map[string]string, event string, now time.Time) (Group, []DesiredRecord, error) {
	g.Name = strings.TrimSpace(g.Name)
	if g.Name == "" || len(g.Name) > 128 || strings.IndexFunc(g.Name, unicode.IsControl) >= 0 || g.Members == nil {
		return Group{}, nil, ErrInvalidState
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Group{}, nil, err
	}
	defer tx.Rollback()
	var previous []string
	if g.ID == "" {
		g.ID = identity.RandomHex(16)
		_, err = tx.ExecContext(ctx, "INSERT INTO display_groups(tenant_id,id,name) VALUES(?,?,?)", tenant, g.ID, g.Name)
	} else {
		previous, err = (Scope{g.ID, g.Revision}).targets(ctx, tx, tenant)
		if err == nil {
			_, err = tx.ExecContext(ctx, "UPDATE display_groups SET name=?,revision=revision+1 WHERE tenant_id=? AND id=?", g.Name, tenant, g.ID)
		}
	}
	if err != nil {
		return Group{}, nil, mapSQLError(err)
	}
	seen := make(map[string]bool)
	var joins []string
	for _, id := range g.Members {
		if !identity.ValidAgentID(id) || seen[id] {
			return Group{}, nil, ErrInvalidState
		}
		seen[id] = true
		if _, found := slices.BinarySearch(previous, id); found {
			continue
		}
		var owner string
		if err = tx.QueryRowContext(ctx, `SELECT coalesce(m.group_id,'') FROM agent_credentials c LEFT JOIN group_members m USING(tenant_id,agent_id)
 WHERE c.tenant_id=? AND c.agent_id=?`, tenant, id).Scan(&owner); err != nil {
			return Group{}, nil, mapSQLError(err)
		}
		if owner != from[id] {
			return Group{}, nil, ErrConflict
		}
		if owner != "" {
			if _, err = tx.ExecContext(ctx, "DELETE FROM group_members WHERE tenant_id=? AND agent_id=?", tenant, id); err != nil {
				return Group{}, nil, err
			}
		}
		joins = append(joins, id)
	}
	for _, id := range previous {
		if !seen[id] {
			if _, err = tx.ExecContext(ctx, "DELETE FROM group_members WHERE tenant_id=? AND agent_id=?", tenant, id); err != nil {
				return Group{}, nil, err
			}
		}
	}
	records, err := joinGroup(ctx, tx, tenant, g.ID, joins, event, now)
	if err != nil {
		return Group{}, nil, err
	}
	if err = tx.QueryRowContext(ctx, "SELECT revision FROM display_groups WHERE tenant_id=? AND id=?", tenant, g.ID).Scan(&g.Revision); err != nil {
		return Group{}, nil, err
	}
	return g, records, tx.Commit()
}

func joinGroup(ctx context.Context, tx *sql.Tx, tenant, group string, agents []string, event string, now time.Time) ([]DesiredRecord, error) {
	if len(agents) == 0 {
		return nil, nil
	}
	var content, schedule sql.NullString
	if err := tx.QueryRowContext(ctx, "SELECT content,schedule FROM display_groups WHERE tenant_id=? AND id=?", tenant, group).Scan(&content, &schedule); err != nil {
		return nil, mapSQLError(err)
	}
	for _, id := range agents {
		if _, err := tx.ExecContext(ctx, "INSERT INTO group_members VALUES(?,?,?)", tenant, group, id); err != nil {
			return nil, mapSQLError(err)
		}
	}
	if schedule.Valid {
		var job *Schedule
		if err := json.Unmarshal([]byte(schedule.String), &job); err != nil {
			return nil, err
		}
		if err := applySchedules(ctx, tx, tenant, agents, job); err != nil {
			return nil, err
		}
	}
	if !content.Valid {
		return nil, nil
	}
	var c instruction.ContentState
	if err := json.Unmarshal([]byte(content.String), &c); err != nil {
		return nil, err
	}
	return updateDesired(ctx, tx, tenant, event, "group-join", agents, DesiredChange{Content: &c}, now)
}

func applySchedules(ctx context.Context, tx *sql.Tx, tenant string, agents []string, job *Schedule) error {
	for _, id := range agents {
		if job == nil {
			if _, err := tx.ExecContext(ctx, "DELETE FROM schedules WHERE tenant_id=? AND agent_id=?", tenant, id); err != nil {
				return err
			}
		} else {
			v := *job
			v.TenantID, v.AgentID = tenant, id
			if err := upsertSchedule(ctx, tx, v); err != nil {
				return err
			}
		}
	}
	return nil
}

const scopeWhere = " WHERE tenant_id=? AND (?='' OR id=?)"

func (s *Store) SetScopeSchedule(ctx context.Context, tenant string, q Scope, job *Schedule) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ids, err := q.targets(ctx, tx, tenant)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(job)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE display_groups SET schedule=?"+scopeWhere, string(raw), tenant, q.GroupID, q.GroupID); err != nil {
		return err
	}
	if err = applySchedules(ctx, tx, tenant, ids, job); err != nil {
		return err
	}
	return tx.Commit()
}

// PublishScope saves the default and the current recipients in the same transaction.
// Clock-only updates never recreate revoked proxy grants.
func (s *Store) PublishScope(ctx context.Context, tenant, event string, q Scope, change DesiredChange, now time.Time) ([]DesiredRecord, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	ids, err := q.targets(ctx, tx, tenant)
	if err != nil {
		return nil, err
	}
	if change.Content != nil {
		raw, e := json.Marshal(change.Content)
		if e != nil {
			return nil, e
		}
		if change.Content.Validate() != nil {
			return nil, ErrInvalidState
		}
		_, err = tx.ExecContext(ctx, "UPDATE display_groups SET content=?"+scopeWhere, string(raw), tenant, q.GroupID, q.GroupID)
	} else if change.StartAt != nil {
		var result sql.Result
		result, err = tx.ExecContext(ctx, `UPDATE display_groups SET content=json_set(content,'$.start_at',?)`+scopeWhere+` AND json_extract(content,'$.mode')='playlist'`, *change.StartAt, tenant, q.GroupID, q.GroupID)
		if err == nil && len(ids) == 0 {
			n, e := result.RowsAffected()
			if e != nil {
				return nil, e
			}
			if n == 0 {
				return nil, ErrConflict
			}
		}
	} else {
		return nil, ErrInvalidState
	}
	if err != nil {
		return nil, err
	}
	var records []DesiredRecord
	if len(ids) > 0 {
		records, err = updateDesired(ctx, tx, tenant, event, "http-api", ids, change, now)
		if err != nil {
			return nil, err
		}
	}
	return records, tx.Commit()
}

func (s *Store) ScopeCommand(ctx context.Context, tenant, event string, q Scope, command instruction.Command, now time.Time) ([]PendingCommand, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	ids, err := q.targets(ctx, tx, tenant)
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, ErrInvalidState
	}
	records, err := queueCommands(ctx, tx, tenant, event, "http-api", ids, command, now, now.Add(5*time.Minute))
	if err != nil {
		return nil, err
	}
	return records, tx.Commit()
}

// ScopeState exposes only one editable template and whether recipients differ.
type ScopeState struct {
	Content       *instruction.ContentState `json:"content"`
	Schedule      *Schedule                 `json:"schedule"`
	MixedContent  bool                      `json:"mixed_content"`
	MixedSchedule bool                      `json:"mixed_schedule"`
}

func (s *Store) ScopeState(ctx context.Context, tenant string, q Scope) (ScopeState, error) {
	var out ScopeState
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	ids, err := q.targets(ctx, tx, tenant)
	if err != nil {
		return out, err
	}
	rows, err := tx.QueryContext(ctx, "SELECT content,schedule FROM display_groups"+scopeWhere+" ORDER BY id", tenant, q.GroupID, q.GroupID)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	var firstContent, firstSchedule string
	compare := func(c *instruction.ContentState, j *Schedule, scheduleSet bool) error {
		if c != nil {
			// Stored pages omit overrides when every page inherits the interval.
			if !slices.ContainsFunc(c.Durations, func(v int) bool { return v != 0 }) {
				c.Durations = nil
			}
			raw, e := json.Marshal(c)
			if e != nil {
				return e
			}
			if firstContent == "" {
				firstContent = string(raw)
				out.Content = c
			} else if firstContent != string(raw) {
				out.MixedContent = true
			}
		}
		// SQL NULL means no default has been published. JSON null is a saved removal.
		if !scheduleSet {
			return nil
		}
		raw, e := json.Marshal(j)
		if e != nil {
			return e
		}
		if firstSchedule == "" {
			firstSchedule = string(raw)
			out.Schedule = j
		} else if firstSchedule != string(raw) {
			out.MixedSchedule = true
		}
		return nil
	}
	for rows.Next() {
		var c, j sql.NullString
		if err = rows.Scan(&c, &j); err != nil {
			return out, err
		}
		var content *instruction.ContentState
		var job *Schedule
		if c.Valid {
			if err = json.Unmarshal([]byte(c.String), &content); err != nil {
				return out, err
			}
		}
		if j.Valid {
			if err = json.Unmarshal([]byte(j.String), &job); err != nil {
				return out, err
			}
		}
		if err = compare(content, job, j.Valid); err != nil {
			return out, err
		}
	}
	if err = rows.Err(); err != nil {
		return out, err
	}
	// Only a published group default can be presented as a template when
	// members differ. Never pick an arbitrary member to overwrite the rest.
	defaultContent := q.GroupID != "" && firstContent != ""
	defaultSchedule := q.GroupID != "" && firstSchedule != ""
	for _, id := range ids {
		record, e := loadDesired(ctx, tx, tenant, id)
		if e != nil {
			return out, e
		}
		var job Schedule
		var days string
		e = tx.QueryRowContext(ctx, "SELECT days,power_on,power_off,enabled,reminder_enabled FROM schedules WHERE tenant_id=? AND agent_id=?", tenant, id).Scan(&days, &job.PowerOn, &job.PowerOff, &job.Enabled, &job.ReminderEnabled)
		var current *Schedule
		if e == nil {
			if err = json.Unmarshal([]byte(days), &job.Days); err != nil {
				return out, err
			}
			current = &job
		} else if !errors.Is(e, sql.ErrNoRows) {
			return out, e
		}
		if err = compare(&record.State.Content, current, true); err != nil {
			return out, err
		}
	}
	if out.MixedContent && !defaultContent {
		out.Content = nil
	}
	if out.MixedSchedule && !defaultSchedule {
		out.Schedule = nil
	}
	return out, tx.Commit()
}
