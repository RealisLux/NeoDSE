// File purpose: Persists tenant display groups and applies saved configuration on membership changes.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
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
	return queryList(ctx, s.db, func(row rowScanner) (Group, error) {
		var g Group
		var members []byte
		if err := row.Scan(&g.ID, &g.Name, &g.Revision, &members); err != nil {
			return g, err
		}
		err := json.Unmarshal(members, &g.Members)
		return g, err
	}, `SELECT id,name,revision,(SELECT json_group_array(agent_id ORDER BY agent_id)
 FROM group_members WHERE tenant_id=g.tenant_id AND group_id=g.id)
 FROM display_groups g WHERE tenant_id=? ORDER BY name`, tenant)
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
	if err := q.checkRevision(ctx, tx, tenant); err != nil {
		return nil, err
	}
	return collectStrings(tx.QueryContext(ctx, "SELECT agent_id FROM group_members WHERE tenant_id=? AND group_id=? ORDER BY agent_id", tenant, q.GroupID))
}

func (q Scope) checkRevision(ctx context.Context, tx *sql.Tx, tenant string) error {
	var rev int64
	if err := tx.QueryRowContext(ctx, "SELECT revision FROM display_groups WHERE tenant_id=? AND id=?", tenant, q.GroupID).Scan(&rev); err != nil {
		return mapSQLError(err)
	}
	if rev != q.Revision {
		return ErrConflict
	}
	return nil
}

func (s *Store) DeleteGroup(ctx context.Context, tenant string, q Scope) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := q.checkRevision(ctx, tx, tenant); err != nil {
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

// SetSchedule replaces or clears a display schedule or a whole scope with its defaults.
func (s *Store) SetSchedule(ctx context.Context, tenant string, q Scope, agent string, job *Schedule, version string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if version != "" {
		if err = checkVersion(ctx, tx, tenant, q, agent, version, true); err != nil {
			return err
		}
	}
	ids := []string{agent}
	if agent == "" {
		ids, err = q.targets(ctx, tx, tenant)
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
	}
	if err = applySchedules(ctx, tx, tenant, ids, job); err != nil {
		return err
	}
	return tx.Commit()
}

// PublishScope saves the default and the current recipients in the same transaction.
// Synchronization requests never recreate revoked proxy grants.
func (s *Store) PublishScope(ctx context.Context, tenant, event string, q Scope, change DesiredChange, now time.Time) ([]DesiredRecord, error) {
	return inTx(ctx, s.db, func(tx *sql.Tx) ([]DesiredRecord, error) {
		ids, err := q.targets(ctx, tx, tenant)
		if err != nil {
			return nil, err
		}
		if change.Version != "" {
			if err = checkVersion(ctx, tx, tenant, q, "", change.Version, false); err != nil {
				return nil, err
			}
		}
		if change.Content != nil {
			raw, e := json.Marshal(change.Content)
			if e != nil {
				return nil, e
			}
			_, err = tx.ExecContext(ctx, "UPDATE display_groups SET content=?"+scopeWhere, string(raw), tenant, q.GroupID, q.GroupID)
		} else if change.StartAt != nil {
			var result sql.Result
			result, err = tx.ExecContext(ctx, `UPDATE display_groups SET content=json_set(content,'$.start_at',?)`+
				scopeWhere+` AND json_extract(content,'$.mode')='playlist'`, *change.StartAt, tenant, q.GroupID, q.GroupID)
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
		return updateDesired(ctx, tx, tenant, event, "http-api", ids, change, now)
	})
}

func (s *Store) ScopeCommand(ctx context.Context, tenant, event string, q Scope, command instruction.Command, now time.Time, online func(string) bool) ([]PendingCommand, error) {
	return inTx(ctx, s.db, func(tx *sql.Tx) ([]PendingCommand, error) {
		ids, err := q.targets(ctx, tx, tenant)
		if err != nil {
			return nil, err
		}
		return queueCommands(ctx, tx, tenant, event, "http-api", ids, command, now, now.Add(5*time.Minute), online)
	})
}

// ScopeState exposes one editable template. Only group reads compare members
// against a specific published default.
type ScopeState struct {
	PlaylistCompliance map[string]string         `json:"playlist_compliance,omitzero"`
	ContentVersion     string                    `json:"content_version,omitempty"`
	ScheduleVersion    string                    `json:"schedule_version,omitempty"`
	Displays           int                       `json:"displays"`
	Defaults           int                       `json:"defaults"`
	Content            *instruction.ContentState `json:"content"`
	Schedule           *Schedule                 `json:"schedule"`
	MixedContent       bool                      `json:"mixed_content"`
	MixedSchedule      bool                      `json:"mixed_schedule"`
}

func (s *Store) ScopeState(ctx context.Context, tenant string, q Scope) (ScopeState, error) {
	return inTx(ctx, s.db, func(tx *sql.Tx) (ScopeState, error) {
		return readScope(ctx, tx, tenant, q)
	})
}

// checkVersion runs inside the writer's transaction. API clients may explicitly
// publish without a prior read. The dashboard always supplies its reviewed version.
func checkVersion(ctx context.Context, tx *sql.Tx, tenant string, q Scope, agent, want string, schedule bool) error {
	var actual string
	if agent == "" {
		state, err := readScope(ctx, tx, tenant, q)
		if err != nil {
			return err
		}
		actual = state.ContentVersion
		if schedule {
			actual = state.ScheduleVersion
		}
	} else {
		query := `SELECT generation||'-'||revision FROM desired_states JOIN agent_credentials USING(agent_id) WHERE tenant_id=? AND agent_id=?`
		if schedule {
			query = `SELECT coalesce(version,'none') FROM agent_credentials LEFT JOIN schedules USING(tenant_id,agent_id) WHERE tenant_id=? AND agent_id=?`
		}
		if err := tx.QueryRowContext(ctx, query, tenant, agent).Scan(&actual); err != nil {
			return mapSQLError(err)
		}
	}
	if actual != want {
		return ErrConflict
	}
	return nil
}

// Fetch defaults and members in two ordered statements. The version includes
// members even when the rendered template is mixed or the group is empty.
func readScope(ctx context.Context, tx *sql.Tx, tenant string, q Scope) (ScopeState, error) {
	var out ScopeState
	contentHash, scheduleHash := sha256.New(), sha256.New()
	ce, se := json.NewEncoder(contentHash), json.NewEncoder(scheduleHash)
	rows, err := tx.QueryContext(ctx, "SELECT id,revision,content,schedule FROM display_groups"+scopeWhere+" ORDER BY id", tenant, q.GroupID, q.GroupID)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	var firstContent, firstSchedule string
	var defaultContent bool
	compare := func(agent string, c *instruction.ContentState, j *Schedule, scheduleSet bool) error {
		if c != nil {
			raw, e := json.Marshal(c)
			if e != nil {
				return e
			}
			if agent != "" && out.PlaylistCompliance != nil {
				// Without a default, firstContent can be a member's template.
				switch {
				case !defaultContent:
					out.PlaylistCompliance[agent] = "no_default"
				case firstContent == string(raw):
					out.PlaylistCompliance[agent] = "compliant"
				default:
					out.PlaylistCompliance[agent] = "modified"
				}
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
		var id string
		var rev int64
		if err = rows.Scan(&id, &rev, &c, &j); err != nil {
			return out, err
		}
		if q.GroupID != "" && rev != q.Revision {
			return out, ErrConflict
		}
		out.Defaults++
		_ = ce.Encode([]any{id, rev, c})
		_ = se.Encode([]any{id, rev, j})
		var content *instruction.ContentState
		var job *Schedule
		if c.Valid {
			if err = json.Unmarshal([]byte(c.String), &content); err != nil {
				return out, err
			}
		}
		if content != nil {
			if err := normalizeContent(content); err != nil {
				return out, err
			}
		}
		if j.Valid {
			if err = json.Unmarshal([]byte(j.String), &job); err != nil {
				return out, err
			}
		}
		if err = compare("", content, job, j.Valid); err != nil {
			return out, err
		}
	}
	if err = rows.Err(); err != nil {
		return out, err
	}
	if q.GroupID != "" && out.Defaults == 0 {
		return out, ErrNotFound
	}
	// Only a published group default can be presented as a template when
	// members differ. Never pick an arbitrary member to overwrite the rest.
	if q.GroupID != "" {
		out.PlaylistCompliance = make(map[string]string)
		defaultContent = firstContent != ""
	}
	defaultSchedule := q.GroupID != "" && firstSchedule != ""
	members, err := tx.QueryContext(ctx, desiredColumns+`,
 s.version,s.days,coalesce(s.power_on,''),coalesce(s.power_off,''),coalesce(s.enabled,0),coalesce(s.reminder_enabled,0)`+desiredFrom+`
 LEFT JOIN schedules s USING(tenant_id,agent_id)
 LEFT JOIN group_members m USING(tenant_id,agent_id)
 WHERE c.tenant_id=? AND (?='' OR m.group_id=?) ORDER BY c.agent_id`, tenant, q.GroupID, q.GroupID)
	if err != nil {
		return out, err
	}
	defer members.Close()
	for members.Next() {
		var j Schedule
		var version, days sql.NullString
		r, err := scanDesired(members, tenant, &version, &days, &j.PowerOn, &j.PowerOff, &j.Enabled, &j.ReminderEnabled)
		if err != nil {
			return out, err
		}
		out.Displays++
		_ = ce.Encode([]any{r.AgentID, r.Generation, r.Revision})
		_ = se.Encode([]any{r.AgentID, r.Generation, version})
		var job *Schedule
		if days.Valid {
			if err = json.Unmarshal([]byte(days.String), &j.Days); err != nil {
				return out, err
			}
			job = &j
		}
		if err = compare(r.AgentID, &r.State.Content, job, true); err != nil {
			return out, err
		}
	}
	if err = members.Err(); err != nil {
		return out, err
	}
	out.ContentVersion = fmt.Sprintf("%x", contentHash.Sum(nil))
	out.ScheduleVersion = fmt.Sprintf("%x", scheduleHash.Sum(nil))
	if out.MixedContent && !defaultContent {
		out.Content = nil
	}
	if out.MixedSchedule && !defaultSchedule {
		out.Schedule = nil
	}
	return out, nil
}
