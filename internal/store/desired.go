// File purpose: Loads and atomically updates complete controller-owned display state and its proxy policy.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/RealisLux/NeoDSE/internal/instruction"
)

// DesiredRecord combines durable state with reconciliation metadata.
type DesiredRecord struct {
	TenantID     string
	AgentID      string
	Generation   string
	Revision     uint64
	State        instruction.DesiredState
	UpdatedAt    time.Time
	PlaybackOnly bool // Delivery hint for an immediately preceding revision on the same renderer.
}

// DesiredChange describes the portion of a complete state changed by one typed route.
type DesiredChange struct {
	Version string // Optional reviewed version. Checked inside the write transaction.
	Content *instruction.ContentState
	StartAt *int64
}

// The same ordered projection serves a single display and a whole scope.
// A single SELECT also keeps standalone reads within one SQLite snapshot.
const desiredColumns = `SELECT c.agent_id,d.generation,d.revision,d.updated_at,d.content_mode,d.interval_seconds,d.start_at,d.overlays,
 (SELECT json_group_array(url ORDER BY position) FROM desired_playlist_items WHERE agent_id=c.agent_id),
 (SELECT json_group_array(duration_seconds ORDER BY position) FROM desired_playlist_items WHERE agent_id=c.agent_id),
 (SELECT json_group_array(url ORDER BY position) FROM desired_proxy_items WHERE agent_id=c.agent_id)`

const desiredFrom = ` FROM agent_credentials c JOIN desired_states d USING(agent_id)`
const desiredByID = desiredColumns + desiredFrom + ` WHERE c.tenant_id=? AND c.agent_id=?`

func (store *Store) DesiredState(ctx context.Context, tenant, agentID string) (DesiredRecord, error) {
	return scanDesired(store.db.QueryRowContext(ctx, desiredByID, tenant, agentID), tenant)
}

func scanDesired(row rowScanner, tenant string, extra ...any) (DesiredRecord, error) {
	record := DesiredRecord{TenantID: tenant}
	c := &record.State.Content
	var updated string
	var overlays, urls, durations, origins []byte
	fields := []any{&record.AgentID, &record.Generation, &record.Revision, &updated,
		&c.Mode, &c.Interval, &c.StartAt, &overlays, &urls, &durations, &origins}
	if err := row.Scan(append(fields, extra...)...); err != nil {
		return DesiredRecord{}, mapSQLError(err)
	}
	if json.Unmarshal(overlays, &c.Overlays) != nil || json.Unmarshal(urls, &c.URLs) != nil ||
		json.Unmarshal(durations, &c.Durations) != nil || json.Unmarshal(origins, &c.ProxyAllow) != nil {
		return DesiredRecord{}, ErrInvalidState
	}
	if err := normalizeContent(c); err != nil {
		return DesiredRecord{}, err
	}
	stamp, err := time.Parse(time.RFC3339Nano, updated)
	if err != nil {
		return DesiredRecord{}, fmt.Errorf("decode desired-state timestamp: %w", err)
	}
	record.UpdatedAt = stamp
	return record, nil
}

// All-zero page durations mean every page inherits the playlist interval.
func normalizeContent(c *instruction.ContentState) error {
	if !slices.ContainsFunc(c.Durations, func(v int) bool { return v != 0 }) {
		c.Durations = nil
	}
	if err := c.Validate(); err != nil {
		return errorsInvalid(err.Error())
	}
	return nil
}

// UpdateDesiredStates records an event and applies one typed state change to every target atomically.
func (store *Store) UpdateDesiredStates(ctx context.Context, tenant, eventID, source string, targets []string, change DesiredChange, now time.Time) ([]DesiredRecord, error) {
	if len(targets) == 0 {
		return nil, errorsInvalid("desired-state update has no targets")
	}
	return inTx(ctx, store.db, func(tx *sql.Tx) ([]DesiredRecord, error) {
		if change.Version != "" {
			if len(targets) != 1 {
				return nil, ErrInvalidState
			}
			if err := checkVersion(ctx, tx, tenant, Scope{}, targets[0], change.Version, false); err != nil {
				return nil, err
			}
		}
		return updateDesired(ctx, tx, tenant, eventID, source, targets, change, now)
	})
}

func updateDesired(ctx context.Context, tx *sql.Tx, tenant, eventID, source string, targets []string, change DesiredChange, now time.Time) ([]DesiredRecord, error) {
	// A publication has one set of grants, even when it targets the whole fleet.
	var grants []string
	if change.Content != nil {
		var err error
		grants, err = change.Content.ProxyTargets()
		if err != nil {
			return nil, errorsInvalid(err.Error())
		}
	}
	if change.StartAt != nil && (*change.StartAt < 0 || *change.StartAt > instruction.MaxPlaylistStartAt) {
		return nil, ErrInvalidState
	}
	if len(targets) == 0 {
		return nil, nil // Only the group defaults changed.
	}
	if err := insertEvent(ctx, tx, tenant, eventID, source, storeTimestamp(now)); err != nil {
		return nil, err
	}
	records := make([]DesiredRecord, 0, len(targets))
	for _, agentID := range targets {
		record, err := scanDesired(tx.QueryRowContext(ctx, desiredByID, tenant, agentID), tenant)
		if err != nil {
			return nil, err
		}
		if change.Content != nil {
			record.PlaybackOnly = onlyOverlayChanged(record.State.Content, *change.Content)
			record.State.Content = *change.Content
		} else if change.StartAt != nil {
			record.PlaybackOnly = true
		}
		if change.StartAt != nil {
			if record.State.Content.Mode != instruction.ContentPlaylist {
				return nil, ErrConflict
			}
			record.State.Content.StartAt = *change.StartAt
		}
		record.Revision++
		record.UpdatedAt = now.UTC()
		if err := insertDesiredTarget(ctx, tx, eventID, record); err != nil {
			return nil, err
		}
		if err := replaceDesired(ctx, tx, record, change.Content != nil, grants); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

// A publication with new overlays may also set a new start time. Preserve
// the documents only when page order, durations and permissions still match.
func onlyOverlayChanged(old, next instruction.ContentState) bool {
	a, b := old.Overlays.Clock, next.Overlays.Clock
	if a == b || (a != nil && b != nil && *a == *b) {
		return false
	}
	return old.Mode == instruction.ContentPlaylist && next.Mode == old.Mode &&
		old.Interval == next.Interval && slices.Equal(old.URLs, next.URLs) &&
		slices.Equal(old.Durations, next.Durations) && slices.Equal(old.ProxyAllow, next.ProxyAllow)
}

// Bind the target to its revision so a later reconciliation can resolve it.
func insertDesiredTarget(ctx context.Context, tx *sql.Tx, eventID string, r DesiredRecord) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO event_targets(tenant_id,event_id,agent_id,operation,desired_generation,desired_revision) VALUES(?,?,?,'desired_state',?,?)`,
		r.TenantID, eventID, r.AgentID, r.Generation, r.Revision)
	return err
}

func replaceDesired(ctx context.Context, tx *sql.Tx, record DesiredRecord, replaceContent bool, grants []string) error {
	overlays, err := json.Marshal(record.State.Content.Overlays)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE desired_states SET revision=?,content_mode=?,interval_seconds=?,start_at=?,overlays=?,updated_at=? WHERE agent_id=?`,
		record.Revision, record.State.Content.Mode, record.State.Content.Interval, record.State.Content.StartAt,
		string(overlays), storeTimestamp(record.UpdatedAt), record.AgentID)
	if err != nil {
		return err
	}
	// Synchronizing playback must not restore permissions revoked independently
	// of the saved playlist, or rewrite content that has not changed.
	if !replaceContent {
		return nil
	}
	for _, query := range []string{
		"DELETE FROM desired_playlist_items WHERE agent_id=?",
		"DELETE FROM desired_proxy_items WHERE agent_id=?",
		"DELETE FROM proxy_policies WHERE agent_id=?",
	} {
		if _, err := tx.ExecContext(ctx, query, record.AgentID); err != nil {
			return err
		}
	}
	for position, value := range record.State.Content.URLs {
		duration := 0
		if len(record.State.Content.Durations) > 0 {
			duration = record.State.Content.Durations[position]
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO desired_playlist_items(agent_id,position,url,duration_seconds) VALUES(?,?,?,?)`, record.AgentID, position, value, duration); err != nil {
			return err
		}
	}
	for position, value := range record.State.Content.ProxyAllow {
		if _, err := tx.ExecContext(ctx, `INSERT INTO desired_proxy_items(agent_id,position,url) VALUES(?,?,?)`, record.AgentID, position, value); err != nil {
			return err
		}
	}
	for _, target := range grants {
		if _, err := tx.ExecContext(ctx, `INSERT INTO proxy_policies(agent_id,target) VALUES(?,?)`, record.AgentID, target); err != nil {
			return err
		}
	}
	return nil
}

// errorsInvalid returns a stable invalid-state error without exposing SQL details.
func errorsInvalid(message string) error {
	return fmt.Errorf("%w: %s", ErrInvalidState, message)
}
