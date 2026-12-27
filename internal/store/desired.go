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

// DesiredState loads metadata, playlist, and policy from one committed snapshot.
func (store *Store) DesiredState(ctx context.Context, tenant, agentID string) (DesiredRecord, error) {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return DesiredRecord{}, mapSQLError(err)
	}
	defer tx.Rollback()
	record, err := loadDesired(ctx, tx, tenant, agentID)
	if err != nil {
		return DesiredRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return DesiredRecord{}, mapSQLError(err)
	}
	return record, nil
}

// UpdateDesiredStates records an event and applies one typed state change to every target atomically.
func (store *Store) UpdateDesiredStates(ctx context.Context, tenant, eventID, source string, targets []string, change DesiredChange, now time.Time) ([]DesiredRecord, error) {
	if len(targets) == 0 {
		return nil, errorsInvalid("desired-state update has no targets")
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if change.Version != "" {
		if len(targets) != 1 {
			return nil, ErrInvalidState
		}
		if err := checkVersion(ctx, tx, tenant, Scope{}, targets[0], change.Version, false); err != nil {
			return nil, err
		}
	}
	records, err := updateDesired(ctx, tx, tenant, eventID, source, targets, change, now)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return records, nil
}

func updateDesired(ctx context.Context, tx *sql.Tx, tenant, eventID, source string, targets []string, change DesiredChange, now time.Time) ([]DesiredRecord, error) {
	if err := insertEvent(ctx, tx, tenant, eventID, source, storeTimestamp(now)); err != nil {
		return nil, err
	}
	records := make([]DesiredRecord, 0, len(targets))
	for _, agentID := range targets {
		record, loadErr := loadDesired(ctx, tx, tenant, agentID)
		if loadErr != nil {
			return nil, loadErr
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
		if err := record.State.Validate(); err != nil {
			return nil, errorsInvalid(err.Error())
		}
		record.Revision++
		record.UpdatedAt = now.UTC()
		// The target records the revision it delivers so a later acceptance of
		// this or a newer revision can resolve it after reconnection.
		if _, err := tx.ExecContext(ctx, `INSERT INTO event_targets(tenant_id,event_id,agent_id,operation,desired_generation,desired_revision) VALUES(?,?,?,'desired_state',?,?)`,
			tenant, eventID, agentID, record.Generation, record.Revision); err != nil {
			return nil, err
		}
		if err := replaceDesired(ctx, tx, record, change.Content != nil); err != nil {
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

// loadDesired reads the complete state from the caller's transaction.
func loadDesired(ctx context.Context, tx *sql.Tx, tenant, agentID string) (DesiredRecord, error) {
	record := DesiredRecord{TenantID: tenant}
	var updated, overlays string
	err := tx.QueryRowContext(ctx, `SELECT agent_id,generation,revision,content_mode,interval_seconds,start_at,overlays,updated_at FROM desired_states WHERE agent_id=? AND EXISTS(SELECT 1 FROM agent_credentials c WHERE c.agent_id=desired_states.agent_id AND c.tenant_id=?)`, agentID, tenant).Scan(
		&record.AgentID, &record.Generation, &record.Revision, &record.State.Content.Mode,
		&record.State.Content.Interval, &record.State.Content.StartAt, &overlays, &updated,
	)
	if err != nil {
		return record, mapSQLError(err)
	}
	if err := json.Unmarshal([]byte(overlays), &record.State.Content.Overlays); err != nil {
		return record, fmt.Errorf("decode playlist overlays: %w", err)
	}
	record.UpdatedAt, err = time.Parse(time.RFC3339Nano, updated)
	if err != nil {
		return record, fmt.Errorf("decode desired-state timestamp: %w", err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT url,duration_seconds FROM desired_playlist_items WHERE agent_id=? ORDER BY position`, agentID)
	if err != nil {
		return record, err
	}
	defer rows.Close()
	var durations []int
	custom := false
	for rows.Next() {
		var url string
		var duration int
		if err := rows.Scan(&url, &duration); err != nil {
			return record, err
		}
		record.State.Content.URLs = append(record.State.Content.URLs, url)
		durations = append(durations, duration)
		custom = custom || duration != 0
	}
	if err := rows.Err(); err != nil {
		return record, err
	}
	if custom {
		record.State.Content.Durations = durations
	}
	record.State.Content.ProxyAllow, err = collectStrings(tx.QueryContext(ctx, `SELECT url FROM desired_proxy_items WHERE agent_id=? ORDER BY position`, agentID))
	if err != nil {
		return record, err
	}
	if err := record.State.Validate(); err != nil {
		return record, fmt.Errorf("stored desired state is invalid: %w", err)
	}
	return record, nil
}

// replaceDesired updates metadata and replaces content grants only for an explicit publication.
func replaceDesired(ctx context.Context, tx *sql.Tx, record DesiredRecord, replaceContent bool) error {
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
	if _, err := tx.ExecContext(ctx, `DELETE FROM desired_playlist_items WHERE agent_id=?`, record.AgentID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM desired_proxy_items WHERE agent_id=?`, record.AgentID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM proxy_policies WHERE agent_id=?`, record.AgentID); err != nil {
		return err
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
	targets, err := record.State.Content.ProxyTargets()
	if err != nil {
		return err
	}
	for _, target := range targets {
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
