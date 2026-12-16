// File purpose: Claims delivery attempts durably before any external side effect.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"context"
	"database/sql"
	"time"
)

// Delivery describes a controller-owned outcome independently of agent receipts.
type Delivery struct {
	AgentID string `json:"agent_id"`
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
}

// RecoverDeliveries rejects hardware operations left unattempted by a previous controller.
func (store *Store) RecoverDeliveries(ctx context.Context) error {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `UPDATE event_targets SET delivery_status='rejected',delivery_reason='controller restarted before delivery' WHERE delivery_status='queued' AND (event_id,agent_id) IN (SELECT event_id,agent_id FROM pending_deliveries)`); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM pending_deliveries`); err != nil {
		return err
	}
	return tx.Commit()
}

// ClaimDelivery consumes the only retryable record and records uncertainty in
// the same transaction. Neither process death nor a failed write can reopen it.
func (store *Store) ClaimDelivery(ctx context.Context, tenant, eventID, agentID string, now time.Time) (bool, error) {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	result, err := tx.StmtContext(ctx, store.statements.claimDelivery).ExecContext(ctx, tenant, eventID, agentID, storeTimestamp(now))
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	if err != nil || count == 0 {
		return false, err
	}
	if _, err = tx.StmtContext(ctx, store.statements.removePending).ExecContext(ctx, eventID, agentID); err != nil {
		return false, err
	}
	if err = tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// RejectDelivery records an offline hardware action without leaving a retry.
func (store *Store) RejectDelivery(ctx context.Context, tenant, eventID, agentID string) error {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `UPDATE event_targets SET delivery_status='rejected',delivery_reason='agent offline' WHERE tenant_id=? AND event_id=? AND agent_id=? AND delivery_status='queued'`, tenant, eventID, agentID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM pending_deliveries WHERE event_id=? AND agent_id=? AND EXISTS(SELECT 1 FROM event_targets t WHERE t.event_id=pending_deliveries.event_id AND t.agent_id=pending_deliveries.agent_id AND t.delivery_status='rejected' AND t.tenant_id=?)`, eventID, agentID, tenant); err != nil {
		return err
	}
	return tx.Commit()
}

// ExpireDeliveries retains an explicit outcome after queued payloads expire.
func (store *Store) ExpireDeliveries(ctx context.Context, now time.Time) error {
	return store.expireDeliveries(ctx, now, "", "")
}

// EventAt refreshes expiration before returning the API's current event outcome.
func (store *Store) EventAt(ctx context.Context, tenant, eventID string, now time.Time) (EventState, error) {
	if err := store.expireDeliveries(ctx, now, tenant, eventID); err != nil {
		return EventState{}, err
	}
	return store.Event(ctx, tenant, eventID)
}

// expireDeliveries scopes expiry writes to one event, one tenant or the retention sweep.
func (store *Store) expireDeliveries(ctx context.Context, now time.Time, tenant, eventID string) error {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if eventID != "" {
		var id string
		if err := tx.QueryRowContext(ctx, `SELECT event_id FROM command_events WHERE tenant_id=? AND event_id=?`, tenant, eventID).Scan(&id); err != nil {
			return mapSQLError(err)
		}
	}
	stamp := storeTimestamp(now)
	// Drive the update from the outbox, not retained history. A reconnect storm
	// must not scan every historical target once per agent.
	const expired = ` FROM pending_deliveries p WHERE p.expires_at<=?
        AND (?='' OR p.event_id=?)
        AND (?='' OR EXISTS(SELECT 1 FROM command_events e
            WHERE e.event_id=p.event_id AND e.tenant_id=?))`
	args := []any{stamp, eventID, eventID, tenant, tenant}
	if _, err = tx.ExecContext(ctx, `UPDATE event_targets SET delivery_status='expired',delivery_reason='delivery expired'
        WHERE delivery_status='queued' AND (event_id,agent_id) IN (SELECT p.event_id,p.agent_id`+expired+`)`, args...); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM pending_deliveries WHERE (event_id,agent_id) IN (SELECT p.event_id,p.agent_id`+expired+`)`, args...); err != nil {
		return err
	}
	return tx.Commit()
}

// Deliveries returns stable, durable per-target outcomes for the event API.
func (store *Store) Deliveries(ctx context.Context, tenant, eventID string) ([]Delivery, error) {
	return readDeliveries(store.db.QueryContext(ctx, selectDeliveries, tenant, eventID))
}

const selectDeliveries = `SELECT agent_id,delivery_status,delivery_reason FROM event_targets WHERE tenant_id=? AND event_id=? ORDER BY agent_id`

func readDeliveries(rows *sql.Rows, err error) ([]Delivery, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]Delivery, 0)
	for rows.Next() {
		var item Delivery
		if err := rows.Scan(&item.AgentID, &item.Status, &item.Reason); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}
