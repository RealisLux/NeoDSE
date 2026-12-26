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
	_, err := store.db.ExecContext(ctx, `UPDATE event_targets SET delivery_status='rejected',delivery_reason='controller restarted before delivery'
		WHERE delivery_status='queued' AND expires_at IS NOT NULL`)
	return err
}

// ClaimDelivery records uncertainty before any network write. Neither process
// death nor a failed write can reopen the target.
func (store *Store) ClaimDelivery(ctx context.Context, tenant, eventID, agentID string, now time.Time) (bool, error) {
	result, err := store.statements.claimDelivery.ExecContext(ctx, tenant, eventID, agentID, storeTimestamp(now))
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count == 1, err
}

// RejectDelivery settles an unattempted transient command without a retry.
func (store *Store) RejectDelivery(ctx context.Context, tenant, eventID, agentID, reason string) error {
	_, err := store.db.ExecContext(ctx, `UPDATE event_targets SET delivery_status='rejected',delivery_reason=?
		WHERE tenant_id=? AND event_id=? AND agent_id=? AND delivery_status='queued' AND expires_at IS NOT NULL`, reason, tenant, eventID, agentID)
	return err
}

const expireDeliveries = `UPDATE event_targets SET delivery_status='expired',delivery_reason='delivery expired'
	WHERE delivery_status='queued' AND expires_at<=?`

// ExpireDeliveries settles transient work that expired before its first attempt.
func (store *Store) ExpireDeliveries(ctx context.Context, now time.Time) error {
	_, err := store.db.ExecContext(ctx, expireDeliveries, storeTimestamp(now))
	return err
}

const selectDeliveries = `SELECT agent_id,
    CASE WHEN expired THEN 'expired' ELSE delivery_status END,
    CASE WHEN expired THEN 'delivery expired' ELSE delivery_reason END
    FROM (SELECT agent_id,delivery_status,delivery_reason,delivery_status='queued' AND expires_at<=? AS expired
          FROM event_targets WHERE tenant_id=? AND event_id=?)
    ORDER BY agent_id`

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
