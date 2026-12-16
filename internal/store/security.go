// File purpose: Persists proxy authorization and performs bounded event cleanup.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"context"
	"time"
)

// Retention defines the event cleanup period.
type Retention struct {
	Events time.Duration
}

const retentionBatchSize = 32

// ProxyAllowed reports whether an exact canonical target is currently authorized.
func (store *Store) ProxyAllowed(ctx context.Context, tenant, agentID, target string) (bool, error) {
	var allowed bool
	err := store.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM proxy_policies WHERE agent_id=? AND target=? AND EXISTS(SELECT 1 FROM agent_credentials c WHERE c.agent_id=proxy_policies.agent_id AND c.tenant_id=?))`, agentID, target, tenant).Scan(&allowed)
	return allowed, mapSQLError(err)
}

// RevokeProxyPolicy removes every remote destination authorized for an agent.
func (store *Store) RevokeProxyPolicy(ctx context.Context, tenant, agentID string) (bool, error) {
	result, err := store.db.ExecContext(ctx, `DELETE FROM proxy_policies WHERE agent_id=? AND EXISTS(SELECT 1 FROM agent_credentials c WHERE c.agent_id=proxy_policies.agent_id AND c.tenant_id=?)`, agentID, tenant)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count > 0, err
}

// Cleanup releases the connection between small retention batches so live
// operations can progress even when a stopped controller accumulated history.
func (store *Store) Cleanup(ctx context.Context, now time.Time, retention Retention) error {
	if retention.Events <= 0 {
		return errorsInvalid("retention durations must be positive")
	}
	if _, err := store.db.ExecContext(ctx, `DELETE FROM pending_pairings WHERE expires_at<=?`, now.Unix()); err != nil {
		return err
	}
	cutoff := storeTimestamp(now.Add(-retention.Events))
	for {
		result, err := store.db.ExecContext(ctx, `DELETE FROM command_events WHERE event_id IN (SELECT event_id FROM command_events WHERE created_at<? ORDER BY created_at,event_id LIMIT ?)`, cutoff, retentionBatchSize)
		if err != nil {
			return err
		}
		removed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if removed < retentionBatchSize {
			return store.ExpireDeliveries(ctx, now)
		}
	}
}
