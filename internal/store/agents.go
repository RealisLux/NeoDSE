// File purpose: Persists provisioned agent credentials and the latest authenticated status reported by each agent.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"

	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/instruction"
	"github.com/RealisLux/NeoDSE/internal/protocol"
)

// AgentStatus is the durable status projection returned after controller restarts.
type AgentStatus struct {
	AgentID       string
	FriendlyName  string
	Protocol      int
	Hostname      string
	Version       string
	Status        string
	StartedAt     string
	UptimeSeconds uint64
	LastEventID   string
	CECEnabled    bool
	CECPower      string
	CECOutput     string
	CECCheckedAt  string
	ReportedAt    string
	LastSeen      time.Time
}

// RemoveAgent deletes an agent and all dependent operational records.
func (store *Store) RemoveAgent(ctx context.Context, tenant, agentID string) error {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	invitation := requireChanged(tx.ExecContext(ctx, "DELETE FROM enrollment_invitations WHERE agent_id=? AND tenant_id=?", agentID, tenant))
	if invitation != nil && !errors.Is(invitation, ErrNotFound) {
		return invitation
	}
	err = requireChanged(tx.ExecContext(ctx, "DELETE FROM agent_credentials WHERE agent_id=? AND tenant_id=?", agentID, tenant))
	if err != nil && !(errors.Is(err, ErrNotFound) && invitation == nil) {
		return err
	}
	return tx.Commit()
}

// AgentKey returns the SHA-256 fingerprint of the enrolled SubjectPublicKeyInfo.
func (store *Store) AgentKey(ctx context.Context, id string) (string, error) {
	key, _, err := store.AgentIdentity(ctx, id)
	return key, err
}

// AgentIdentity ties an authenticated transport session to the enrolled tenant.
func (store *Store) AgentIdentity(ctx context.Context, id string) (string, string, error) {
	var key, tenant string
	err := store.statements.agentKey.QueryRowContext(ctx, id).Scan(&key, &tenant)
	return key, tenant, mapSQLError(err)
}

// Invite binds redemption to the current enrollment, including its absence.
func (store *Store) Invite(ctx context.Context, tenant, id, token string, replace bool, expires time.Time) error {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var previous, owner string
	err = tx.QueryRowContext(ctx, "SELECT key_fingerprint,tenant_id FROM agent_credentials WHERE agent_id=?", id).Scan(&previous, &owner)
	if err == nil && owner != tenant {
		return ErrConflict
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM tenants WHERE id=?)`, tenant).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	if replace != (previous != "") {
		return ErrConflict
	}
	digest := sha256.Sum256([]byte(token))
	err = requireChanged(tx.ExecContext(ctx, `INSERT INTO enrollment_invitations(tenant_id,agent_id,digest,expires_at,previous_key) VALUES(?,?,?,?,?)
 ON CONFLICT(agent_id) DO UPDATE SET digest=excluded.digest,expires_at=excluded.expires_at,previous_key=excluded.previous_key WHERE tenant_id=excluded.tenant_id`, tenant, id, digest[:], expires.Unix(), previous))
	if errors.Is(err, ErrNotFound) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

// Redeem installs the key and consumes the invitation in one write transaction.
func (store *Store) Redeem(ctx context.Context, id, token, fingerprint string, now time.Time) error {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	digest := sha256.Sum256([]byte(token))
	var previous, tenant string
	err = tx.QueryRowContext(ctx, `DELETE FROM enrollment_invitations WHERE agent_id=? AND digest=? AND expires_at>? AND
 previous_key=COALESCE((SELECT key_fingerprint FROM agent_credentials WHERE agent_id=? AND tenant_id=enrollment_invitations.tenant_id),'') RETURNING previous_key,tenant_id`, id, digest[:], now.Unix(), id).Scan(&previous, &tenant)
	if err != nil {
		return mapSQLError(err)
	}
	if previous == fingerprint {
		return ErrConflict
	}
	stamp := storeTimestamp(now)
	if previous == "" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO agent_credentials(tenant_id,agent_id,key_fingerprint,created_at,updated_at) VALUES(?,?,?,?,?)`, tenant, id, fingerprint, stamp, stamp); err != nil {
			return mapSQLError(err)
		}
		state := instruction.DefaultState()
		_, err = tx.ExecContext(ctx, `INSERT INTO desired_states(agent_id,generation,revision,content_mode,interval_seconds,start_at,updated_at) VALUES(?,?,1,?,0,0,?)`,
			id, identity.RandomHex(16), state.Content.Mode, stamp)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE agent_credentials SET key_fingerprint=?,updated_at=? WHERE agent_id=? AND tenant_id=?`, fingerprint, stamp, id, tenant)
	}
	if err != nil {
		return mapSQLError(err)
	}
	return tx.Commit()
}

// AgentExists reports whether an identifier has an enrolled key.
func (store *Store) AgentExists(ctx context.Context, tenant, agentID string) (bool, error) {
	var exists bool
	err := store.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM agent_credentials WHERE agent_id=? AND tenant_id=?)`, agentID, tenant).Scan(&exists)
	return exists, mapSQLError(err)
}

// AgentIDs returns every provisioned agent in stable identifier order.
func (store *Store) AgentIDs(ctx context.Context, tenant string) ([]string, error) {
	return collectStrings(store.db.QueryContext(ctx, `SELECT agent_id FROM agent_credentials WHERE tenant_id=? ORDER BY agent_id`, tenant))
}

const selectAgentStatus = `SELECT c.agent_id,COALESCE(st.friendly_name,''),COALESCE(st.protocol,?),
	COALESCE(st.hostname,''),COALESCE(st.version,''),COALESCE(st.started_at,''),COALESCE(st.uptime_seconds,0),
	COALESCE(st.last_event_id,''),COALESCE(st.cec_enabled,0),COALESCE(st.cec_power_status,'unknown'),
	COALESCE(st.cec_output,''),COALESCE(st.cec_checked_at,''),COALESCE(st.reported_at,''),st.last_seen
	FROM agent_credentials c LEFT JOIN agent_status st ON st.agent_id=c.agent_id`

// AgentStatus returns the durable offline projection for one provisioned agent.
func (store *Store) AgentStatus(ctx context.Context, tenant, id string) (AgentStatus, error) {
	row := store.db.QueryRowContext(ctx, selectAgentStatus+` WHERE c.agent_id=? AND c.tenant_id=?`, protocol.Version, id, tenant)
	record, err := scanAgentStatus(row)
	return record, mapSQLError(err)
}

// AgentStatuses returns every provisioned agent with an offline durable projection.
func (store *Store) AgentStatuses(ctx context.Context, tenant string) ([]AgentStatus, error) {
	rows, err := store.db.QueryContext(ctx, selectAgentStatus+` WHERE c.tenant_id=? ORDER BY c.agent_id`, protocol.Version, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []AgentStatus
	for rows.Next() {
		record, err := scanAgentStatus(rows)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func scanAgentStatus(row rowScanner) (AgentStatus, error) {
	var record AgentStatus
	var lastSeen sql.NullString
	err := row.Scan(&record.AgentID, &record.FriendlyName, &record.Protocol, &record.Hostname, &record.Version, &record.StartedAt, &record.UptimeSeconds, &record.LastEventID, &record.CECEnabled, &record.CECPower, &record.CECOutput, &record.CECCheckedAt, &record.ReportedAt, &lastSeen)
	if err != nil {
		return AgentStatus{}, err
	}
	record.Status = "offline"
	if lastSeen.Valid {
		record.LastSeen, err = time.Parse(time.RFC3339Nano, lastSeen.String)
	}
	return record, err
}

// SaveStatus replaces the latest authenticated status for one provisioned agent.
func (store *Store) SaveStatus(ctx context.Context, tenant string, status protocol.Status, seenAt time.Time) error {
	err := requireChanged(store.statements.saveStatus.ExecContext(ctx,
		status.AgentID, status.FriendlyName, status.Protocol, status.Hostname, status.Version, status.Status, status.StartedAt, status.UptimeSeconds, status.LastEventID, status.CECEnabled, status.CECPower, status.CECOutput, status.CECCheckedAt, status.Timestamp, storeTimestamp(seenAt), status.AgentID, tenant))
	return err
}

// CECStatus returns the latest CEC configuration and power probe reported by an agent.
func (store *Store) CECStatus(ctx context.Context, tenant, agentID string) (AgentStatus, error) {
	var record AgentStatus
	err := store.db.QueryRowContext(ctx, `SELECT agent_id,cec_enabled,cec_power_status,cec_output,cec_checked_at FROM agent_status WHERE agent_id=? AND EXISTS(SELECT 1 FROM agent_credentials c WHERE c.agent_id=agent_status.agent_id AND c.tenant_id=?)`, agentID, tenant).Scan(&record.AgentID, &record.CECEnabled, &record.CECPower, &record.CECOutput, &record.CECCheckedAt)
	return record, mapSQLError(err)
}
