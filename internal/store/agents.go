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

// PutAgent records an enrolled public-key fingerprint and initializes desired state.
func (store *Store) PutAgent(ctx context.Context, agentID, fingerprint string, replace bool, now time.Time) error {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := putAgent(ctx, tx, agentID, fingerprint, replace, now); err != nil {
		return err
	}
	return tx.Commit()
}

func putAgent(ctx context.Context, tx *sql.Tx, agentID, fingerprint string, replace bool, now time.Time) error {
	var exists int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM agent_credentials WHERE agent_id=?`, agentID).Scan(&exists)
	switch {
	case err == nil && !replace:
		return ErrConflict
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return err
	case err == nil:
		if _, err = tx.ExecContext(ctx, `UPDATE agent_credentials SET key_fingerprint=?,updated_at=? WHERE agent_id=?`, fingerprint, storeTimestamp(now), agentID); err != nil {
			return err
		}
	case errors.Is(err, sql.ErrNoRows):
		stamp := storeTimestamp(now)
		if _, err = tx.ExecContext(ctx, `INSERT INTO agent_credentials(agent_id,key_fingerprint,created_at,updated_at) VALUES(?,?,?,?)`, agentID, fingerprint, stamp, stamp); err != nil {
			return err
		}
		state := instruction.DefaultState()
		if _, err = tx.ExecContext(ctx, `INSERT INTO desired_states(agent_id,generation,revision,content_mode,interval_seconds,start_at,updated_at) VALUES(?,?,?,?,?,?,?)`,
			agentID, identity.RandomHex(16), 1, state.Content.Mode, 0, 0, stamp); err != nil {
			return err
		}
	}
	return nil
}

// RemoveAgent deletes an agent and all dependent operational records.
func (store *Store) RemoveAgent(ctx context.Context, agentID string) error {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	invitation := requireChanged(tx.ExecContext(ctx, "DELETE FROM enrollment_invitations WHERE agent_id=?", agentID))
	if invitation != nil && !errors.Is(invitation, ErrNotFound) {
		return invitation
	}
	err = requireChanged(tx.ExecContext(ctx, "DELETE FROM agent_credentials WHERE agent_id=?", agentID))
	if err != nil && !(errors.Is(err, ErrNotFound) && invitation == nil) {
		return err
	}
	return tx.Commit()
}

// AgentKey returns the SHA-256 fingerprint of the enrolled SubjectPublicKeyInfo.
func (store *Store) AgentKey(ctx context.Context, id string) (string, error) {
	var key string
	err := store.statements.agentKey.QueryRowContext(ctx, id).Scan(&key)
	return key, mapSQLError(err)
}

// Invite binds redemption to the current enrollment, including its absence.
func (store *Store) Invite(ctx context.Context, id, token string, replace bool, expires time.Time) error {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var previous string
	err = tx.QueryRowContext(ctx, "SELECT key_fingerprint FROM agent_credentials WHERE agent_id=?", id).Scan(&previous)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if replace != (previous != "") {
		return ErrConflict
	}
	digest := sha256.Sum256([]byte(token))
	_, err = tx.ExecContext(ctx, `INSERT INTO enrollment_invitations(agent_id,digest,expires_at,previous_key) VALUES(?,?,?,?)
 ON CONFLICT(agent_id) DO UPDATE SET digest=excluded.digest,expires_at=excluded.expires_at,previous_key=excluded.previous_key`, id, digest[:], expires.Unix(), previous)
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
	var previous string
	err = tx.QueryRowContext(ctx, `DELETE FROM enrollment_invitations WHERE agent_id=? AND digest=? AND expires_at>? AND
 previous_key=COALESCE((SELECT key_fingerprint FROM agent_credentials WHERE agent_id=?),'') RETURNING previous_key`, id, digest[:], now.Unix(), id).Scan(&previous)
	if err != nil {
		return mapSQLError(err)
	}
	if previous == fingerprint {
		return ErrConflict
	}
	if err = putAgent(ctx, tx, id, fingerprint, previous != "", now); err != nil {
		return err
	}
	return tx.Commit()
}

// AgentExists reports whether an identifier is provisioned without exposing its secret.
func (store *Store) AgentExists(ctx context.Context, agentID string) (bool, error) {
	var exists bool
	err := store.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM agent_credentials WHERE agent_id=?)`, agentID).Scan(&exists)
	return exists, mapSQLError(err)
}

// AgentIDs returns every provisioned agent in stable identifier order.
func (store *Store) AgentIDs(ctx context.Context) ([]string, error) {
	return collectStrings(store.db.QueryContext(ctx, `SELECT agent_id FROM agent_credentials ORDER BY agent_id`))
}

const selectAgentStatus = `SELECT c.agent_id,COALESCE(st.friendly_name,''),COALESCE(st.protocol,?),
	COALESCE(st.hostname,''),COALESCE(st.version,''),COALESCE(st.started_at,''),COALESCE(st.uptime_seconds,0),
	COALESCE(st.last_event_id,''),COALESCE(st.cec_enabled,0),COALESCE(st.cec_power_status,'unknown'),
	COALESCE(st.cec_output,''),COALESCE(st.cec_checked_at,''),COALESCE(st.reported_at,''),st.last_seen
	FROM agent_credentials c LEFT JOIN agent_status st ON st.agent_id=c.agent_id`

// AgentStatus returns the durable offline projection for one provisioned agent.
func (store *Store) AgentStatus(ctx context.Context, id string) (AgentStatus, error) {
	row := store.db.QueryRowContext(ctx, selectAgentStatus+` WHERE c.agent_id=?`, protocol.Version, id)
	record, err := scanAgentStatus(row)
	return record, mapSQLError(err)
}

// AgentStatuses returns every provisioned agent with an offline durable projection.
func (store *Store) AgentStatuses(ctx context.Context) ([]AgentStatus, error) {
	rows, err := store.db.QueryContext(ctx, selectAgentStatus+` ORDER BY c.agent_id`, protocol.Version)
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
func (store *Store) SaveStatus(ctx context.Context, status protocol.Status, seenAt time.Time) error {
	_, err := store.statements.saveStatus.ExecContext(ctx,
		status.AgentID, status.FriendlyName, status.Protocol, status.Hostname, status.Version, status.Status, status.StartedAt, status.UptimeSeconds, status.LastEventID, status.CECEnabled, status.CECPower, status.CECOutput, status.CECCheckedAt, status.Timestamp, storeTimestamp(seenAt))
	return err
}

// CECStatus returns the latest CEC configuration and power probe reported by an agent.
func (store *Store) CECStatus(ctx context.Context, agentID string) (AgentStatus, error) {
	var record AgentStatus
	err := store.db.QueryRowContext(ctx, `SELECT agent_id,cec_enabled,cec_power_status,cec_output,cec_checked_at FROM agent_status WHERE agent_id=?`, agentID).Scan(&record.AgentID, &record.CECEnabled, &record.CECPower, &record.CECOutput, &record.CECCheckedAt)
	return record, mapSQLError(err)
}
