// File purpose: Binds expiring pairing codes to device keys and atomically approves enrollment.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"

	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/instruction"
)

const (
	PairingLifetime    = 5 * time.Minute
	maxPendingPairings = 256
)

// Pairing is the untrusted device information reviewed before approval.
type Pairing struct {
	RequestID    string `json:"request_id"`
	Hostname     string `json:"hostname"`
	Version      string `json:"version"`
	FriendlyName string `json:"friendly_name"`
	ExpiresAt    int64  `json:"expires_at"`
}

// Enrollment returns only the identity bound to the presented client key.
func (s *Store) Enrollment(ctx context.Context, key string) (id, name string, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT agent_id,assigned_name FROM agent_credentials WHERE key_fingerprint=?`, key).Scan(&id, &name)
	return id, name, mapSQLError(err)
}

// A process-local key lets the same device retrieve its code without storing
// a recoverable code in SQLite. A controller restart refreshes pending codes.
func (s *Store) pairingCode(requestID string) (string, [32]byte) {
	const alphabet = identity.PairingAlphabet
	mac := hmac.New(sha256.New, s.pairingKey[:])
	mac.Write([]byte(requestID))
	sum := mac.Sum(nil)
	var code [8]byte
	for i := range code {
		code[i] = alphabet[sum[i]&31]
	}
	return string(code[:]), sha256.Sum256(code[:])
}

// RequestPairing keeps polling idempotent and never extends the original expiry.
func (s *Store) RequestPairing(ctx context.Context, key string, input Pairing, now time.Time) (string, Pairing, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", Pairing{}, err
	}
	defer tx.Rollback()
	var existing Pairing
	var stored []byte
	err = tx.QueryRowContext(ctx, `SELECT request_id,code_digest,hostname,version,friendly_name,expires_at
        FROM pending_pairings WHERE key_fingerprint=? AND expires_at>?`, key, now.Unix()).Scan(&existing.RequestID, &stored, &existing.Hostname, &existing.Version, &existing.FriendlyName, &existing.ExpiresAt)
	if err == nil {
		code, digest := s.pairingCode(existing.RequestID)
		if hmac.Equal(stored, digest[:]) && existing.Hostname == input.Hostname && existing.Version == input.Version && (input.FriendlyName == "" || existing.FriendlyName == input.FriendlyName) {
			return code, existing, nil
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return "", Pairing{}, err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM pending_pairings WHERE expires_at<=? OR key_fingerprint=?`, now.Unix(), key); err != nil {
		return "", Pairing{}, err
	}
	input.ExpiresAt = now.Add(PairingLifetime).Unix()
	for range 3 {
		input.RequestID = identity.RandomHex(16)
		code, digest := s.pairingCode(input.RequestID)
		err = requireChanged(tx.ExecContext(ctx, `INSERT INTO pending_pairings(key_fingerprint,request_id,code_digest,hostname,version,friendly_name,expires_at)
        SELECT ?,?,?,?,?,?,? WHERE (SELECT count(*) FROM pending_pairings)<? AND
        NOT EXISTS(SELECT 1 FROM agent_credentials WHERE key_fingerprint=?)`, key, input.RequestID, digest[:], input.Hostname, input.Version, input.FriendlyName, input.ExpiresAt, maxPendingPairings, key))
		if errors.Is(err, ErrNotFound) {
			return "", Pairing{}, ErrConflict
		}
		if errors.Is(mapSQLError(err), ErrConflict) {
			continue
		}
		if err != nil {
			return "", Pairing{}, err
		}
		return code, input, tx.Commit()
	}
	return "", Pairing{}, ErrConflict
}

// PreviewPairing discloses no device credentials or tenant information.
func (s *Store) PreviewPairing(ctx context.Context, code string, now time.Time) (Pairing, error) {
	var p Pairing
	digest := sha256.Sum256([]byte(code))
	err := s.db.QueryRowContext(ctx, `SELECT request_id,hostname,version,friendly_name,expires_at FROM pending_pairings WHERE code_digest=? AND expires_at>?`, digest[:], now.Unix()).Scan(&p.RequestID, &p.Hostname, &p.Version, &p.FriendlyName, &p.ExpiresAt)
	return p, mapSQLError(err)
}

// Approval identifies both the reviewed request and its intended destination.
type Approval struct {
	TenantID, AgentID, Code, RequestID, FriendlyName string
	Group                                            Scope
	Replace                                          bool
}

// ApprovePairing consumes a reviewed code exactly once in the same transaction
// that binds the device key. A failed replacement leaves both records intact.
func (s *Store) ApprovePairing(ctx context.Context, a Approval, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	digest := sha256.Sum256([]byte(a.Code))
	var key string
	err = tx.QueryRowContext(ctx, `DELETE FROM pending_pairings WHERE code_digest=? AND request_id=? AND expires_at>? RETURNING key_fingerprint`, digest[:], a.RequestID, now.Unix()).Scan(&key)
	if err != nil {
		return mapSQLError(err)
	}
	stamp := storeTimestamp(now)
	if a.Replace {
		err = requireChanged(tx.ExecContext(ctx, `UPDATE agent_credentials SET key_fingerprint=?,assigned_name=?,updated_at=? WHERE tenant_id=? AND agent_id=?`, key, a.FriendlyName, stamp, a.TenantID, a.AgentID))
		if err == nil {
			_, err = tx.ExecContext(ctx, `DELETE FROM agent_status WHERE agent_id=?`, a.AgentID)
		}
	} else {
		_, err = tx.ExecContext(ctx, `INSERT INTO agent_credentials(tenant_id,agent_id,key_fingerprint,assigned_name,created_at,updated_at) VALUES(?,?,?,?,?,?)`, a.TenantID, a.AgentID, key, a.FriendlyName, stamp, stamp)
		if err == nil {
			state := instruction.DefaultState()
			_, err = tx.ExecContext(ctx, `INSERT INTO desired_states(agent_id,generation,revision,content_mode,interval_seconds,start_at,updated_at) VALUES(?,?,1,?,0,0,?)`, a.AgentID, identity.RandomHex(16), state.Content.Mode, stamp)
		}
	}
	if err != nil {
		return mapSQLError(err)
	}
	if !a.Replace && a.Group.GroupID != "" {
		if err := a.Group.checkRevision(ctx, tx, a.TenantID); err != nil {
			return err
		}
		if _, err = joinGroup(ctx, tx, a.TenantID, a.Group.GroupID, []string{a.AgentID}, "evt-"+identity.RandomHex(16), now); err != nil {
			return err
		}
	}
	return tx.Commit()
}
