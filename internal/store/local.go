// File purpose: Enrolls local password accounts and rechecks their session authority.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"time"

	"github.com/RealisLux/NeoDSE/internal/identity"
	"golang.org/x/crypto/argon2"
)

func newSetupCode(now time.Time) (string, [32]byte, int64) {
	raw := make([]byte, 18)
	rand.Read(raw)
	code := base64.RawURLEncoding.EncodeToString(raw)
	return code, sha256.Sum256([]byte(code)), now.Add(30 * time.Minute).Unix()
}

// ResetLocal invalidates all sessions and replaces the password with one invitation.
func (s *Store) ResetLocal(ctx context.Context, id string, now time.Time) (string, error) {
	code, digest, until := newSetupCode(now)
	err := requireChanged(s.db.ExecContext(ctx, `UPDATE service_accounts SET local_version=?,setup_hash=?,setup_until=?,password_hash=NULL,updated_at=? WHERE id=? AND local=1`, identity.RandomHex(16), digest[:], until, storeTimestamp(now), id))
	if err != nil {
		return "", mapSQLError(err)
	}
	return code, nil
}

func passwordKey(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 3, 64*1024, 2, 32)
}

func newPasswordHash(password string) []byte {
	salt := make([]byte, 16)
	rand.Read(salt)
	return append(salt, passwordKey(password, salt)...)
}

// PendingLocal checks a temporary password after normal password verification fails.
func (s *Store) PendingLocal(ctx context.Context, name string, digest [32]byte, now time.Time) (string, error) {
	var version string
	err := s.db.QueryRowContext(ctx, `SELECT local_version FROM service_accounts WHERE name=? AND local=1 AND disabled=0 AND setup_hash=? AND setup_until>? AND (expires_at IS NULL OR expires_at>?)`, name, digest[:], now.Unix(), storeTimestamp(now)).Scan(&version)
	return version, mapSQLError(err)
}

// FinishLocal consumes the invitation atomically, including after concurrent resets.
func (s *Store) FinishLocal(ctx context.Context, version, password string, digest [32]byte, now time.Time) error {
	if sha256.Sum256([]byte(password)) == digest {
		return ErrInvalidState
	}
	hash := newPasswordHash(password)
	err := requireChanged(s.db.ExecContext(ctx, `UPDATE service_accounts SET password_hash=?,setup_until=NULL,setup_hash=NULL,updated_at=?
 WHERE local_version=? AND local=1 AND setup_hash=? AND setup_until>? AND disabled=0 AND (expires_at IS NULL OR expires_at>?)`, hash, storeTimestamp(now), version, digest[:], now.Unix(), storeTimestamp(now)))
	return mapSQLError(err)
}

// ChangeLocalPassword replaces only the credential verified by LoginLocal.
// A concurrent reset or change retires that version and wins the update.
func (s *Store) ChangeLocalPassword(ctx context.Context, id, version, password string, now time.Time) error {
	hash := newPasswordHash(password)
	err := requireChanged(s.db.ExecContext(ctx, `UPDATE service_accounts SET password_hash=?,local_version=?,updated_at=?
 WHERE id=? AND local_version=? AND local=1 AND password_hash IS NOT NULL AND disabled=0 AND (expires_at IS NULL OR expires_at>?)`,
		hash, identity.RandomHex(16), storeTimestamp(now), id, version, storeTimestamp(now)))
	return mapSQLError(err)
}

// LoginLocal performs the same Argon2 work for unknown and pending accounts.
func (s *Store) LoginLocal(ctx context.Context, name, password string, now time.Time) (string, error) {
	var version string
	var hash []byte
	err := s.db.QueryRowContext(ctx, `SELECT local_version,password_hash FROM service_accounts WHERE name=? AND local=1 AND disabled=0 AND (expires_at IS NULL OR expires_at>?)`, name, storeTimestamp(now)).Scan(&version, &hash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", mapSQLError(err)
	}
	valid := err == nil && len(hash) == 48
	if !valid {
		hash = make([]byte, 48)
	}
	if !hmac.Equal(passwordKey(password, hash[:16]), hash[16:]) || !valid {
		return "", ErrNotFound
	}
	return version, nil
}

// LocalAuthority loads current privileges and rejects retired credential versions.
func (s *Store) LocalAuthority(ctx context.Context, version string, now time.Time) (Authentication, error) {
	var a Authentication
	err := s.db.QueryRowContext(ctx, `SELECT id,name,controller_admin FROM service_accounts WHERE local_version=? AND local=1 AND password_hash IS NOT NULL AND disabled=0 AND (expires_at IS NULL OR expires_at>?)`, version, storeTimestamp(now)).Scan(&a.AccountID, &a.AccountName, &a.ControllerAdmin)
	if err != nil {
		return Authentication{}, mapSQLError(err)
	}
	_, err = s.db.ExecContext(ctx, `UPDATE service_accounts SET last_used_at=? WHERE local_version=? AND (last_used_at IS NULL OR last_used_at<?)`, storeTimestamp(now), version, storeTimestamp(now.Add(-5*time.Minute)))
	return a, mapSQLError(err)
}
