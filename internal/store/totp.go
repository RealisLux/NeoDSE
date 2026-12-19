// File purpose: Persists encrypted authenticator enrollments and rejects replay.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"context"
	"database/sql"
	"errors"
)

// TOTP returns nil for an unenrolled identity. The randomized ciphertext doubles
// as a version for pending challenges and browser sessions.
func (s *Store) TOTP(ctx context.Context, id string) ([]byte, error) {
	var sealed []byte
	err := s.db.QueryRowContext(ctx, "SELECT sealed FROM totp WHERE account_id=?", id).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return sealed, mapSQLError(err)
}

// SaveTOTP consumes the confirmation code and only replaces the enrollment
// that was proved during this login, even if other logins ran concurrently.
func (s *Store) SaveTOTP(ctx context.Context, id string, previous, sealed []byte, step int64) error {
	if previous == nil {
		return mapSQLError(requireChanged(s.db.ExecContext(ctx,
			"INSERT INTO totp(account_id,sealed,last_step) VALUES(?,?,?) ON CONFLICT DO NOTHING", id, sealed, step)))
	}
	return mapSQLError(requireChanged(s.db.ExecContext(ctx,
		"UPDATE totp SET sealed=?,last_step=? WHERE account_id=? AND sealed=?", sealed, step, id, previous)))
}

func (s *Store) ConsumeTOTP(ctx context.Context, id string, sealed []byte, step int64) error {
	return mapSQLError(requireChanged(s.db.ExecContext(ctx,
		"UPDATE totp SET last_step=? WHERE account_id=? AND sealed=? AND last_step<?", step, id, sealed, step)))
}

func (s *Store) RemoveTOTP(ctx context.Context, id string, sealed []byte) error {
	return mapSQLError(requireChanged(s.db.ExecContext(ctx,
		"DELETE FROM totp WHERE account_id=? AND sealed=?", id, sealed)))
}
