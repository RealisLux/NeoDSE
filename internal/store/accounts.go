// File purpose: Persists global service accounts, token rotation, and constant-time authentication data.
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
	"fmt"
	"time"

	"github.com/RealisLux/NeoDSE/internal/identity"
)

// Account is the durable public projection of a service account without its token.
type Account struct {
	Local           bool       `json:"local,omitempty"`
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Description     string     `json:"description"`
	ControllerAdmin bool       `json:"-"`
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`
	Disabled        bool       `json:"disabled"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
	LastUsedAt      *time.Time `json:"last_used_at,omitempty"`
}

// AccountInput contains validated account attributes supplied by the server API.
type AccountInput struct {
	Local           bool
	Name            string
	Description     string
	ControllerAdmin bool
	ExpiresAt       *time.Time
	Disabled        bool
}

// Authentication is the global identity returned after credential verification.
type Authentication struct {
	AccountID       string
	AccountName     string // Current sign-in name for local users.
	ControllerAdmin bool
}

// CreateAccount atomically creates an account and returns its initial credential once.
func (store *Store) CreateAccount(ctx context.Context, input AccountInput, requireEmpty bool, now time.Time) (Account, string, error) {
	identifier := identity.RandomHex(16)
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return Account{}, "", err
	}
	defer tx.Rollback()
	if requireEmpty {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM service_accounts`).Scan(&count); err != nil {
			return Account{}, "", err
		}
		if count != 0 {
			return Account{}, "", ErrConflict
		}
	}
	stamp := storeTimestamp(now)
	var credential string
	if input.Local {
		code, digest, until := newSetupCode(now)
		credential = code
		_, err = tx.ExecContext(ctx, `INSERT INTO service_accounts(id,name,description,controller_admin,expires_at,disabled,created_at,updated_at,local,local_version,setup_hash,setup_until) VALUES(?,?,?,?,?,?,?,?,1,?,?,?)`,
			identifier, input.Name, input.Description, input.ControllerAdmin, accountExpiry(input.ExpiresAt), input.Disabled, stamp, stamp, identity.RandomHex(16), digest[:], until)
	} else {
		tokenID, token, digest := newAccountToken()
		credential = token
		_, err = tx.ExecContext(ctx, `INSERT INTO service_accounts(id,name,description,controller_admin,expires_at,disabled,created_at,updated_at,token_id,token_hash) VALUES(?,?,?,?,?,?,?,?,?,?)`,
			identifier, input.Name, input.Description, input.ControllerAdmin, accountExpiry(input.ExpiresAt), input.Disabled, stamp, stamp, tokenID, digest[:])
	}
	if err != nil {
		return Account{}, "", mapSQLError(err)
	}
	// Resolve the response before committing. A failed projection must not leave
	// a bootstrap account whose setup code can no longer be retrieved.
	account, err := scanAccount(tx.QueryRowContext(ctx, accountByID, identifier))
	if err != nil {
		return Account{}, "", err
	}
	if err := tx.Commit(); err != nil {
		return Account{}, "", err
	}
	return account, credential, nil
}

// ReplaceAccount updates global identity attributes independently of tenant grants.
func (store *Store) ReplaceAccount(ctx context.Context, id string, input AccountInput, now time.Time) (Account, error) {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return Account{}, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE service_accounts SET name=?,description=?,controller_admin=?,expires_at=?,disabled=?,updated_at=?,local_version=CASE WHEN local AND ? THEN ? ELSE local_version END WHERE id=?`,
		input.Name, input.Description, input.ControllerAdmin, accountExpiry(input.ExpiresAt), input.Disabled, storeTimestamp(now), input.Disabled, identity.RandomHex(16), id)
	if err := requireChanged(result, err); err != nil {
		return Account{}, mapSQLError(err)
	}
	account, err := scanAccount(tx.QueryRowContext(ctx, accountByID, id))
	if err != nil {
		return Account{}, err
	}
	if err := tx.Commit(); err != nil {
		return Account{}, err
	}
	return account, nil
}

// RotateAccountToken replaces token material and returns the new token exactly once.
func (store *Store) RotateAccountToken(ctx context.Context, id string, now time.Time) (string, error) {
	tokenID, token, digest := newAccountToken()
	result, err := store.db.ExecContext(ctx, `UPDATE service_accounts SET token_id=?,token_hash=?,updated_at=? WHERE id=? AND local=0`, tokenID, digest[:], storeTimestamp(now), id)
	if err := requireChanged(result, err); err != nil {
		return "", err
	}
	return token, nil
}

// RestoreAdministrator replaces all credentials, including MFA, from the host console.
func (store *Store) RestoreAdministrator(ctx context.Context, name string, now time.Time) (Account, string, error) {
	identifier := identity.RandomHex(16)
	code, digest, until := newSetupCode(now)
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return Account{}, "", mapSQLError(err)
	}
	defer tx.Rollback()
	stamp := storeTimestamp(now)
	err = tx.QueryRowContext(ctx, `INSERT INTO service_accounts(id,name,description,controller_admin,local,local_version,setup_hash,setup_until,created_at,updated_at)
 VALUES(?,?, 'Restored on the controller host',1,1,?,?,?,?,?)
 ON CONFLICT(name) DO UPDATE SET controller_admin=1,token_id=NULL,token_hash=NULL,
 local=1,local_version=excluded.local_version,password_hash=NULL,setup_hash=excluded.setup_hash,setup_until=excluded.setup_until,expires_at=NULL,disabled=0,updated_at=excluded.updated_at
 RETURNING id`, identifier, name, identity.RandomHex(16), digest[:], until, stamp, stamp).Scan(&identifier)
	if err != nil {
		return Account{}, "", mapSQLError(err)
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM totp WHERE account_id=?", identifier); err != nil {
		return Account{}, "", err
	}
	account, err := scanAccount(tx.QueryRowContext(ctx, accountByID, identifier))
	if err != nil {
		return Account{}, "", err
	}
	if err = tx.Commit(); err != nil {
		return Account{}, "", mapSQLError(err)
	}
	return account, code, nil
}

// DeleteAccount removes an account and its tenant assignments.
func (store *Store) DeleteAccount(ctx context.Context, id string) error {
	return requireChanged(store.db.ExecContext(ctx, `DELETE FROM service_accounts WHERE id=?`, id))
}

const selectAccounts = `SELECT id,name,description,controller_admin,expires_at,disabled,created_at,updated_at,last_used_at,local FROM service_accounts`
const accountByID = selectAccounts + ` WHERE id=?`

// Accounts lists public account projections in stable name order.
func (store *Store) Accounts(ctx context.Context) ([]Account, error) {
	rows, err := store.db.QueryContext(ctx, selectAccounts+` ORDER BY name`)
	if err != nil {
		return nil, mapSQLError(err)
	}
	defer rows.Close()
	accounts := make([]Account, 0)
	for rows.Next() {
		account, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		accounts = append(accounts, account)
	}
	return accounts, rows.Err()
}

// Account returns one public account projection.
func (store *Store) Account(ctx context.Context, id string) (Account, error) {
	return scanAccount(store.db.QueryRowContext(ctx, accountByID, id))
}

func scanAccount(row rowScanner) (Account, error) {
	var account Account
	var expiry, lastUsed sql.NullString
	var created, updated string

	err := row.Scan(&account.ID, &account.Name, &account.Description, &account.ControllerAdmin, &expiry,
		&account.Disabled, &created, &updated, &lastUsed, &account.Local)
	if err != nil {
		return account, mapSQLError(err)
	}
	if account.CreatedAt, err = time.Parse(time.RFC3339, created); err != nil {
		return account, err
	}
	if account.UpdatedAt, err = time.Parse(time.RFC3339, updated); err != nil {
		return account, err
	}
	if account.ExpiresAt, err = parseNullableTime(expiry); err != nil {
		return account, err
	}
	if account.LastUsedAt, err = parseNullableTime(lastUsed); err != nil {
		return account, err
	}
	return account, err
}

// AuthenticateAccount verifies token material and loads global identity in one transaction.
func (store *Store) AuthenticateAccount(ctx context.Context, tokenID, token string, now time.Time) (Authentication, error) {
	return store.AuthenticateAccountDigest(ctx, tokenID, sha256.Sum256([]byte(token)), now)
}

// AuthenticateAccountDigest revalidates a live capability without retaining its bearer secret.
func (store *Store) AuthenticateAccountDigest(ctx context.Context, tokenID string, want [sha256.Size]byte, now time.Time) (Authentication, error) {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return Authentication{}, mapSQLError(err)
	}
	defer tx.Rollback()
	var authentication Authentication
	var digest []byte
	var disabled bool
	var expiry sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT id,token_hash,disabled,controller_admin,expires_at FROM service_accounts WHERE token_id=? AND local=0`, tokenID).Scan(
		&authentication.AccountID, &digest, &disabled, &authentication.ControllerAdmin, &expiry)
	if errors.Is(err, sql.ErrNoRows) {
		return Authentication{}, ErrNotFound
	}
	if err != nil {
		return Authentication{}, fmt.Errorf("%w: authenticate account: %v", ErrUnavailable, err)
	}
	if disabled || !hmac.Equal(digest, want[:]) {
		return Authentication{}, ErrNotFound
	}
	if expiry.Valid {
		deadline, parseErr := time.Parse(time.RFC3339, expiry.String)
		if parseErr != nil || !deadline.After(now) {
			return Authentication{}, ErrNotFound
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE service_accounts SET last_used_at=? WHERE id=? AND (last_used_at IS NULL OR last_used_at<?)`,
		storeTimestamp(now), authentication.AccountID, storeTimestamp(now.Add(-5*time.Minute)))
	if err != nil {
		return Authentication{}, mapSQLError(err)
	}
	return authentication, mapSQLError(tx.Commit())
}

func newAccountToken() (id, token string, digest [sha256.Size]byte) {
	id = identity.RandomHex(16)
	token = "nds_" + id + "_" + identity.RandomHex(32)
	return id, token, sha256.Sum256([]byte(token))
}

func accountExpiry(t *time.Time) any {
	if t == nil {
		return nil
	}
	return storeTimestamp(*t)
}

// parseNullableTime decodes an optional RFC3339 database timestamp.
func parseNullableTime(value sql.NullString) (*time.Time, error) {
	if !value.Valid {
		return nil, nil
	}
	parsed, err := time.Parse(time.RFC3339, value.String)
	return &parsed, err
}
