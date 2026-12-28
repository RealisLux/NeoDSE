// File purpose: Opens the authoritative SQLite database and defines the concrete store shared by controller services.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

// Package store owns NeoDSE's SQLite schema, queries, row decoding, and
// transactions. Callers work with domain records and never issue SQL.
package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/driver"
)

var (
	// ErrNotFound reports a missing record.
	ErrNotFound = errors.New("record not found")
	// ErrConflict reports a write that conflicts with an existing record.
	ErrConflict = errors.New("record conflicts with current state")
	// ErrUnavailable reports that the database could not complete an operation.
	ErrUnavailable = errors.New("store unavailable")
	// ErrInvalidState reports stored or supplied values outside the schema contract.
	ErrInvalidState = errors.New("invalid store state")
	// ErrKeyMismatch reports a key that cannot decrypt the database file.
	ErrKeyMismatch = errors.New("database key does not decrypt this database")

	errUnsupportedFormat = errors.New("unsupported controller database format, use a fresh installation")
)

// KeySize is the length of the AES-256-XTS key that encrypts every database page.
const KeySize = 64

// Stable identity of the refactored format. Schema changes use schema_migrations.
const (
	databaseApplicationID = 0x4e445345 // NDSE
	databaseFormatVersion = 2
)

type openMode uint8

const (
	requireCurrent openMode = iota
	upgrade
	createNew
)

// Store is the concrete owner of one SQLite connection pool.
type Store struct {
	pairingKey [32]byte
	db         *sql.DB
	statements preparedStatements
}

// inTx exposes the result only after the entire operation has committed.
func inTx[T any](ctx context.Context, db *sql.DB, run func(*sql.Tx) (T, error)) (T, error) {
	var zero T
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return zero, mapSQLError(err)
	}
	defer tx.Rollback()
	result, err := run(tx)
	if err != nil {
		return zero, err
	}
	if err := tx.Commit(); err != nil {
		return zero, mapSQLError(err)
	}
	return result, nil
}

// Open decrypts an existing database and applies pending migrations.
func Open(ctx context.Context, path string, key []byte) (*Store, error) {
	return open(ctx, path, databaseVFS, key, upgrade)
}

// Create initializes a new encrypted database and refuses to replace any file.
func Create(ctx context.Context, path string, key []byte) (*Store, error) {
	return open(ctx, path, databaseVFS, key, createNew)
}

// OpenPlaintext opens a plaintext database and applies pending migrations.
func OpenPlaintext(ctx context.Context, path string) (*Store, error) {
	return open(ctx, path, plaintextVFS, nil, upgrade)
}

// CreatePlaintext initializes a new plaintext database at an unused path.
func CreatePlaintext(ctx context.Context, path string) (*Store, error) {
	return open(ctx, path, plaintextVFS, nil, createNew)
}

// OpenForMaintenance never upgrades a database under a running controller.
func OpenForMaintenance(ctx context.Context, path string, key []byte, plaintext bool) (*Store, error) {
	if plaintext {
		return open(ctx, path, plaintextVFS, nil, requireCurrent)
	}
	return open(ctx, path, databaseVFS, key, requireCurrent)
}

// open prepares statements only after checking or upgrading the schema.
func open(ctx context.Context, path, filesystem string, key []byte, mode openMode) (store *Store, err error) {
	if filesystem == databaseVFS && len(key) != KeySize {
		return nil, fmt.Errorf("database key must be %d bytes", KeySize)
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if mode == createNew {
		if err = createEmptyFile(absolute); err != nil {
			return nil, fmt.Errorf("create database: %w", err)
		}
		// Only a file created by this call may be discarded when initialization fails.
		defer func() {
			if err != nil {
				removeDatabaseFiles(absolute)
			}
		}()
		if err = syncDatabaseDirectory(absolute); err != nil {
			return nil, fmt.Errorf("synchronize new database directory: %w", err)
		}
	}
	db, err := openDatabase(ctx, absolute, filesystem, key, mode)
	if err != nil {
		return nil, err
	}
	statements, err := prepareStatements(ctx, db)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	s := &Store{db: db, statements: statements}
	rand.Read(s.pairingKey[:])
	return s, nil
}

// CheckCreatePath refuses an existing database or SQLite sidecar. Orphaned
// sidecars can contain recoverable state and must never be consumed or removed
// while creating a different database at the same path.
func CheckCreatePath(path string) error {
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		candidate := path + suffix
		if _, err := os.Lstat(candidate); err == nil {
			return fmt.Errorf("%s: %w", candidate, os.ErrExist)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect %s: %w", candidate, err)
		}
	}
	return nil
}

// createEmptyFile reserves a new private database file after refusing orphaned
// sidecars. An empty file is a valid empty database, and O_EXCL keeps any
// existing database intact if another creator wins the race.
func createEmptyFile(path string) error {
	if err := CheckCreatePath(path); err != nil {
		return err
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer root.Close()
	file, err := root.OpenFile(filepath.Base(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	return file.Close()
}

// removeDatabaseFiles discards a database that Create could not initialize.
func removeDatabaseFiles(path string) {
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		_ = os.Remove(path + suffix)
	}
}

// openDatabase sets up each connection before schema creation or application queries.
// Encrypted connections receive their key before reading pages, outside the URI.
func openDatabase(ctx context.Context, absolute, filesystem string, key []byte, mode openMode) (*sql.DB, error) {
	params := url.Values{"vfs": {filesystem}, "mode": {"rw"}, "_txlock": {"immediate"}}
	uri := url.URL{Scheme: "file", Path: absolute, RawQuery: params.Encode()}
	var keyPragma string
	if filesystem == databaseVFS {
		keyPragma = "PRAGMA hexkey='" + hex.EncodeToString(key) + "'"
	}
	db, err := driver.Open(uri.String(), func(connection *sqlite3.Conn) error {
		if keyPragma != "" {
			if err := connection.Exec(keyPragma); err != nil {
				return err
			}
		}
		if mode != createNew {
			if err := verifyDatabaseHeader(connection); err != nil {
				return err
			}
		}
		err := connection.Exec(`PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL; PRAGMA temp_store=MEMORY`)
		if err != nil || mode == createNew {
			return err
		}
		return verifyDatabaseFormat(connection)
	})
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	// Put the immutable format markers in the main file before enabling WAL.
	// Even the first reopen after a crash can then identify it without recovery.
	err = migrate(ctx, db, mode, migrationFiles)
	if err == nil {
		_, err = db.ExecContext(ctx, "PRAGMA journal_mode=WAL")
	}
	// A root maintenance command can create sidecars while checking a
	// supported database, even when the service must upgrade it first.
	if err == nil || errors.Is(err, errUpgradeRequired) {
		shareOwnership(absolute)
	}
	if err != nil {
		_ = db.Close()
		if errors.Is(err, sqlite3.NOTADB) {
			if filesystem == plaintextVFS {
				return nil, errors.New("expected a plaintext SQLite database")
			}
			return nil, ErrKeyMismatch
		}
		return nil, err
	}
	return db, nil
}

// verifyDatabaseFormat checks SQLite's committed view, including uncheckpointed WAL
// pages. A rejected open must not checkpoint those pages into the main file.
func verifyDatabaseFormat(connection *sqlite3.Conn) error {
	if _, err := connection.Config(sqlite3.DBCONFIG_NO_CKPT_ON_CLOSE, true); err != nil {
		return err
	}
	stmt, _, err := connection.Prepare("SELECT application_id, user_version FROM pragma_application_id(), pragma_user_version()")
	if err != nil {
		return err
	}
	defer stmt.Close()
	if !stmt.Step() || stmt.ColumnInt(0) != databaseApplicationID || stmt.ColumnInt(1) != databaseFormatVersion {
		if err := stmt.Err(); err != nil {
			return err
		}
		return errUnsupportedFormat
	}
	_, err = connection.Config(sqlite3.DBCONFIG_NO_CKPT_ON_CLOSE, false)
	return err
}

// shareOwnership gives the WAL and shared-memory files the owner and group of
// the database. SQLite's unix VFS did this when it created them; this VFS
// creates them as the calling user, so a root command that is killed would
// leave files the service account cannot open. Lchown does not follow
// symlinks, and a failure keeps the caller's ownership.
func shareOwnership(path string) {
	info, err := os.Lstat(path)
	if err != nil {
		return
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		_ = os.Lchown(path+suffix, int(owner.Uid), int(owner.Gid))
	}
}

// Close releases database resources after controller shutdown.
func (store *Store) Close() error {
	if store == nil || store.db == nil {
		return nil
	}
	return errors.Join(store.statements.close(), store.db.Close())
}

// Ping verifies that SQLite can execute work for readiness reporting.
func (store *Store) Ping(ctx context.Context) error {
	if store == nil || store.db == nil {
		return fmt.Errorf("%w: database is not open", ErrUnavailable)
	}
	return mapSQLError(store.db.PingContext(ctx))
}

// storeTimestamp produces bytewise chronological order across all four-digit UTC years.
func storeTimestamp(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000000000Z")
}

// mapSQLError converts SQLite outcomes into stable errors without exposing driver details to callers.
func mapSQLError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if errors.Is(err, sqlite3.CONSTRAINT_UNIQUE) || errors.Is(err, sqlite3.CONSTRAINT_PRIMARYKEY) {
		return ErrConflict
	}
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrConflict) || errors.Is(err, ErrUnavailable) || errors.Is(err, ErrInvalidState) || errors.Is(err, ErrKeyMismatch) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return fmt.Errorf("%w: %v", ErrUnavailable, err)
}

type rowScanner interface {
	Scan(...any) error
}

// queryList keeps empty API lists as [] and always releases the cursor.
func queryList[T any](ctx context.Context, db *sql.DB, scan func(rowScanner) (T, error), query string, args ...any) ([]T, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, mapSQLError(err)
	}
	defer rows.Close()
	items := []T{}
	for rows.Next() {
		item, err := scan(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// collectStrings reads a single-column query and closes its rows before returning.
func collectStrings(rows *sql.Rows, err error) ([]string, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var values []string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	return values, rows.Err()
}

// requireChanged maps an empty update or delete to ErrNotFound.
func requireChanged(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count == 0 {
		return ErrNotFound
	}
	return err
}
