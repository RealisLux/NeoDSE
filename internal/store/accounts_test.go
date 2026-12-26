// File purpose: Verifies account token handling, membership replacement, authentication, and transaction rollback.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// AuthenticateAccount verifies token material and loads global identity in one transaction.
func (store *Store) AuthenticateAccount(ctx context.Context, tokenID, token string, now time.Time) (Authentication, error) {
	return store.AuthenticateAccountDigest(ctx, tokenID, sha256.Sum256([]byte(token)), now)
}

// TestAccountProjectionFailuresRollbackMutations injects decoding failures at the
// durable boundary so a failed response cannot consume bootstrap or replace account metadata.
func TestAccountProjectionFailuresRollbackMutations(t *testing.T) {
	for _, operation := range []string{"create", "replace"} {
		t.Run(operation, func(t *testing.T) {
			store := openTestStore(t)
			ctx := context.Background()
			input := AccountInput{Name: "administrator", ControllerAdmin: true}
			now := time.Now().UTC()
			var previous Account
			var token string
			var err error
			trigger := `CREATE TRIGGER invalid_projection AFTER INSERT ON service_accounts BEGIN UPDATE service_accounts SET updated_at='invalid' WHERE id=NEW.id; END`
			if operation == "replace" {
				previous, token, err = store.CreateAccount(ctx, input, true, now)
				if err != nil {
					t.Fatal(err)
				}
				trigger = `CREATE TRIGGER invalid_projection AFTER UPDATE ON service_accounts BEGIN UPDATE service_accounts SET updated_at='invalid' WHERE id=NEW.id; END`
			}
			if _, err := store.db.ExecContext(ctx, trigger); err != nil {
				t.Fatal(err)
			}
			if operation == "create" {
				_, returnedToken, err := store.CreateAccount(ctx, input, true, now)
				if err == nil || returnedToken != "" {
					t.Fatal("failed account projection returned a token or success")
				}
				var count int
				if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM service_accounts`).Scan(&count); err != nil || count != 0 {
					t.Fatalf("failed bootstrap consumed the empty database: count=%d error=%v", count, err)
				}
			} else {
				input.Name, input.ControllerAdmin = "replacement", false
				if _, err := store.ReplaceAccount(ctx, previous.ID, input, now.Add(time.Minute)); err == nil {
					t.Fatal("invalid replacement projection succeeded")
				}
				restored, err := store.Account(ctx, previous.ID)
				if err != nil || !reflect.DeepEqual(restored, previous) {
					t.Fatalf("failed replacement changed account metadata: %#v error=%v", restored, err)
				}
			}
			if _, err := store.db.ExecContext(ctx, `DROP TRIGGER invalid_projection`); err != nil {
				t.Fatal(err)
			}
			if operation == "create" {
				previous, token, err = store.CreateAccount(ctx, input, true, now)
				if err != nil {
					t.Fatalf("bootstrap could not be retried: %v", err)
				}
			}
			parts := strings.Split(token, "_")
			if authentication, err := store.AuthenticateAccount(ctx, parts[1], token, now); err != nil || authentication.AccountID != previous.ID {
				t.Fatalf("original token lost authority: %#v error=%v", authentication, err)
			}
		})
	}
}

// TestAccountAuthenticationAndRotation verifies account authentication and rotation.
func TestAccountAuthenticationAndRotation(t *testing.T) {
	store := openTestStore(t)
	putTestAgent(t, store, "display-01")
	ctx := context.Background()
	now := time.Date(2026, 8, 28, 15, 0, 0, 0, time.UTC)
	input := AccountInput{Name: "operator"}
	account, token, err := store.CreateAccount(ctx, input, true, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.CreateAccount(ctx, AccountInput{Name: "second"}, true, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("second bootstrap account error=%v", err)
	}
	parts := strings.Split(token, "_")
	authentication, err := store.AuthenticateAccount(ctx, parts[1], token, now)
	if err != nil || authentication.AccountID != account.ID || authentication.ControllerAdmin {
		t.Fatalf("AuthenticateAccount() auth=%#v error=%v", authentication, err)
	}
	if _, err := store.AuthenticateAccount(ctx, parts[1], token+"00", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("incorrect token error = %v, want not found", err)
	}
	rotated, err := store.RotateAccountToken(ctx, account.ID, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AuthenticateAccount(ctx, parts[1], token, now.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old token error = %v, want not found", err)
	}
	rotatedParts := strings.Split(rotated, "_")
	nextUse := now.Add(5*time.Minute + time.Nanosecond)
	if _, err := store.AuthenticateAccount(ctx, rotatedParts[1], rotated, nextUse); err != nil {
		t.Fatalf("rotated token authentication error = %v", err)
	}
	updated, err := store.Account(ctx, account.ID)
	if err != nil || updated.LastUsedAt == nil || !updated.LastUsedAt.Equal(nextUse) {
		t.Fatalf("last use=%v, want %v: %v", updated.LastUsedAt, nextUse, err)
	}
}

// TestRestoreAdministratorRecoversLockedOutAuthority verifies host recovery
// re-enables a named administrator, or creates it, and replaces its token.
func TestRestoreAdministratorRecoversLockedOutAuthority(t *testing.T) {
	store := openTestStore(t)
	putTestAgent(t, store, "display-01")
	ctx := context.Background()
	now := time.Date(2026, 8, 28, 15, 0, 0, 0, time.UTC)
	expiry := now.Add(time.Minute)
	original, oldToken, err := store.CreateAccount(ctx, AccountInput{Name: "admin", ExpiresAt: &expiry, Disabled: true}, false, now)
	if err != nil {
		t.Fatal(err)
	}
	later := now.Add(time.Hour)
	restored, token, err := store.RestoreAdministrator(ctx, "admin", later)
	if err != nil {
		t.Fatal(err)
	}
	if restored.ID != original.ID || !restored.ControllerAdmin || restored.Disabled || restored.ExpiresAt != nil {
		t.Fatalf("restored account = %#v", restored)
	}
	if _, err := store.AuthenticateAccount(ctx, strings.Split(oldToken, "_")[1], oldToken, later); !errors.Is(err, ErrNotFound) {
		t.Fatalf("previous token error = %v, want not found", err)
	}
	version, err := store.PendingLocal(ctx, "admin", sha256.Sum256([]byte(token)), later)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.FinishLocal(ctx, version, "fresh admin password", sha256.Sum256([]byte(token)), later); err != nil {
		t.Fatal(err)
	}
	authentication, err := store.LocalAuthority(ctx, version, later)
	if err != nil || authentication.AccountID != original.ID || !authentication.ControllerAdmin {
		t.Fatalf("restored token authentication=%#v error=%v", authentication, err)
	}
	created, createdToken, err := store.RestoreAdministrator(ctx, "recovery-admin", later)
	if err != nil || created.ID == original.ID || created.Name != "recovery-admin" {
		t.Fatalf("created recovery account=%#v error=%v", created, err)
	}
	if _, err := store.PendingLocal(ctx, "recovery-admin", sha256.Sum256([]byte(createdToken)), later); err != nil {
		t.Fatalf("created recovery token error = %v", err)
	}
}

// TestMembershipRollback preserves existing roles when a replacement grant fails.
func TestMembershipRollback(t *testing.T) {
	store := openTestStore(t)
	putTestAgent(t, store, "display-01")
	now := time.Now().UTC()
	account, _, err := store.CreateAccount(context.Background(), AccountInput{Name: "operator"}, false, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceMembership(t.Context(), testTenant, account.ID, []string{"alert_operator"}, MembershipAccess{Admin: true, Operators: true}); err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceMembership(t.Context(), testTenant, account.ID, []string{"viewer", "viewer"}, MembershipAccess{Admin: true, Operators: true}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate grant: %v", err)
	}
	members, err := store.Memberships(t.Context(), testTenant)
	if err != nil || len(members) != 1 || !reflect.DeepEqual(members[0].Roles, []string{"alert_operator"}) {
		t.Fatalf("partial membership update: %v %v", members, err)
	}
}

// TestAccountListingReplacementExpiryAndDeletion verifies account listing replacement expiry and deletion.
func TestAccountListingReplacementExpiryAndDeletion(t *testing.T) {
	store := openTestStore(t)
	putTestAgent(t, store, "display-01")
	ctx := context.Background()
	now := time.Date(9999, 12, 30, 12, 0, 0, 789, time.FixedZone("offset", 5400))
	account, token, err := store.CreateAccount(ctx, AccountInput{Name: "viewer", Description: "initial"}, false, now)
	if err != nil {
		t.Fatal(err)
	}
	accounts, err := store.Accounts(ctx)
	if err != nil || len(accounts) != 1 || !reflect.DeepEqual(accounts[0], account) {
		t.Fatalf("Accounts()=%#v error=%v", accounts, err)
	}
	expires := now.Add(time.Hour)
	replaced, err := store.ReplaceAccount(ctx, account.ID, AccountInput{Name: "viewer", Description: "updated", ExpiresAt: &expires}, now.Add(time.Minute))
	if err != nil || replaced.Description != "updated" || replaced.ExpiresAt == nil || !replaced.ExpiresAt.Equal(expires) {
		t.Fatalf("ReplaceAccount()=%#v error=%v", replaced, err)
	}
	parts := strings.Split(token, "_")
	if _, err := store.AuthenticateAccount(ctx, parts[1], token, expires.Add(-time.Nanosecond)); err != nil {
		t.Fatalf("token rejected before expiry: %v", err)
	}
	if _, err := store.AuthenticateAccount(ctx, parts[1], token, expires); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired token error=%v", err)
	}
	if err := store.DeleteAccount(ctx, account.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteAccount(ctx, account.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete error=%v", err)
	}
}

// TestAccountMissingOperationsReturnTypedErrors verifies account missing operations return typed errors.
func TestAccountMissingOperationsReturnTypedErrors(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	input := AccountInput{Name: "missing"}
	if _, err := store.ReplaceAccount(ctx, "missing", input, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replace missing error=%v", err)
	}
	if _, err := store.RotateAccountToken(ctx, "missing", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rotate missing error=%v", err)
	}
	if _, err := store.Account(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("load missing error=%v", err)
	}
}

// TestAccountNameConflictsPreserveExistingAuthority verifies duplicate names fail
// predictably without returning a token or changing existing tenant assignments.
func TestAccountNameConflictsPreserveExistingAuthority(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	input := AccountInput{Name: "operator"}
	first, firstToken, err := store.CreateAccount(ctx, input, false, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, token, err := store.CreateAccount(ctx, input, false, now); !errors.Is(err, ErrConflict) || token != "" {
		t.Fatalf("duplicate create token=%q error=%v", token, err)
	}
	input.Name = "second operator"
	second, secondToken, err := store.CreateAccount(ctx, input, false, now)
	if err != nil {
		t.Fatal(err)
	}
	input.Name, input.ControllerAdmin, input.Disabled = first.Name, true, true
	if _, err := store.ReplaceAccount(ctx, second.ID, input, now.Add(time.Minute)); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate replace error=%v", err)
	}
	restored, err := store.Account(ctx, second.ID)
	if err != nil || !reflect.DeepEqual(restored, second) {
		t.Fatalf("conflicting replacement changed account: %#v error=%v", restored, err)
	}
	for _, token := range []string{firstToken, secondToken} {
		parts := strings.Split(token, "_")
		if _, err := store.AuthenticateAccount(ctx, parts[1], token, now); err != nil {
			t.Fatalf("conflict revoked existing token: %v", err)
		}
	}
	accounts, err := store.Accounts(ctx)
	if err != nil || len(accounts) != 2 {
		t.Fatalf("conflict changed account count: count=%d error=%v", len(accounts), err)
	}
}

func TestLocalCredentialLifecycle(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	now := time.Now()
	input := AccountInput{Name: "local", Local: true}
	a, code, err := s.CreateAccount(ctx, input, false, now)
	if err != nil {
		t.Fatal(err)
	}
	const password = "test password for enrollment"
	if _, err = s.PendingLocal(ctx, input.Name, sha256.Sum256([]byte(code)), now.Add(30*time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatal("expired setup code accepted", err)
	}
	code, err = s.ResetLocal(ctx, a.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(code))
	first, err := s.PendingLocal(ctx, input.Name, digest, now)
	if err != nil {
		t.Fatal(err)
	}
	err = s.FinishLocal(ctx, first, password, digest, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.AuthenticateAccount(ctx, first, code, now); !errors.Is(err, ErrNotFound) {
		t.Fatal("local login accepted as bearer")
	}
	input.Disabled = true
	if _, err = s.ReplaceAccount(ctx, a.ID, input, now); err != nil {
		t.Fatal(err)
	}
	input.Disabled = false
	if _, err = s.ReplaceAccount(ctx, a.ID, input, now); err != nil {
		t.Fatal(err)
	}
	if _, err = s.LocalAuthority(ctx, first, now); !errors.Is(err, ErrNotFound) {
		t.Fatal("session resumed after disable")
	}
	second, err := s.LoginLocal(ctx, input.Name, password, now)
	if err != nil || first == second {
		t.Fatal("could not log back in", err)
	}
	expiry := now.Add(time.Hour)
	input.ExpiresAt = &expiry
	if _, err = s.ReplaceAccount(ctx, a.ID, input, now); err != nil {
		t.Fatal(err)
	}
	if _, err = s.LocalAuthority(ctx, second, expiry); !errors.Is(err, ErrNotFound) {
		t.Fatal("expiry ignored")
	}
	restored, token, err := s.RestoreAdministrator(ctx, input.Name, now)
	if err != nil || !restored.Local || !restored.ControllerAdmin || token == "" {
		t.Fatal("root recovery failed", err)
	}
	if _, err = s.LocalAuthority(ctx, second, now); !errors.Is(err, ErrNotFound) {
		t.Fatal("recovery kept old authority")
	}
	if err = s.ChangeLocalPassword(ctx, a.ID, second, "stale password change", now); !errors.Is(err, ErrNotFound) {
		t.Fatal("stale password change overwrote recovery", err)
	}
}
