// File purpose: Checks that sessions lose authority when their credential expires or changes.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package auth

import (
	"crypto/sha256"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/store"
)

func TestSessionRechecksCredential(t *testing.T) {
	ctx, now := t.Context(), time.Now().UTC()
	until := now.Add(time.Hour)
	db, err := store.CreatePlaintext(ctx, filepath.Join(t.TempDir(), "controller.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, provider := range []Provider{Local{db}, Token{db}} {
		t.Run(provider.Method().ID, func(t *testing.T) {
			local := provider.Method().ID == "local"
			account, password, err := db.CreateAccount(ctx, store.AccountInput{Name: provider.Method().ID, Local: local, ExpiresAt: &until}, false, now)
			if err != nil {
				t.Fatal(err)
			}
			if local {
				digest := sha256.Sum256([]byte(password))
				version, err := db.PendingLocal(ctx, account.Name, digest, now)
				if err != nil {
					t.Fatal(err)
				}
				password = "local fixture password"
				if err := db.FinishLocal(ctx, version, password, digest, now); err != nil {
					t.Fatal(err)
				}
			}
			session, err := provider.Login(ctx, Credentials{Username: account.Name, Password: password}, now)
			if err != nil {
				t.Fatal(err)
			}
			if user, err := session(ctx, now); err != nil || user.AccountID != account.ID {
				t.Fatalf("identity = %v, error = %v", user, err)
			}
			if _, err := session(ctx, until); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("expired identity: %v", err)
			}
			if local {
				_, err = db.ResetLocal(ctx, account.ID, now)
			} else {
				_, err = db.RotateAccountToken(ctx, account.ID, now)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := session(ctx, now); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("retired credential: %v", err)
			}
		})
	}
}

func TestMalformedTokenDoesNotReturnSession(t *testing.T) {
	for _, raw := range []string{"", "nds_" + strings.Repeat("a", 32) + "_" + strings.Repeat("z", 64)} {
		if session, err := (Token{}).Login(t.Context(), Credentials{Password: raw}, time.Now()); session != nil || !errors.Is(err, store.ErrNotFound) {
			t.Fatal("malformed token did not fail closed")
		}
	}
}
