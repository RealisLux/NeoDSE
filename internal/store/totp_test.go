// File purpose: Exercises atomic TOTP use, replacement and local account cleanup.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestTOTPStorage(t *testing.T) {
	db, ctx := openTestStore(t), t.Context()
	id := "ldap-subject"
	a, b := []byte("first"), []byte("second")
	if err := db.SaveTOTP(ctx, id, nil, a, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveTOTP(ctx, id, nil, b, 2); !errors.Is(err, ErrNotFound) {
		t.Fatal("overwrote enrollment")
	}
	used := make(chan error, 2)
	for range 2 {
		go func() { used <- db.ConsumeTOTP(ctx, id, a, 2) }()
	}
	first, second := <-used, <-used
	if first != nil {
		first, second = second, first
	}
	if first != nil || !errors.Is(second, ErrNotFound) {
		t.Fatal("concurrent use", first, second)
	}
	if err := db.ConsumeTOTP(ctx, id, a, 1); !errors.Is(err, ErrNotFound) {
		t.Fatal("accepted older step")
	}
	if err := db.SaveTOTP(ctx, id, a, b, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveTOTP(ctx, id, a, a, 3); !errors.Is(err, ErrNotFound) {
		t.Fatal("stale replacement")
	}
	if err := db.RemoveTOTP(ctx, id, a); !errors.Is(err, ErrNotFound) {
		t.Fatal("stale removal")
	}
	if got, err := db.TOTP(ctx, id); err != nil || !bytes.Equal(got, b) {
		t.Fatal("lost enrollment")
	}
	if err := db.RemoveTOTP(ctx, id, b); err != nil {
		t.Fatal(err)
	}
	if got, err := db.TOTP(ctx, id); err != nil || got != nil {
		t.Fatal("did not remove enrollment")
	}
}

func TestTOTPLocalCleanup(t *testing.T) {
	db, ctx := openTestStore(t), t.Context()
	for _, name := range []string{"deleted", "restored"} {
		account, _, err := db.CreateAccount(ctx, AccountInput{Name: name, Local: true}, false, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := db.SaveTOTP(ctx, account.ID, nil, []byte("encrypted"), 1); err != nil {
			t.Fatal(err)
		}
		if name == "deleted" {
			err = db.DeleteAccount(ctx, account.ID)
		} else {
			_, _, err = db.RestoreAdministrator(ctx, name, time.Now())
		}
		if err != nil {
			t.Fatal(err)
		}
		if got, err := db.TOTP(ctx, account.ID); err != nil || got != nil {
			t.Fatal("orphaned enrollment")
		}
	}
}

func TestTOTPRestart(t *testing.T) {
	ctx, path := t.Context(), filepath.Join(t.TempDir(), "controller.db")
	initial, err := CreatePlaintext(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	sealed := []byte("encrypted")
	err = initial.SaveTOTP(ctx, "ldap-subject", nil, sealed, 42)
	if err := errors.Join(err, initial.Close()); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenPlaintext(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	if got, err := reopened.TOTP(ctx, "ldap-subject"); err != nil || !bytes.Equal(got, sealed) {
		t.Fatal("enrollment missing after restart")
	}
	if err := reopened.ConsumeTOTP(ctx, "ldap-subject", sealed, 42); !errors.Is(err, ErrNotFound) {
		t.Fatal("accepted replay after restart")
	}
	if err := reopened.ConsumeTOTP(ctx, "ldap-subject", sealed, 43); err != nil {
		t.Fatal(err)
	}
}
