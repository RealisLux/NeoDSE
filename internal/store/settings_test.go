// File purpose: Verifies display settings across credential changes, rollbacks and removal.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/settings"
)

func TestSettingsFollowLogicalDisplay(t *testing.T) {
	db := openTestStore(t)
	ctx := t.Context()
	const id = "display-01"
	putTestAgent(t, db, id)
	wav, err := os.ReadFile("../../assets/sounds/info.wav")
	if err != nil {
		t.Fatal(err)
	}
	item, err := db.AddSound(ctx, testTenant, "Chime", wav)
	if err != nil {
		t.Fatal(err)
	}
	items, err := db.Sounds(ctx, testTenant)
	if err != nil || len(items) != 1 || items[0] != item {
		t.Fatal(items, err)
	}
	cfg, err := db.Settings(ctx, testTenant, id)
	if err != nil {
		t.Fatal(err)
	}
	name := "Lobby"
	// A missing clip must roll back both the name and settings writes.
	missing, _ := json.Marshal(strings.Repeat("0", 64))
	if _, err = db.SaveSettings(ctx, testTenant, id, cfg.Version, settings.Overrides{"sound_info": missing}, &name); !errors.Is(err, settings.ErrInvalid) {
		t.Fatal(err)
	}
	original, err := db.Settings(ctx, testTenant, id)
	if err != nil || original.Name != "" || original.Version != cfg.Version {
		t.Fatal("partial update", err)
	}
	digest, _ := json.Marshal(item.ID)
	patch := settings.Overrides{"sound_info": digest, "clock": json.RawMessage("false")}
	saved, err := db.SaveSettings(ctx, testTenant, id, cfg.Version, patch, &name)
	if err != nil || saved.Name != name || !saved.Snapshot.Valid() {
		t.Fatal(err)
	}
	if _, err = db.SaveSettings(ctx, testTenant, id, cfg.Version, settings.Overrides{}, nil); !errors.Is(err, ErrConflict) {
		t.Fatal("stale update", err)
	}
	if err = db.DeleteSound(ctx, testTenant, item.ID); !errors.Is(err, ErrConflict) {
		t.Fatal("deleted assigned sound", err)
	}
	if err = pairTestDevice(ctx, db, testTenant, id, strings.Repeat("ab", 32), true, time.Now()); err != nil {
		t.Fatal(err)
	}
	replaced, err := db.Settings(ctx, testTenant, id)
	if err != nil || replaced.Values.Clock || replaced.Values.Info != item.ID || replaced.Sizes[item.ID] != len(wav) {
		t.Fatal("lost display settings on key rotation", err)
	}
	data, err := db.Sound(ctx, testTenant, id, item.ID)
	if err != nil || !bytes.Equal(data, wav) {
		t.Fatal("lost audio", err)
	}
	if err = db.RemoveAgent(ctx, testTenant, id); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Sound(ctx, testTenant, id, item.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("removed display could still access sound", err)
	}
	if err = db.DeleteSound(ctx, testTenant, item.ID); err != nil {
		t.Fatal("dangling assignment", err)
	}
}
