// File purpose: Resolves tenant defaults and logical display overrides in one SQLite snapshot.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/settings"
)

// DisplaySettings includes editing metadata. Only Snapshot crosses the device link.
type DisplaySettings struct {
	settings.Snapshot
	Version   string             `json:"version"`
	Inherited settings.Values    `json:"inherited"`
	Overrides settings.Overrides `json:"overrides"`
	Status    *settings.Report   `json:"status,omitempty"`
}

func loadSettings(ctx context.Context, tx *sql.Tx, tenant, id string) (DisplaySettings, error) {
	var result DisplaySettings
	var defaults, overrides, baseVersion, version string
	err := tx.QueryRowContext(ctx, `SELECT coalesce(d.overrides,'{}'),coalesce(d.version,''),coalesce(o.overrides,'{}'),coalesce(o.version,''),coalesce(c.assigned_name,'')
 FROM tenants t LEFT JOIN agent_credentials c ON c.tenant_id=t.id AND c.agent_id=?
 LEFT JOIN display_settings d ON d.tenant_id=t.id AND d.agent_id IS NULL
 LEFT JOIN display_settings o ON o.tenant_id=t.id AND o.agent_id=c.agent_id
 WHERE t.id=? AND (?='' OR c.agent_id IS NOT NULL)`, id, tenant, id).Scan(&defaults, &baseVersion, &overrides, &version, &result.Name)
	if err != nil {
		return result, mapSQLError(err)
	}
	result.Schema = 1
	result.Version = settings.Digest([]byte(baseVersion + ":" + version + ":" + result.Name))
	result.Inherited = settings.Defaults()
	if id == "" {
		overrides = defaults
	} else {
		var parent settings.Overrides
		if err = json.Unmarshal([]byte(defaults), &parent); err != nil {
			return result, err
		}
		result.Inherited, err = settings.Merge(result.Inherited, parent)
		if err != nil {
			return result, err
		}
	}
	if err = json.Unmarshal([]byte(overrides), &result.Overrides); err != nil {
		return result, err
	}
	result.Values, err = settings.Merge(result.Inherited, result.Overrides)
	if err != nil {
		return result, err
	}
	result.Sizes = make(map[string]int)
	for _, key := range result.Values.Sounds() {
		if !settings.Custom(key) {
			continue
		}
		var n int
		err = tx.QueryRowContext(ctx, "SELECT length(wav) FROM sounds WHERE tenant_id=? AND digest=?", tenant, key).Scan(&n)
		if errors.Is(err, sql.ErrNoRows) {
			return result, settings.ErrInvalid
		}
		if err != nil {
			return result, err
		}
		result.Sizes[key] = n
	}
	result.Revision = result.Fingerprint()
	return result, nil
}

func (s *Store) Settings(ctx context.Context, tenant, id string) (DisplaySettings, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return DisplaySettings{}, err
	}
	defer tx.Rollback()
	return loadSettings(ctx, tx, tenant, id)
}

// SaveSettings rejects stale edits, including overrides based on obsolete defaults.
func (s *Store) SaveSettings(ctx context.Context, tenant, id, version string, patch settings.Overrides, name *string) (DisplaySettings, error) {
	var zero DisplaySettings
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	old, err := loadSettings(ctx, tx, tenant, id)
	if err != nil {
		return zero, err
	}
	if old.Version != version {
		return zero, ErrConflict
	}
	if _, err = settings.Merge(old.Inherited, patch); err != nil {
		return zero, err
	}
	if name != nil {
		if id == "" || !identity.ValidFriendlyName(*name) {
			return zero, settings.ErrInvalid
		}
		if _, err = tx.ExecContext(ctx, "UPDATE agent_credentials SET assigned_name=? WHERE tenant_id=? AND agent_id=?", *name, tenant, id); err != nil {
			return zero, err
		}
	}
	raw, err := json.Marshal(patch)
	if err != nil {
		return zero, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO display_settings(tenant_id,agent_id,overrides,version) VALUES(?,nullif(?,''),?,?)
 ON CONFLICT DO UPDATE SET overrides=excluded.overrides,version=excluded.version`, tenant, id, string(raw), identity.RandomHex(16))
	if err != nil {
		return zero, mapSQLError(err)
	}
	result, err := loadSettings(ctx, tx, tenant, id)
	if err != nil {
		return zero, err
	}
	return result, tx.Commit()
}

type Sound struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Bytes int    `json:"bytes"`
}

func (s *Store) Sounds(ctx context.Context, tenant string) ([]Sound, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT digest,name,length(wav) FROM sounds WHERE tenant_id=? ORDER BY name", tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Sound{}
	for rows.Next() {
		var item Sound
		if err = rows.Scan(&item.ID, &item.Name, &item.Bytes); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) AddSound(ctx context.Context, tenant, name string, wav []byte) (Sound, error) {
	if !settings.ValidWAV(wav) {
		return Sound{}, settings.ErrInvalid
	}
	item := Sound{ID: settings.Digest(wav), Name: name, Bytes: len(wav)}
	err := requireChanged(s.db.ExecContext(ctx, `INSERT INTO sounds(tenant_id,digest,name,wav) SELECT ?,?,?,? WHERE (SELECT count(*) FROM sounds WHERE tenant_id=?)<64`, tenant, item.ID, name, wav, tenant))
	if errors.Is(err, ErrNotFound) {
		return Sound{}, ErrConflict
	}
	return item, mapSQLError(err)
}

// Sound restricts device downloads to the current assignment. Only the
// administrator preview route passes an empty device ID.
func (s *Store) Sound(ctx context.Context, tenant, id, key string) ([]byte, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if id != "" {
		cfg, err := loadSettings(ctx, tx, tenant, id)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(cfg.Values.Sounds(), key) {
			return nil, ErrNotFound
		}
	}
	var data []byte
	err = tx.QueryRowContext(ctx, "SELECT wav FROM sounds WHERE tenant_id=? AND digest=?", tenant, key).Scan(&data)
	return data, mapSQLError(err)
}

func (s *Store) DeleteSound(ctx context.Context, tenant, key string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var used bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM display_settings d,json_each(d.overrides) f
 WHERE d.tenant_id=? AND f.key IN ('sound_info','sound_warning','sound_critical') AND f.value=?)`, tenant, key).Scan(&used); err != nil {
		return err
	}
	if used {
		return ErrConflict
	}
	if err = requireChanged(tx.ExecContext(ctx, "DELETE FROM sounds WHERE tenant_id=? AND digest=?", tenant, key)); err != nil {
		return mapSQLError(err)
	}
	return tx.Commit()
}
