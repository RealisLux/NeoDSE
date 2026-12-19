// File purpose: Owns the tenant playlist library and atomic display assignments.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/instruction"
)

// Playlist is a named template and its complete membership. Copies never become members.
type Playlist struct {
	ID       string                   `json:"id,omitempty"`
	Name     string                   `json:"name,omitempty"`
	Revision uint64                   `json:"revision,omitempty"`
	Content  instruction.ContentState `json:"content"`
	Links    []string                 `json:"links"`
}

// Playlists reads definitions and membership from a single snapshot.
func (s *Store) Playlists(ctx context.Context, tenant string) ([]Playlist, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,revision,content,
 (SELECT json_group_array(agent_id ORDER BY agent_id) FROM playlist_links
 WHERE tenant_id=p.tenant_id AND playlist_id=p.id)
 FROM playlists p WHERE tenant_id=? ORDER BY name`, tenant)
	if err != nil {
		return nil, mapSQLError(err)
	}
	defer rows.Close()
	out := []Playlist{}
	for rows.Next() {
		var p Playlist
		var content, links string
		if err := rows.Scan(&p.ID, &p.Name, &p.Revision, &content, &links); err != nil {
			return nil, err
		}
		if json.Unmarshal([]byte(content), &p.Content) != nil ||
			p.Content.Mode != instruction.ContentPlaylist || p.Content.Validate() != nil ||
			json.Unmarshal([]byte(links), &p.Links) != nil {
			return nil, ErrInvalidState
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// detachPlaylist invalidates stale editors whenever a display leaves another shared playlist.
func detachPlaylist(ctx context.Context, tx *sql.Tx, tenant, agent string) error {
	_, err := tx.ExecContext(ctx, `UPDATE playlists SET revision=revision+1 WHERE tenant_id=? AND id=(
 SELECT playlist_id FROM playlist_links WHERE tenant_id=? AND agent_id=?)`, tenant, tenant, agent)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM playlist_links WHERE tenant_id=? AND agent_id=?`, tenant, agent)
	return err
}

// savePlaylist replaces membership only if the editor saw its current revision.
func savePlaylist(ctx context.Context, tx *sql.Tx, tenant string, p *Playlist) error {
	data, err := json.Marshal(p.Content)
	if err != nil {
		return err
	}
	if p.ID == "" {
		p.ID = identity.RandomHex(16)
		p.Revision = 1
		_, err = tx.ExecContext(ctx, `INSERT INTO playlists(tenant_id,id,name,revision,content) VALUES(?,?,?,1,?)`, tenant, p.ID, p.Name, string(data))
		return mapSQLError(err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE playlists SET name=?,revision=revision+1,content=? WHERE tenant_id=? AND id=? AND revision=?`, p.Name, string(data), tenant, p.ID, p.Revision)
	if err != nil {
		return mapSQLError(err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}
	p.Revision++
	_, err = tx.ExecContext(ctx, `DELETE FROM playlist_links WHERE tenant_id=? AND playlist_id=?`, tenant, p.ID)
	return err
}

// PublishPlaylist commits the library, membership, desired snapshots, proxy grants and
// delivery event together. Unlinked displays retain their last snapshot and policy.
func (s *Store) PublishPlaylist(ctx context.Context, tenant, eventID string, p Playlist, copies []string, now time.Time) (Playlist, []DesiredRecord, error) {
	p.Name = strings.TrimSpace(p.Name)
	named := p.Name != ""
	if p.Content.Mode != instruction.ContentPlaylist || p.Content.Validate() != nil ||
		(p.ID == "") != (p.Revision == 0) || utf8.RuneCountInString(p.Name) > 128 || strings.IndexFunc(p.Name, unicode.IsControl) >= 0 ||
		p.Links == nil || (!named && (p.ID != "" || len(p.Links) > 0 || len(copies) == 0)) {
		return Playlist{}, nil, ErrInvalidState
	}
	targets := append(append([]string{}, p.Links...), copies...)
	seen := make(map[string]bool, len(targets))
	for _, id := range targets {
		if seen[id] || !identity.ValidAgentID(id) {
			return Playlist{}, nil, ErrInvalidState
		}
		seen[id] = true
	}
	if p.Content.StartAt == 0 && len(p.Content.URLs) > 1 {
		p.Content.StartAt = now.Unix()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Playlist{}, nil, err
	}
	defer tx.Rollback()
	if named {
		if err := savePlaylist(ctx, tx, tenant, &p); err != nil {
			return Playlist{}, nil, err
		}
	}
	var records []DesiredRecord
	if len(targets) > 0 {
		records, err = updateDesired(ctx, tx, tenant, eventID, "http-api", targets, DesiredChange{Content: &p.Content}, now)
		if err != nil {
			return Playlist{}, nil, err
		}
		for _, agent := range p.Links {
			if _, err := tx.ExecContext(ctx, `INSERT INTO playlist_links(tenant_id,playlist_id,agent_id) VALUES(?,?,?)`, tenant, p.ID, agent); err != nil {
				return Playlist{}, nil, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return Playlist{}, nil, err
	}
	return p, records, nil
}

// DeletePlaylist removes the template and its links without clearing display snapshots.
func (s *Store) DeletePlaylist(ctx context.Context, tenant, id string, revision uint64) error {
	result, err := s.db.ExecContext(ctx, `DELETE FROM playlists WHERE tenant_id=? AND id=? AND revision=?`, tenant, id, revision)
	if err != nil {
		return mapSQLError(err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}
	return nil
}
