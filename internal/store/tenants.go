// File purpose: Stores tenant ownership and atomic role assignments for global accounts.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/ncruces/go-sqlite3"
)

// Tenant describes a display group and the calling account’s roles in it.
type Tenant struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	CreatedAt   string   `json:"created_at"`
	UpdatedAt   string   `json:"updated_at"`
	AgentCount  int      `json:"agent_count"`
	Roles       []string `json:"roles"`
}

// Membership lists a single account’s grants in one tenant.
type Membership struct {
	AccountID string   `json:"account_id"`
	Name      string   `json:"name"`
	Roles     []string `json:"roles"`
}

// CreateTenant creates an empty tenant with a stable identifier.
func (s *Store) CreateTenant(ctx context.Context, id, name, description string, now time.Time) error {
	stamp := now.UTC().Format(time.RFC3339)
	_, err := s.db.ExecContext(ctx, `INSERT INTO tenants(id,name,description,created_at,updated_at) VALUES(?,?,?,?,?)`, id, name, description, stamp, stamp)
	return mapSQLError(err)
}

// UpdateTenant changes descriptive fields without changing ownership.
func (s *Store) UpdateTenant(ctx context.Context, id, name, description string, now time.Time) error {
	return mapSQLError(requireChanged(s.db.ExecContext(ctx, `UPDATE tenants SET name=?,description=?,updated_at=? WHERE id=?`, name, description, now.UTC().Format(time.RFC3339), id)))
}

// DeleteTenant rejects tenants which still have displays.
func (s *Store) DeleteTenant(ctx context.Context, id string) error {
	err := requireChanged(s.db.ExecContext(ctx, `DELETE FROM tenants WHERE id=?`, id))
	if errors.Is(err, sqlite3.CONSTRAINT) {
		return ErrConflict
	}
	return mapSQLError(err)
}

const visibleTenants = `SELECT t.id,t.name,t.description,t.created_at,t.updated_at,
    (SELECT count(*) FROM agent_credentials c WHERE c.tenant_id=t.id),
    (SELECT json_group_array(role ORDER BY role) FROM service_account_tenant_roles
        WHERE service_account_id=a.id AND tenant_id=t.id)
FROM tenants t JOIN service_accounts a ON a.id=?
WHERE (a.controller_admin OR EXISTS(
    SELECT 1 FROM service_account_tenant_roles WHERE service_account_id=a.id AND tenant_id=t.id
))`

func scanTenant(row rowScanner) (Tenant, error) {
	var t Tenant
	var roles []byte
	if err := row.Scan(&t.ID, &t.Name, &t.Description, &t.CreatedAt, &t.UpdatedAt, &t.AgentCount, &roles); err != nil {
		return Tenant{}, mapSQLError(err)
	}
	if err := json.Unmarshal(roles, &t.Roles); err != nil {
		return Tenant{}, err
	}
	return t, nil
}

// Tenant applies the same visibility rule to a single tenant lookup.
func (s *Store) Tenant(ctx context.Context, accountID, id string) (Tenant, error) {
	return scanTenant(s.db.QueryRowContext(ctx, visibleTenants+` AND t.id=?`, accountID, id))
}

// Tenants returns only discoverable tenants. Roles are local to each row.
func (s *Store) Tenants(ctx context.Context, accountID string) ([]Tenant, error) {
	rows, err := s.db.QueryContext(ctx, visibleTenants+` ORDER BY t.name`, accountID)
	if err != nil {
		return nil, mapSQLError(err)
	}
	defer rows.Close()
	result := []Tenant{}
	for rows.Next() {
		t, err := scanTenant(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, t)
	}
	return result, rows.Err()
}

// TenantRoles distinguishes global administration from scoped operational roles.
// An inaccessible or missing tenant always yields ErrNotFound.
func (s *Store) TenantRoles(ctx context.Context, account Authentication, tenant string) ([]string, error) {
	roles, err := collectStrings(s.db.QueryContext(ctx, `SELECT role FROM service_account_tenant_roles WHERE service_account_id=? AND tenant_id=? ORDER BY role`, account.AccountID, tenant))
	if err == nil && len(roles) == 0 {
		if account.ControllerAdmin {
			var id string
			err = s.db.QueryRowContext(ctx, `SELECT id FROM tenants WHERE id=?`, tenant).Scan(&id)
			return roles, mapSQLError(err)
		}
		return nil, ErrNotFound
	}
	return roles, mapSQLError(err)
}

// Memberships lists explicit grants in this tenant.
func (s *Store) Memberships(ctx context.Context, tenant string) ([]Membership, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.id,a.name,json_group_array(r.role ORDER BY r.role)
    FROM service_account_tenant_roles r JOIN service_accounts a ON a.id=r.service_account_id
    WHERE r.tenant_id=? GROUP BY a.id ORDER BY a.name`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []Membership{}
	for rows.Next() {
		var m Membership
		var roles []byte
		if err := rows.Scan(&m.AccountID, &m.Name, &roles); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(roles, &m.Roles); err != nil {
			return nil, err
		}
		result = append(result, m)
	}
	return result, rows.Err()
}

// MembershipAccess specifies which parts of a grant the caller can change.
type MembershipAccess struct {
	Admin     bool
	Operators bool
}

var ErrGrantDenied = errors.New("unauthorized membership change")

// ReplaceMembership changes one account in one tenant. Empty roles revoke access.
func (s *Store) ReplaceMembership(ctx context.Context, tenant, accountID string, roles []string, access MembershipAccess) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM service_accounts WHERE id=?) AND EXISTS(SELECT 1 FROM tenants WHERE id=?)`, accountID, tenant).Scan(&exists); err != nil {
		return mapSQLError(err)
	}
	if !exists {
		return ErrNotFound
	}
	// Compare within the write transaction. A stale full replacement must
	// never remove a grant the caller cannot edit, including on DELETE.
	current, err := collectStrings(tx.QueryContext(ctx, `SELECT role FROM service_account_tenant_roles WHERE service_account_id=? AND tenant_id=?`, accountID, tenant))
	if err != nil {
		return mapSQLError(err)
	}
	for _, role := range slices.Concat(current, roles) {
		if slices.Contains(current, role) == slices.Contains(roles, role) {
			continue
		}
		if (role == "tenant_admin" && !access.Admin) || (role != "tenant_admin" && !access.Operators) {
			return ErrGrantDenied
		}
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM service_account_tenant_roles WHERE service_account_id=? AND tenant_id=?`, accountID, tenant); err != nil {
		return err
	}
	for _, role := range roles {
		if _, err = tx.ExecContext(ctx, `INSERT INTO service_account_tenant_roles(service_account_id,tenant_id,role) VALUES(?,?,?)`, accountID, tenant, role); err != nil {
			return mapSQLError(err)
		}
	}
	return tx.Commit()
}

// DirectoryTenants intersects ephemeral directory grants with existing tenants.
// Directory users never acquire persistent local memberships.
func (s *Store) DirectoryTenants(ctx context.Context, admin bool, grants map[string][]string, id string) ([]Tenant, error) {
	data, err := json.Marshal(grants)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT t.id,t.name,t.description,t.created_at,t.updated_at,
 (SELECT count(*) FROM agent_credentials WHERE tenant_id=t.id),coalesce(g.value,'[]')
 FROM tenants t LEFT JOIN json_each(?) g ON t.id=g.key
 WHERE (? OR g.key IS NOT NULL) AND (?='' OR t.id=?) ORDER BY t.name`, string(data), admin, id, id)
	if err != nil {
		return nil, mapSQLError(err)
	}
	defer rows.Close()
	result := []Tenant{}
	for rows.Next() {
		t, err := scanTenant(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, t)
	}
	return result, rows.Err()
}
