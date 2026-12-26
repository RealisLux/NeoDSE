// File purpose: Exercises OpenLDAP and AD filters, group grants and revalidation.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package auth

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/config"
	"github.com/RealisLux/NeoDSE/internal/store"
	"github.com/go-ldap/ldap/v3"
)

const (
	first  = "0123456789abcdef0123456789abcdef"
	second = "11111111111111111111111111111111"
	userDN = "uid=alice,dc=test"
)

type testDirectory struct {
	testing  *testing.T
	entries  []*ldap.Entry
	groups   map[string]bool
	indirect map[string]bool
	binds    []string
	filters  []string
}

func (c *testDirectory) Bind(dn, password string) error {
	c.binds = append(c.binds, dn)
	if dn == "cn=reader,dc=test" && password == "service" || dn == userDN && password == "pass" {
		return nil
	}
	return errors.New("bind failed")
}

func (c *testDirectory) Search(q *ldap.SearchRequest) (*ldap.SearchResult, error) {
	c.filters = append(c.filters, q.Filter)
	if q.Scope == ldap.ScopeWholeSubtree && q.BaseDN == "dc=test" && q.SizeLimit == 2 {
		return &ldap.SearchResult{Entries: c.entries}, nil
	}
	if q.Scope != ldap.ScopeBaseObject || q.DerefAliases != ldap.NeverDerefAliases {
		c.testing.Fatal("group search not restricted to exact DN")
	}
	inChain := q.Filter == "(member:1.2.840.113556.1.4.1941:="+ldap.EscapeFilter(c.entries[0].DN)+")"
	if c.groups[q.BaseDN] || (inChain && c.indirect[q.BaseDN]) {
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry(q.BaseDN, nil)}}, nil
	}
	return &ldap.SearchResult{}, nil
}

func fixture(t *testing.T) (*directory, *testDirectory) {
	t.Helper()
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("service\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.LDAP{Enabled: true, Type: "openldap", URL: "ldaps://directory.test", BindDN: "cn=reader,dc=test", BindPasswordFile: secret, UserBaseDN: "dc=test",
		Groups: []config.LDAPGroup{
			{DN: "cn=team,dc=test", Tenants: map[string][]string{first: {"viewer"}, second: {"tenant_admin"}}},
			{DN: "cn=editors,dc=test", Tenants: map[string][]string{first: {"viewer", "content_manager"}}},
			{DN: "cn=admins,dc=test", ControllerAdmin: true},
		}}
	p, err := NewDirectory(cfg, func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	return p.(*directory), &testDirectory{testing: t, entries: []*ldap.Entry{ldap.NewEntry(userDN, map[string][]string{"entryUUID": {"ca372fd6-62c5-4691-8969-7d5db216ba8c"}, "uid": {"alice"}})}, groups: map[string]bool{"cn=team,dc=test": true, "cn=editors,dc=test": true}}
}

func TestDirectoryGrants(t *testing.T) {
	d, c := fixture(t)
	a, err := d.resolve(c, "alice", "pass", "")
	if err != nil || a.admin || !slices.Equal(a.tenants[first], []string{"viewer", "content_manager"}) || !slices.Equal(a.tenants[second], []string{"tenant_admin"}) {
		t.Fatalf("unexpected grants: %+v %v", a, err)
	}
	if !slices.Equal(c.binds, []string{d.cfg.BindDN, userDN}) || c.filters[0] != "(uid=alice)" || c.filters[1] != "(member="+userDN+")" {
		t.Fatal(c.binds, c.filters)
	}
	now := time.Now()
	refresh := directorySession(func(_ context.Context, name, password, id string) (*directoryAccess, error) {
		if password != "" || id != a.id {
			t.Fatal("refresh retained password or lost subject")
		}
		return d.resolve(c, name, password, id)
	}, "alice", a, now)
	delete(c.groups, "cn=editors,dc=test")
	c.groups["cn=admins,dc=test"] = true
	before, err := refresh(t.Context(), now.Add(time.Second))
	if err != nil || before.ControllerAdmin {
		t.Fatal("wrong cached state")
	}
	after, err := refresh(t.Context(), now.Add(time.Minute))
	if err != nil || !after.ControllerAdmin || !slices.Equal(after.Grants[first], []string{"viewer"}) || c.binds[len(c.binds)-1] != d.cfg.BindDN {
		t.Fatal("membership refresh failed")
	}
	clear(c.groups)
	if _, err = refresh(t.Context(), now.Add(2*time.Minute)); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("unmapped identity retained access")
	}
}

func TestDirectoryIdentityAndFilters(t *testing.T) {
	d, c := fixture(t)
	d.cfg.MemberAttribute = "memberUid"
	a, err := d.resolve(c, "a*(b)", "pass", "")
	if err != nil || c.filters[0] != `(uid=a\2a\28b\29)` || c.filters[1] != "(memberUid=alice)" {
		t.Fatal(c.filters, err)
	}
	if _, err = d.resolve(c, "alice", "", ""); err == nil {
		t.Fatal("empty password accepted")
	}
	if _, err = d.resolve(c, "alice", "wrong", ""); err == nil {
		t.Fatal("bad password accepted")
	}
	c.entries = append(c.entries, c.entries[0])
	if _, err = d.resolve(c, "alice", "pass", ""); err == nil {
		t.Fatal("ambiguous username accepted")
	}
	d.cfg.Type = "ad"
	d.cfg.MemberAttribute = "member"
	c.entries = []*ldap.Entry{ldap.NewEntry(userDN, map[string][]string{"objectGUID": {string(make([]byte, 16))}, "accountExpires": {"9223372036854775807"}})}
	if _, err = d.resolve(c, "alice", "", a.id); err == nil {
		t.Fatal("identity replacement retained access")
	}
	c.filters = nil
	if _, err = d.resolve(c, "alice", "pass", ""); err != nil || !strings.Contains(c.filters[0], "(sAMAccountName=alice)") || !strings.Contains(c.filters[0], "userAccountControl:1.2.840.113556.1.4.803:=2") {
		t.Fatal("AD lookup", err, c.filters)
	}
	c.entries = []*ldap.Entry{ldap.NewEntry(userDN, map[string][]string{"objectGUID": {string(make([]byte, 16))}, "accountExpires": {"1"}})}
	if _, err = d.resolve(c, "alice", "pass", ""); err == nil {
		t.Fatal("expired AD user accepted")
	}
}

func TestADNestedGroupGrants(t *testing.T) {
	d, c := fixture(t)
	cfg := d.cfg
	cfg.Type = "ad"
	cfg.Groups[0].Nested = true
	p, err := NewDirectory(cfg, func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	d = p.(*directory)
	c.entries = []*ldap.Entry{ldap.NewEntry(userDN, map[string][]string{
		"objectGUID": {string(make([]byte, 16))}, "accountExpires": {"0"},
	})}
	// AD resolves Alice -> global group -> domain local groups. Both team and
	// admins contain the global group, but only team opts into nesting.
	c.indirect = map[string]bool{"cn=team,dc=test": true, "cn=admins,dc=test": true}
	delete(c.groups, "cn=team,dc=test")
	a, err := d.resolve(c, "alice", "pass", "")
	if err != nil {
		t.Fatal(err)
	}
	if a.admin || !slices.Equal(a.tenants[first], []string{"viewer", "content_manager"}) || !slices.Equal(a.tenants[second], []string{"tenant_admin"}) {
		t.Fatalf("unexpected combined grants: %+v", a)
	}
	if c.filters[3] != "(member="+userDN+")" {
		t.Fatal("administrator mapping inherited nested matching")
	}
	packet, err := ldap.CompileFilter(c.filters[1])
	if err != nil || packet.Tag != ldap.FilterExtensibleMatch {
		t.Fatalf("invalid AD matching rule: %v", err)
	}

	now := time.Now()
	refresh := directorySession(func(_ context.Context, name, password, id string) (*directoryAccess, error) {
		return d.resolve(c, name, password, id)
	}, "alice", a, now)
	delete(c.indirect, "cn=team,dc=test")
	current, err := refresh(t.Context(), now.Add(time.Minute))
	if err != nil || current.ControllerAdmin || len(current.Grants) != 1 || !slices.Equal(current.Grants[first], []string{"viewer", "content_manager"}) {
		t.Fatalf("nested revocation changed direct grants: %+v %v", current, err)
	}
	clear(c.groups)
	if _, err := refresh(t.Context(), now.Add(2*time.Minute)); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("indirect membership of a direct-only group retained access")
	}
}

func TestDirectoryConfiguration(t *testing.T) {
	d, _ := fixture(t)
	validate := func(role string) bool { return role != "controller_admin" }
	if p, err := NewDirectory(config.LDAP{}, validate); p != nil || err != nil {
		t.Fatal("disabled LDAP requires configuration")
	}
	for _, change := range []func(*config.LDAP){
		func(c *config.LDAP) { c.URL = "http://example.org" },
		func(c *config.LDAP) { c.URL = "ldaps://directory.test:0" },
		func(c *config.LDAP) { c.CAFile = "relative" },
		func(c *config.LDAP) { c.CAFile = c.BindPasswordFile }, // Not a PEM certificate.
		func(c *config.LDAP) { c.BindPasswordFile += ".missing" },
		func(c *config.LDAP) { c.URL = "ldap://user:password@example.org" },
		func(c *config.LDAP) { c.Type = "other" },
		func(c *config.LDAP) { c.MemberAttribute = "uid" },
		func(c *config.LDAP) { c.Groups = nil },
		func(c *config.LDAP) { c.Groups = []config.LDAPGroup{{DN: "cn=team,dc=test"}} },
		func(c *config.LDAP) {
			c.Groups = []config.LDAPGroup{{DN: "cn=team,dc=test", Tenants: map[string][]string{first: {}}}}
		},
		func(c *config.LDAP) {
			c.Groups = []config.LDAPGroup{{DN: "cn=team,dc=test", Nested: true, ControllerAdmin: true}}
		},
		func(c *config.LDAP) {
			c.Groups = []config.LDAPGroup{{DN: "cn=team,dc=test", Tenants: map[string][]string{first: {"controller_admin"}}}}
		},
		func(c *config.LDAP) { c.BindPasswordFile = "relative" },
	} {
		cfg := d.cfg
		change(&cfg)
		if _, err := NewDirectory(cfg, validate); err == nil {
			t.Fatal("bad LDAP configuration accepted")
		}
	}
	d.cfg.URL = "ldap://directory.test"
	p, err := NewDirectory(d.cfg, validate)
	if err != nil || !p.(*directory).startTLS || p.(*directory).tls.InsecureSkipVerify {
		t.Fatal("TLS upgrade not enforced")
	}
}

func TestCancelledDirectoryLogin(t *testing.T) {
	d, _ := fixture(t)
	d.address = "127.0.0.1:636"
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	session, err := d.Login(ctx, Credentials{Username: "alice", Password: "pass"}, time.Now())
	if session != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled login returned a session or unexpected error: %v", err)
	}
}

func TestProviderSelection(t *testing.T) {
	d, _ := fixture(t)
	cfg := config.Authentication{DisableLocal: true}
	if _, err := Providers(cfg, nil, nil); err == nil {
		t.Fatal("no sign-in method")
	}
	cfg.LDAP = d.cfg
	p, err := Providers(cfg, nil, func(string) bool { return true })
	if err != nil || len(p) != 1 || p[0].Method().ID != "ldap" {
		t.Fatal("LDAP-only selection", err)
	}
	cfg.LDAP.Enabled = false
	cfg.DisableLocal = false
	p, err = Providers(cfg, nil, nil)
	if err != nil || len(p) != 1 || p[0].Method().ID != "local" {
		t.Fatal("local-only selection", err)
	}
}
