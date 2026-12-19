// File purpose: Resolves temporary tenant permissions from LDAP group membership.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package auth

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/RealisLux/NeoDSE/internal/config"
	"github.com/RealisLux/NeoDSE/internal/store"
	"github.com/go-ldap/ldap/v3"
)

type directory struct {
	cfg             config.LDAP
	address, secret string
	tls             *tls.Config
	startTLS        bool
}

type directoryAccess struct {
	id      string
	admin   bool
	tenants map[string][]string
}

func validDN(value string) bool {
	dn, err := ldap.ParseDN(value)
	return err == nil && len(dn.RDNs) > 0
}

// NewDirectory validates all mappings before accepting any requests. Directory
// connectivity is checked at login so an outage never prevents local recovery.
func NewDirectory(cfg config.LDAP, validRole func(string) bool) (Provider, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "ldaps" && u.Scheme != "ldap") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("LDAP requires an ldaps:// or ldap:// (mandatory StartTLS) server address")
	}
	port := u.Port()
	if port == "" {
		port = "636"
		if u.Scheme == "ldap" {
			port = "389"
		}
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return nil, errors.New("invalid LDAP port")
	}
	if cfg.Type != "openldap" && cfg.Type != "ad" {
		return nil, errors.New("LDAP type must be openldap or ad")
	}
	if cfg.MemberAttribute == "" {
		cfg.MemberAttribute = "member"
	}
	if cfg.MemberAttribute != "member" && (cfg.Type == "ad" || (cfg.MemberAttribute != "uniqueMember" && cfg.MemberAttribute != "memberUid")) {
		return nil, errors.New("invalid LDAP group membership attribute")
	}
	if !validDN(cfg.UserBaseDN) || !validDN(cfg.BindDN) || len(cfg.Groups) == 0 || len(cfg.Groups) > 64 {
		return nil, errors.New("LDAP requires a bind DN, user base DN and 1–64 group mappings")
	}
	for _, g := range cfg.Groups {
		if g.Nested && cfg.Type != "ad" {
			return nil, errors.New("nested LDAP group membership requires type ad")
		}
		if !validDN(g.DN) || (!g.ControllerAdmin && len(g.Tenants) == 0) {
			return nil, errors.New("LDAP groups require a DN and explicit grants")
		}
		for id, roles := range g.Tenants {
			if _, err := hex.DecodeString(id); err != nil || len(id) != 32 || strings.ToLower(id) != id || len(roles) == 0 {
				return nil, errors.New("invalid LDAP tenant ID or empty grant")
			}
			for _, role := range roles {
				if !validRole(role) {
					return nil, errors.New("invalid LDAP tenant role")
				}
			}
		}
	}
	if !filepath.IsAbs(cfg.BindPasswordFile) {
		return nil, errors.New("LDAP requires an absolute bind_password_file")
	}
	raw, err := config.ReadPrivateFile(cfg.BindPasswordFile)
	if err != nil {
		return nil, errors.New("cannot read protected LDAP bind password file")
	}
	secret := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	if secret == "" || strings.ContainsAny(secret, "\r\n\x00") {
		return nil, errors.New("invalid LDAP bind password file")
	}
	tc := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		if !filepath.IsAbs(cfg.CAFile) {
			return nil, errors.New("LDAP ca_file must be absolute")
		}
		pem, err := config.ReadPrivateFile(cfg.CAFile)
		tc.RootCAs = x509.NewCertPool()
		if err != nil || !tc.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("cannot load protected LDAP CA file")
		}
	}
	return &directory{cfg: cfg, address: net.JoinHostPort(u.Hostname(), port), secret: secret, tls: tc, startTLS: u.Scheme == "ldap"}, nil
}

type directoryConn interface {
	Bind(string, string) error
	Search(*ldap.SearchRequest) (*ldap.SearchResult, error)
}

// A nonempty existing ID permits a service-only refresh of that same identity.
// A new login must prove possession of the user's password on this connection.
func (d *directory) lookup(ctx context.Context, name, password, existing string) (*directoryAccess, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", d.address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	transport := conn
	if !d.startTLS {
		secure := tls.Client(conn, d.tls)
		if err := secure.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		transport = secure
	}
	c := ldap.NewConn(transport, !d.startTLS)
	c.Start()
	defer c.Close()
	if d.startTLS {
		if err := c.StartTLS(d.tls); err != nil {
			return nil, err
		}
	}
	return d.resolve(c, name, password, existing)
}

func (d *directory) resolve(c directoryConn, name, password, existing string) (*directoryAccess, error) {
	if name == "" || (existing == "" && password == "") {
		return nil, store.ErrNotFound
	}
	if err := c.Bind(d.cfg.BindDN, d.secret); err != nil {
		return nil, err
	}
	filter := "(uid=" + ldap.EscapeFilter(name) + ")"
	attr := "entryUUID"
	if d.cfg.Type == "ad" {
		filter = "(&(objectCategory=person)(objectClass=user)(sAMAccountName=" + ldap.EscapeFilter(name) + ")(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
		attr = "objectGUID"
	}
	result, err := c.Search(ldap.NewSearchRequest(d.cfg.UserBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 5, false, filter, []string{attr, "uid", "accountExpires", "pwdAccountLockedTime"}, nil))
	if err != nil {
		return nil, err
	}
	if len(result.Entries) != 1 {
		return nil, store.ErrNotFound
	}
	user := result.Entries[0]
	ids := user.GetEqualFoldRawAttributeValues(attr)
	if !validDN(user.DN) || len(ids) != 1 || len(ids[0]) == 0 || user.GetEqualFoldAttributeValue("pwdAccountLockedTime") != "" {
		return nil, store.ErrNotFound
	}
	if d.cfg.Type == "ad" {
		expires, err := strconv.ParseInt(user.GetEqualFoldAttributeValue("accountExpires"), 10, 64)
		if len(ids[0]) != 16 || err != nil || (expires != 0 && expires/10000000-11644473600 <= time.Now().Unix()) {
			return nil, store.ErrNotFound
		}
	}
	key := sha256.Sum256(ids[0])
	access := &directoryAccess{id: "ldap-" + hex.EncodeToString(key[:16]), tenants: make(map[string][]string)}
	if existing != "" && existing != access.id {
		return nil, store.ErrNotFound
	}
	member := user.DN
	if d.cfg.MemberAttribute == "memberUid" {
		values := user.GetEqualFoldAttributeValues("uid")
		if len(values) != 1 || values[0] == "" {
			return nil, store.ErrNotFound
		}
		member = values[0]
	}
	// Ask the directory to apply its own matching rules at each exact group DN.
	// This also works without memberOf overlays and with large AD groups.
	escapedMember := ldap.EscapeFilter(member)
	directFilter := "(" + d.cfg.MemberAttribute + "=" + escapedMember + ")"
	for _, g := range d.cfg.Groups {
		groupFilter := directFilter
		if g.Nested {
			// AD's LDAP_MATCHING_RULE_IN_CHAIN follows member links from
			// this mapped group down to the user, including direct members.
			groupFilter = "(member:1.2.840.113556.1.4.1941:=" + escapedMember + ")"
		}
		found, err := c.Search(ldap.NewSearchRequest(g.DN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 5, false, groupFilter, []string{"1.1"}, nil))
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if len(found.Entries) != 1 {
			continue
		}
		access.admin = access.admin || g.ControllerAdmin
		for id, roles := range g.Tenants {
			for _, role := range roles {
				if !slices.Contains(access.tenants[id], role) {
					access.tenants[id] = append(access.tenants[id], role)
				}
			}
		}
	}
	if !access.admin && len(access.tenants) == 0 {
		return nil, store.ErrNotFound
	}
	if existing == "" {
		if err := c.Bind(user.DN, password); err != nil {
			return nil, store.ErrNotFound
		}
	}
	return access, nil
}

func (*directory) Method() Method { return Method{"ldap", "Directory (LDAP / AD)", "password"} }

func (d *directory) Login(ctx context.Context, c Credentials, now time.Time) (Session, error) {
	access, err := d.lookup(ctx, c.Username, c.Password, "")
	if err != nil {
		return nil, err
	}
	return directorySession(d.lookup, c.Username, access, now), nil
}

// Only the username, immutable directory identifier and current grants survive
// login. Concurrent requests for this session share one periodic refresh.
func directorySession(lookup func(context.Context, string, string, string) (*directoryAccess, error), name string, access *directoryAccess, checked time.Time) Session {
	var mu sync.Mutex
	return func(ctx context.Context, now time.Time) (Identity, error) {
		mu.Lock()
		defer mu.Unlock()
		if !now.Before(checked.Add(time.Minute)) {
			current, err := lookup(ctx, name, "", access.id)
			if err != nil {
				return Identity{}, err
			}
			access, checked = current, now
		}
		return Identity{Authentication: store.Authentication{AccountID: access.id, ControllerAdmin: access.admin}, Grants: access.tenants}, nil
	}
}
