// File purpose: Tests canonical origin identity across request and policy inputs.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package destination

import (
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

// TestCanonicalOrigins equates alternate spellings of one approved destination.
func TestCanonicalOrigins(t *testing.T) {
	for _, raw := range []string{"https://EXAMPLE.com.:0443/path", "https://example.com/path"} {
		got, err := FromURL(raw)
		if err != nil || got != "https://example.com:443" {
			t.Fatalf("%s => %s %v", raw, got, err)
		}
	}
	for _, raw := range []string{"https://[::1]/", "https://user:pass@example.com/", "file:///etc/passwd", "https://bad_host/",
		"", "ftp://example.com/", "https://example.com:65536/", "https://-host/", "https://" + strings.Repeat("a", 254)} {
		if _, err := FromURL(raw); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}

func TestDestinationNetworks(t *testing.T) {
	approved := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}
	for ip, want := range map[string]bool{"10.20.0.1": true, "::ffff:10.20.0.1": true, "10.20.1.1": false} {
		addr := netip.MustParseAddr(ip)
		if PermittedAddress(addr, nil) || PermittedAddress(addr, approved) != want {
			t.Errorf("unexpected network policy for %s", ip)
		}
	}
	all := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	for _, ip := range []string{"0.0.0.0", "127.0.0.1", "::ffff:127.0.0.1", "169.254.1.2", "224.0.0.1", "239.255.0.1", "2001:db8::1"} {
		if PermittedAddress(netip.MustParseAddr(ip), all) {
			t.Errorf("a broad network exception permitted %s", ip)
		}
	}
}

// TestCanonicalIPv4Literal verifies origin authorization does not require DNS.
func TestCanonicalIPv4Literal(t *testing.T) {
	got, err := FromURL("http://10.20.1.5:8080/status")
	if err != nil || got != "http://10.20.1.5:8080" {
		t.Fatalf("FromURL() = %q, %v", got, err)
	}
}

// TestURLPortUsesSchemeDefaults keeps proxy policy and dialing on the same port.
func TestURLPortUsesSchemeDefaults(t *testing.T) {
	for raw, want := range map[string]string{
		"http://example.com/":       "80",
		"https://example.com/":      "443",
		"https://example.com:8443/": "8443",
		"http://192.0.2.1:8080":     "8080",
	} {
		parsed, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := URLPort(parsed); got != want {
			t.Errorf("URLPort(%s) = %q, want %q", raw, got, want)
		}
	}
}
