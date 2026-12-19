// File purpose: Resolves opaque API tokens without retaining the bearer secret.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/RealisLux/NeoDSE/internal/store"
)

type Token struct{ Store *store.Store }

func (Token) Method() Method { return Method{"token", "API token", "token"} }

func (p Token) Login(_ context.Context, c Credentials, _ time.Time) (Session, error) {
	raw, ok := strings.CutPrefix(c.Password, "nds_")
	id, secret, found := strings.Cut(raw, "_")
	if !ok || !found || len(id) != 32 || len(secret) != 64 {
		return nil, store.ErrNotFound
	}
	if _, err := hex.DecodeString(id + secret); err != nil {
		return nil, store.ErrNotFound
	}
	// A substring would keep the entire bearer credential alive.
	id = strings.Clone(id)
	digest := sha256.Sum256([]byte(c.Password))
	return func(ctx context.Context, now time.Time) (Identity, error) {
		a, err := p.Store.AuthenticateAccountDigest(ctx, id, digest, now)
		return Identity{Authentication: a}, err
	}, nil
}
