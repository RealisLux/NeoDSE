// File purpose: Verifies local users and enrolls their initial password.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package auth

import (
	"context"
	"time"

	"github.com/RealisLux/NeoDSE/internal/store"
)

type Local struct {
	Store *store.Store
	Setup bool
}

func (p Local) Method() Method {
	if p.Setup {
		return Method{"setup", "Set up a local password", "setup"}
	}
	return Method{"local", "Local account", "password"}
}

func (p Local) Login(ctx context.Context, c Credentials, now time.Time) (Session, error) {
	if p.Setup != (c.Setup != "") {
		return nil, store.ErrNotFound
	}
	version, err := p.Store.LoginLocal(ctx, c.Username, c.Password, c.Setup, now)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, now time.Time) (Identity, error) {
		a, err := p.Store.LocalAuthority(ctx, version, now)
		return Identity{Authentication: a}, err
	}, nil
}
