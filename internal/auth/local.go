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
}

func (p Local) Method() Method {
	return Method{"local", "Local account", "password"}
}

func (p Local) Login(ctx context.Context, c Credentials, now time.Time) (Session, error) {
	version, err := p.Store.LoginLocal(ctx, c.Username, c.Password, now)
	if err != nil {
		return nil, err
	}
	return p.Session(version), nil
}

func (p Local) Session(version string) Session {
	return func(ctx context.Context, now time.Time) (Identity, error) {
		a, err := p.Store.LocalAuthority(ctx, version, now)
		return Identity{Authentication: a}, err
	}
}
