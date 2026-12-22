package keysmith

import (
	"context"
	"errors"

	"github.com/xraph/keysmith/id"
	"github.com/xraph/keysmith/internal/tenantctx"
	"github.com/xraph/keysmith/key"
	"github.com/xraph/keysmith/policy"
	"github.com/xraph/keysmith/scope"
	"github.com/xraph/keysmith/usage"
)

// owns reports whether the caller may reach a row of tenantID. A context that
// says nothing about a tenant is trusted in-process code and may reach any.
func owns(ctx context.Context, tenantID string) bool {
	sc := tenantctx.From(ctx)
	return !sc.Set || sc.TenantID == tenantID
}

// keyFor loads a key for the caller. A key of another tenant is
// ErrKeyNotFound, the same error a missing one gives, so its ID is never
// confirmed. Every by-ID key method goes through it.
func (e *Engine) keyFor(ctx context.Context, keyID id.KeyID) (*key.Key, error) {
	k, err := e.store.Keys().Get(ctx, keyID)
	if err != nil {
		return nil, err
	}
	if !owns(ctx, k.TenantID) {
		return nil, ErrKeyNotFound
	}
	return k, nil
}

// policyFor is keyFor for policies.
func (e *Engine) policyFor(ctx context.Context, polID id.PolicyID) (*policy.Policy, error) {
	pol, err := e.store.Policies().Get(ctx, polID)
	if err != nil {
		return nil, err
	}
	if !owns(ctx, pol.TenantID) {
		return nil, ErrPolicyNotFound
	}
	return pol, nil
}

// scopeFor is keyFor for scopes.
func (e *Engine) scopeFor(ctx context.Context, scopeID id.ScopeID) (*scope.Scope, error) {
	s, err := e.store.Scopes().Get(ctx, scopeID)
	if err != nil {
		return nil, err
	}
	if !owns(ctx, s.TenantID) {
		return nil, ErrScopeNotFound
	}
	return s, nil
}

// listFor runs a list for the caller. asked and noTenant point at the
// TenantID and NoTenant of a copy of the caller's filter. A caller with a
// tenant gets that tenant's rows whatever the filter says, and nothing when
// the filter names another tenant.
//
// Rows are checked again on the way out, because a store written before
// NoTenant existed ignores it and would answer with every tenant's rows.
func listFor[T any](ctx context.Context, asked *string, noTenant *bool, list func() ([]T, error), tenantOf func(T) string) ([]T, error) {
	sc := tenantctx.From(ctx)
	if !sc.Set {
		return list()
	}
	if *asked != "" && *asked != sc.TenantID {
		return nil, nil
	}
	*asked, *noTenant = sc.TenantID, sc.TenantID == ""
	rows, err := list()
	if err != nil {
		return nil, err
	}
	kept := make([]T, 0, len(rows))
	for _, r := range rows {
		if tenantOf(r) == sc.TenantID {
			kept = append(kept, r)
		}
	}
	return kept, nil
}

// usageFor is listFor for the usage reads. The host fills in a usage record's
// tenant and may leave it out, so for a key the caller owns the key is the
// boundary and the records' own tenant is not checked.
func usageFor[T any](ctx context.Context, e *Engine, filter *usage.QueryFilter, list func(*usage.QueryFilter) ([]T, error), tenantOf func(T) string) ([]T, error) {
	f := copyFilter(filter)
	if f.KeyID != nil && tenantctx.From(ctx).Set {
		_, err := e.keyFor(ctx, *f.KeyID)
		if err == nil {
			return list(f)
		}
		if !errors.Is(err, ErrKeyNotFound) {
			return nil, err
		}
	}
	return listFor(ctx, &f.TenantID, &f.NoTenant, func() ([]T, error) { return list(f) }, tenantOf)
}

// copyFilter copies a caller's filter so it can be narrowed. Nil is an empty
// filter.
func copyFilter[T any](f *T) *T {
	var c T
	if f != nil {
		c = *f
	}
	return &c
}
