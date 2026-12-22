// Package tenantctx reads and writes the tenant a context speaks for. The
// root package and the HTTP API share it, so both answer the same question
// the same way.
package tenantctx

import (
	"context"

	"github.com/xraph/forge"
)

type (
	ctxKeyApp    struct{}
	ctxKeyTenant struct{}
)

// Scope is the app and tenant a context speaks for.
type Scope struct {
	AppID    string
	TenantID string
	// Set is false when the context says nothing about a tenant: it has no
	// forge Scope and nobody called With. A forge Scope without an org is
	// Set with an empty TenantID. It names no tenant, which is not the same
	// as saying nothing.
	Set bool
}

// With puts the app and tenant on the context.
func With(ctx context.Context, appID, tenantID string) context.Context {
	ctx = context.WithValue(ctx, ctxKeyApp{}, appID)
	return context.WithValue(ctx, ctxKeyTenant{}, tenantID)
}

// From reads the scope. A forge Scope wins over With.
func From(ctx context.Context) Scope {
	if s, ok := forge.ScopeFrom(ctx); ok {
		return Scope{AppID: s.AppID(), TenantID: s.OrgID(), Set: true}
	}
	appID, _ := ctx.Value(ctxKeyApp{}).(string)
	tenantID, set := ctx.Value(ctxKeyTenant{}).(string)
	return Scope{AppID: appID, TenantID: tenantID, Set: set}
}

// Seal returns a context that always speaks for a tenant. One that says
// nothing comes back speaking for the empty tenant, so it reaches only rows
// without a tenant. Use it where the caller is a request and not trusted code.
func Seal(ctx context.Context) context.Context {
	if From(ctx).Set {
		return ctx
	}
	return With(ctx, "", "")
}
