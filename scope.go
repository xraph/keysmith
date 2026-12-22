package keysmith

import (
	"context"

	"github.com/xraph/keysmith/internal/tenantctx"
)

// WithTenant sets the tenant scope on the context for standalone usage
// (without Forge). This is the non-Forge equivalent of forge.Scope.
//
// Once a context carries a tenant, from here or from a forge.Scope, the
// engine keeps every management call inside it: a key, policy or scope of
// another tenant reads as not found, and lists leave it out. An empty
// tenantID (or a Scope without an org) reaches only rows without a tenant.
//
// A context that carries neither is not checked. That is for trusted
// in-process code such as a scheduled job, so never pass the engine a request
// context you haven't put a tenant on.
func WithTenant(ctx context.Context, appID, tenantID string) context.Context {
	return tenantctx.With(ctx, appID, tenantID)
}
