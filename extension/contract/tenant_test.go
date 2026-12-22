package contract

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/xraph/forge"
	dashauth "github.com/xraph/forge/extensions/dashboard/auth"
	dashcontract "github.com/xraph/forge/extensions/dashboard/contract"

	"github.com/xraph/keysmith/internal/storetest"
	"github.com/xraph/keysmith/policy"
	"github.com/xraph/keysmith/store"
	"github.com/xraph/keysmith/usage"
)

func user(claims map[string]any) dashcontract.Principal {
	return dashcontract.Principal{User: &dashauth.UserInfo{Subject: "user_1"}, Claims: claims}
}

func codeOf(t *testing.T, err error) dashcontract.ErrorCode {
	t.Helper()
	var ce *dashcontract.Error
	require.ErrorAs(t, err, &ce)
	return ce.Code
}

// orgCtx carries the Scope authsome's middleware sets for a session with an
// active org.
func orgCtx(org string) context.Context {
	return forge.WithScope(context.Background(), forge.NewOrgScope("app_x", org))
}

// appOnlyCtx carries the Scope authsome's middleware sets for a session with
// no org.
func appOnlyCtx() context.Context {
	return forge.WithScope(context.Background(), forge.NewAppScope("app_x"))
}

func TestTenantFrom(t *testing.T) {
	bare := context.Background()
	withDefault := Deps{DefaultTenantID: "acme"}
	cases := []struct {
		name string
		ctx  context.Context
		p    dashcontract.Principal
		deps Deps
		want string
		code dashcontract.ErrorCode
	}{
		{"no user refuses even with a default", bare, dashcontract.Principal{}, withDefault, "", dashcontract.CodeUnauthenticated},
		{"no user refuses even with a scope org", orgCtx("org_1"), dashcontract.Principal{}, withDefault, "", dashcontract.CodeUnauthenticated},
		{"blank subject refuses", bare, dashcontract.Principal{User: &dashauth.UserInfo{Subject: "  "}}, withDefault, "", dashcontract.CodeUnauthenticated},
		{"claim wins over default", bare, user(map[string]any{"tenant_id": "globex"}), withDefault, "globex", ""},
		{"claim wins over scope org", orgCtx("org_1"), user(map[string]any{"tenant_id": "globex"}), withDefault, "globex", ""},
		{"empty claim refuses, never defaults", bare, user(map[string]any{"tenant_id": ""}), withDefault, "", dashcontract.CodePermissionDenied},
		{"empty claim refuses even with a scope org", orgCtx("org_1"), user(map[string]any{"tenant_id": ""}), withDefault, "", dashcontract.CodePermissionDenied},
		{"wrong-typed claim refuses", bare, user(map[string]any{"tenant_id": 42}), withDefault, "", dashcontract.CodePermissionDenied},
		{"wrong-typed claim refuses even with a scope org", orgCtx("org_1"), user(map[string]any{"tenant_id": 42}), Deps{}, "", dashcontract.CodePermissionDenied},
		{"nil claim refuses", bare, user(map[string]any{"tenant_id": nil}), withDefault, "", dashcontract.CodePermissionDenied},
		{"scope org wins over default", orgCtx("org_1"), user(nil), withDefault, "org_1", ""},
		{"scope org needs no default", orgCtx("org_1"), user(nil), Deps{}, "org_1", ""},
		{"app-only scope takes the default", appOnlyCtx(), user(nil), withDefault, "acme", ""},
		{"app-only scope and no default refuses", appOnlyCtx(), user(nil), Deps{}, "", dashcontract.CodePermissionDenied},
		{"absent claim takes the default", bare, user(nil), withDefault, "acme", ""},
		{"absent claim and no default refuses", bare, user(nil), Deps{}, "", dashcontract.CodePermissionDenied},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tenantFrom(tc.ctx, tc.p, tc.deps)
			if tc.code != "" {
				assert.Equal(t, tc.code, codeOf(t, err))
				assert.Empty(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestAppFromMayBeEmptyButNeverWrong(t *testing.T) {
	got, err := appFrom(user(nil), Deps{})
	require.NoError(t, err)
	assert.Empty(t, got)
	got, err = appFrom(user(nil), Deps{DefaultAppID: "app_1"})
	require.NoError(t, err)
	assert.Equal(t, "app_1", got)
	got, err = appFrom(user(map[string]any{"app_id": "app_2"}), Deps{DefaultAppID: "app_1"})
	require.NoError(t, err)
	assert.Equal(t, "app_2", got)
	_, err = appFrom(user(map[string]any{"app_id": 7}), Deps{DefaultAppID: "app_1"})
	assert.Equal(t, dashcontract.CodePermissionDenied, codeOf(t, err))
}

func TestAppFromEdges(t *testing.T) {
	// A present-but-empty claim refuses even when a default exists to fall back on.
	for _, deps := range []Deps{{}, {DefaultAppID: "app_1"}} {
		got, err := appFrom(user(map[string]any{"app_id": ""}), deps)
		assert.Equal(t, dashcontract.CodePermissionDenied, codeOf(t, err))
		assert.Empty(t, got)
	}
	// A claim of the wrong type refuses with no default too.
	got, err := appFrom(user(map[string]any{"app_id": 7}), Deps{})
	assert.Equal(t, dashcontract.CodePermissionDenied, codeOf(t, err))
	assert.Empty(t, got)
	// Absent with no default is the empty app, not an error.
	got, err = appFrom(user(map[string]any{"other": "x"}), Deps{})
	require.NoError(t, err)
	assert.Equal(t, "", got)
}

// The engine keeps every call inside the tenant its context names. When the
// contract's tenant comes from a claim or from config, the request's own
// Scope names another org or none, and the engine must be handed the
// contract's answer, for reads and writes by ID as well as for creates.
func TestHandlersHandTheEngineTheContractTenant(t *testing.T) {
	claim := user(map[string]any{"tenant_id": "t1"})
	for name, tc := range map[string]struct {
		ctx context.Context
		p   dashcontract.Principal
	}{
		"claim over another org's scope": {orgCtx("org_other"), claim},
		"claim over an app-only scope":   {appOnlyCtx(), claim},
		"config under an app-only scope": {appOnlyCtx(), principal()},
		"config without any scope":       {context.Background(), principal()},
	} {
		t.Run(name, func(t *testing.T) {
			storetest.Each(t, func(t *testing.T, s store.Store) {
				deps, eng := setup(t, s)
				mkScope(t, eng, "t1", "read", "")
				mkScope(t, eng, "t1", "spare", "")
				pol := &policy.Policy{Name: "std"}
				require.NoError(t, eng.CreatePolicy(tctx("t1"), pol))
				kid := create(t, eng, "t1", nil).Key.ID
				require.NoError(t, eng.RecordUsage(tctx("t1"), &usage.Record{KeyID: kid, TenantID: "t1", StatusCode: 200}))
				renamed := "renamed"
				ctx, p, one := tc.ctx, tc.p, keyIDRequest{ID: kid.String()}

				_, err := keysScopesAssignHandler(deps)(ctx, keysScopesRequest{ID: one.ID, Scopes: []string{"read"}}, p)
				require.NoError(t, err)
				_, err = keysScopesRemoveHandler(deps)(ctx, keysScopesRequest{ID: one.ID, Scopes: []string{"read"}}, p)
				require.NoError(t, err)
				rotated, err := keysRotateHandler(deps)(ctx, keysRotateRequest{ID: one.ID, Reason: "manual"}, p)
				require.NoError(t, err)
				assert.Len(t, rotated.PreviousKeys, 1)
				rotations, err := rotationsListHandler(deps)(ctx, rotationsListRequest{}, p)
				require.NoError(t, err)
				assert.Len(t, rotations.Items, 1)
				ended, err := keysEndGraceHandler(deps)(ctx, keysEndGraceRequest(one), p)
				require.NoError(t, err)
				assert.EqualValues(t, 1, ended.Closed)
				_, err = keysSuspendHandler(deps)(ctx, one, p)
				require.NoError(t, err)
				_, err = keysReactivateHandler(deps)(ctx, one, p)
				require.NoError(t, err)
				records, err := usageRecordsHandler(deps)(ctx, usageRecordsRequest{}, p)
				require.NoError(t, err)
				assert.Len(t, records.Items, 1)
				sum, err := overviewHandler(deps)(ctx, overviewRequest{}, p)
				require.NoError(t, err)
				assert.Len(t, sum.RecentKeys, 1)
				assert.Len(t, sum.RecentRotations, 1)
				_, err = keysRevokeHandler(deps)(ctx, keysRevokeRequest{ID: one.ID, Reason: "done"}, p)
				require.NoError(t, err)

				pols, err := policiesListHandler(deps)(ctx, pickerRequest{}, p)
				require.NoError(t, err)
				assert.Len(t, pols.Policies, 1)
				_, err = policiesUpdateHandler(deps)(ctx, policiesUpdateRequest{ID: pol.ID.String(), policyFields: policyFields{Name: &renamed}}, p)
				require.NoError(t, err)
				_, err = policiesDeleteHandler(deps)(ctx, policyIDRequest{ID: pol.ID.String()}, p)
				require.NoError(t, err)

				scs, err := scopesListHandler(deps)(ctx, pickerRequest{}, p)
				require.NoError(t, err)
				require.Len(t, scs.Scopes, 2)
				_, err = scopesDeleteHandler(deps)(ctx, scopesDeleteRequest{ID: scs.Scopes[1].ID}, p)
				require.NoError(t, err)
			})
		})
	}
}
