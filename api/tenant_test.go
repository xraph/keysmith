package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xraph/forge"

	"github.com/xraph/keysmith"
	"github.com/xraph/keysmith/id"
	"github.com/xraph/keysmith/key"
	"github.com/xraph/keysmith/policy"
	"github.com/xraph/keysmith/rotation"
	"github.com/xraph/keysmith/scope"
	"github.com/xraph/keysmith/store/memory"
	"github.com/xraph/keysmith/usage"
)

func as(ctx context.Context, h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

type tenantFixture struct {
	api   *API
	h     http.Handler
	owner context.Context
	kid   string
	pid   string
	sid   string
}

func newTenantFixture(t *testing.T) tenantFixture {
	t.Helper()
	eng, err := keysmith.NewEngine(keysmith.WithStore(memory.New()))
	require.NoError(t, err)
	ctx := keysmith.WithTenant(context.Background(), "app", "t1")
	sc := &scope.Scope{Name: "read"}
	require.NoError(t, eng.CreateScope(ctx, sc))
	pol := &policy.Policy{Name: "std", RateLimit: 5, RateLimitWindow: time.Minute}
	require.NoError(t, eng.CreatePolicy(ctx, pol))
	k, err := eng.CreateKey(ctx, &keysmith.CreateKeyInput{Name: "k", Prefix: "sk", Environment: key.EnvLive})
	require.NoError(t, err)
	_, err = eng.RotateKey(ctx, k.Key.ID, rotation.ReasonManual)
	require.NoError(t, err)
	require.NoError(t, eng.RecordUsage(ctx, &usage.Record{KeyID: k.Key.ID, TenantID: "t1", StatusCode: 200}))
	a := New(eng, nil)
	return tenantFixture{
		api: a, h: a.Handler(), owner: ctx,
		kid: k.Key.ID.String(), pid: pol.ID.String(), sid: sc.ID.String(),
	}
}

// strangers are requests that may not see tenant t1. A request that carries
// no scope at all is one of them: over HTTP, silence is not permission.
func strangers() map[string]context.Context {
	return map[string]context.Context{
		"another tenant":         keysmith.WithTenant(context.Background(), "app", "t2"),
		"a scope without an org": forge.WithScope(context.Background(), forge.NewAppScope("app")),
		"no scope at all":        context.Background(),
	}
}

func TestHTTPByIDRoutesHideOtherTenants(t *testing.T) {
	f := newTenantFixture(t)
	routes := []struct{ method, path, body, own, missing string }{
		{http.MethodGet, "/v1/keys/%", "", f.kid, id.NewKeyID().String()},
		{http.MethodPost, "/v1/keys/%/rotate", `{"reason":"manual"}`, f.kid, id.NewKeyID().String()},
		{http.MethodPost, "/v1/keys/%/suspend", "", f.kid, id.NewKeyID().String()},
		{http.MethodPost, "/v1/keys/%/reactivate", "", f.kid, id.NewKeyID().String()},
		{http.MethodPost, "/v1/keys/%/scopes", `{"scopes":["read"]}`, f.kid, id.NewKeyID().String()},
		{http.MethodDelete, "/v1/keys/%/scopes", `{"scopes":["read"]}`, f.kid, id.NewKeyID().String()},
		{http.MethodGet, "/v1/policies/%", "", f.pid, id.NewPolicyID().String()},
		{http.MethodDelete, "/v1/policies/%", "", f.pid, id.NewPolicyID().String()},
		{http.MethodDelete, "/v1/scopes/%", "", f.sid, id.NewScopeID().String()},
		{http.MethodPost, "/v1/keys/%/revoke", `{"reason":"x"}`, f.kid, id.NewKeyID().String()},
	}
	for who, ctx := range strangers() {
		for _, r := range append(routes, struct{ method, path, body, own, missing string }{
			http.MethodDelete, "/v1/keys/%", "", f.kid, id.NewKeyID().String(),
		}) {
			foreign := as(ctx, f.h, r.method, strings.Replace(r.path, "%", r.own, 1), r.body)
			missing := as(ctx, f.h, r.method, strings.Replace(r.path, "%", r.missing, 1), r.body)
			assert.Equal(t, http.StatusNotFound, foreign.Code, "%s %s by %s: %s", r.method, r.path, who, foreign.Body)
			assert.Equal(t, missing.Code, foreign.Code, "%s %s by %s", r.method, r.path, who)
			assert.Equal(t, missing.Body.String(), foreign.Body.String(), "%s %s by %s", r.method, r.path, who)
		}
		rec := as(ctx, f.h, http.MethodPost, "/v1/keys",
			`{"name":"k","description":"d","prefix":"sk","environment":"live","policy_id":"`+f.pid+`"}`)
		assert.Equal(t, http.StatusNotFound, rec.Code, "create with a foreign policy by %s: %s", who, rec.Body)
	}
	// In this order the owner can run every one of them.
	for _, r := range routes {
		rec := as(f.owner, f.h, r.method, strings.Replace(r.path, "%", r.own, 1), r.body)
		assert.Less(t, rec.Code, 300, "%s %s by the owner: %s", r.method, r.path, rec.Body)
	}
}

// Mounted by hand: RegisterRoutes serves this handler, but forge's binder
// doesn't read the embedded CreatePolicyRequest and answers every body 400.
func TestHTTPUpdatePolicyHidesOtherTenants(t *testing.T) {
	f := newTenantFixture(t)
	router := forge.NewRouter()
	require.NoError(t, router.PUT("/policies/:policyId", func(c forge.Context) error {
		_, err := f.api.updatePolicy(c, &UpdatePolicyRequest{CreatePolicyRequest: CreatePolicyRequest{Name: "std", RateLimit: 9}})
		return err
	}))
	h := router.Handler()
	for who, ctx := range strangers() {
		foreign := as(ctx, h, http.MethodPut, "/policies/"+f.pid, "")
		missing := as(ctx, h, http.MethodPut, "/policies/"+id.NewPolicyID().String(), "")
		assert.Equal(t, http.StatusNotFound, foreign.Code, "%s: %s", who, foreign.Body)
		assert.Equal(t, missing.Body.String(), foreign.Body.String(), who)
	}
	rec := as(f.owner, h, http.MethodPut, "/policies/"+f.pid, "")
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body)
}

// The list handlers are mounted here by hand: they return slices, which
// forge's router refuses to register, so RegisterRoutes doesn't serve them.
func TestHTTPListHandlersStayInsideTheTenant(t *testing.T) {
	f := newTenantFixture(t)
	router := forge.NewRouter()
	handlers := map[string]func(forge.Context) error{
		"/keys":     func(c forge.Context) error { _, err := f.api.listKeys(c, &ListKeysRequest{}); return err },
		"/policies": func(c forge.Context) error { _, err := f.api.listPolicies(c, &ListPoliciesRequest{}); return err },
		"/scopes":   func(c forge.Context) error { _, err := f.api.listScopes(c, &ListScopesRequest{}); return err },
		"/usage":    func(c forge.Context) error { _, err := f.api.listUsage(c, &ListUsageRequest{}); return err },
		"/keys/:keyId/usage": func(c forge.Context) error {
			_, err := f.api.getKeyUsage(c, &GetKeyUsageRequest{})
			return err
		},
		"/keys/:keyId/usage/aggregate": func(c forge.Context) error {
			_, err := f.api.getKeyUsageAggregate(c, &GetKeyUsageAggregateRequest{})
			return err
		},
		"/keys/:keyId/rotations": func(c forge.Context) error {
			_, err := f.api.listRotations(c, &ListRotationsRequest{})
			return err
		},
	}
	for path, handler := range handlers {
		require.NoError(t, router.GET(path, handler), path)
	}
	h := router.Handler()
	rows := func(ctx context.Context, path string) int {
		rec := as(ctx, h, http.MethodGet, strings.Replace(path, ":keyId", f.kid, 1), "")
		require.Equal(t, http.StatusOK, rec.Code, "%s: %s", path, rec.Body)
		var out []json.RawMessage
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), path)
		return len(out)
	}
	for path := range handlers {
		assert.Equal(t, 1, rows(f.owner, path), "%s by the owner", path)
		for who, ctx := range strangers() {
			assert.Equal(t, 0, rows(ctx, path), "%s by %s", path, who)
		}
	}
}

// A host with no tenants at all sends no scope and writes rows without a
// tenant. Its admin API keeps working.
func TestHTTPWithoutTenantsStillWorks(t *testing.T) {
	eng, err := keysmith.NewEngine(keysmith.WithStore(memory.New()))
	require.NoError(t, err)
	h, ctx := New(eng, nil).Handler(), context.Background()

	_, err = eng.CreateKey(ctx, &keysmith.CreateKeyInput{Name: "k", Prefix: "sk", Environment: key.EnvLive})
	require.NoError(t, err)
	keys, err := eng.ListKeys(ctx, nil)
	require.NoError(t, err)
	require.Len(t, keys, 1)

	rec := as(ctx, h, http.MethodGet, "/v1/keys/"+keys[0].ID.String(), "")
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body)
	rec = as(ctx, h, http.MethodPost, "/v1/keys/"+keys[0].ID.String()+"/revoke", `{"reason":"x"}`)
	assert.Equal(t, http.StatusNoContent, rec.Code, rec.Body)
}
