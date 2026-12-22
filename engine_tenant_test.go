package keysmith_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xraph/forge"

	"github.com/xraph/keysmith"
	"github.com/xraph/keysmith/id"
	"github.com/xraph/keysmith/internal/storetest"
	"github.com/xraph/keysmith/key"
	"github.com/xraph/keysmith/policy"
	"github.com/xraph/keysmith/rotation"
	"github.com/xraph/keysmith/scope"
	"github.com/xraph/keysmith/store"
	"github.com/xraph/keysmith/usage"
)

// outsiders are callers that must not reach a row of tenant t1. An app-only
// Scope names no org: it must read as "no tenant", never as "every tenant".
func outsiders() map[string]context.Context {
	return map[string]context.Context{
		"another tenant":           keysmith.WithTenant(context.Background(), "app", "t2"),
		"another org's scope":      forge.WithScope(context.Background(), forge.NewOrgScope("app", "t2")),
		"a scope without an org":   forge.WithScope(context.Background(), forge.NewAppScope("app")),
		"an explicit empty tenant": keysmith.WithTenant(context.Background(), "app", ""),
	}
}

func TestKeyOfAnotherTenantReadsAsMissing(t *testing.T) {
	storetest.Each(t, func(t *testing.T, s store.Store) {
		eng, ctx := newEngine(t, s)
		require.NoError(t, eng.CreateScope(ctx, &scope.Scope{Name: "read"}))
		require.NoError(t, eng.CreateScope(ctx, &scope.Scope{Name: "write"}))
		orig := mustCreate(t, eng, ctx, &keysmith.CreateKeyInput{
			Name: "k", Prefix: "sk", Environment: key.EnvLive, Scopes: []string{"read"},
		})
		kid := orig.Key.ID
		// An open grace window, so EndGrace has something to close.
		_, err := eng.RotateKey(ctx, kid, rotation.ReasonManual, keysmith.WithGrace(time.Hour))
		require.NoError(t, err)
		suspended := mustCreate(t, eng, ctx, nil).Key.ID
		require.NoError(t, eng.SuspendKey(ctx, suspended))
		before, err := s.Keys().Get(ctx, kid)
		require.NoError(t, err)

		for who, octx := range outsiders() {
			for op, call := range map[string]func(id.KeyID) error{
				"GetKey":     func(k id.KeyID) error { _, gerr := eng.GetKey(octx, k); return gerr },
				"RevokeKey":  func(k id.KeyID) error { return eng.RevokeKey(octx, k, "stolen") },
				"SuspendKey": func(k id.KeyID) error { return eng.SuspendKey(octx, k) },
				"RotateKey": func(k id.KeyID) error {
					res, rerr := eng.RotateKey(octx, k, rotation.ReasonManual)
					assert.Nil(t, res)
					return rerr
				},
				"EndGrace":     func(k id.KeyID) error { _, eerr := eng.EndGrace(octx, k); return eerr },
				"AssignScopes": func(k id.KeyID) error { return eng.AssignScopes(octx, k, []string{"write"}) },
				"RemoveScopes": func(k id.KeyID) error { return eng.RemoveScopes(octx, k, []string{"read"}) },
			} {
				foreign, missing := call(kid), call(id.NewKeyID())
				require.ErrorIs(t, foreign, keysmith.ErrKeyNotFound, "%s by %s", op, who)
				assert.EqualError(t, foreign, missing.Error(), "%s by %s tells a foreign key from a missing one", op, who)
			}
			assert.ErrorIs(t, eng.ReactivateKey(octx, suspended), keysmith.ErrKeyNotFound, "ReactivateKey by %s", who)
		}

		after, err := s.Keys().Get(ctx, kid)
		require.NoError(t, err)
		assert.Equal(t, before.Version, after.Version, "a refused call wrote the key")
		assert.Equal(t, key.StateActive, after.State)
		vr, err := eng.ValidateKey(ctx, orig.RawKey)
		require.NoError(t, err, "the previous key's window must still be open")
		assert.Equal(t, []string{"read"}, vr.Scopes)
		still, err := s.Keys().Get(ctx, suspended)
		require.NoError(t, err)
		assert.Equal(t, key.StateSuspended, still.State)
	})
}

// The owner keeps every operation, and so does in-process code whose context
// says nothing about a tenant, such as a scheduled job.
func TestKeyOperationsStillWorkForOwnerAndUnscopedCode(t *testing.T) {
	storetest.Each(t, func(t *testing.T, s store.Store) {
		eng, owner := newEngine(t, s)
		require.NoError(t, eng.CreateScope(owner, &scope.Scope{Name: "read"}))
		for who, ctx := range map[string]context.Context{
			"owner":          owner,
			"owner by scope": forge.WithScope(context.Background(), forge.NewOrgScope("app", "t1")),
			"unscoped code":  context.Background(),
		} {
			kid := mustCreate(t, eng, owner, nil).Key.ID
			k, err := eng.GetKey(ctx, kid)
			require.NoError(t, err, who)
			assert.Equal(t, "t1", k.TenantID)
			require.NoError(t, eng.AssignScopes(ctx, kid, []string{"read"}), who)
			require.NoError(t, eng.RemoveScopes(ctx, kid, []string{"read"}), who)
			_, err = eng.RotateKey(ctx, kid, rotation.ReasonManual)
			require.NoError(t, err, who)
			n, err := eng.EndGrace(ctx, kid)
			require.NoError(t, err, who)
			assert.EqualValues(t, 1, n, who)
			require.NoError(t, eng.SuspendKey(ctx, kid), who)
			require.NoError(t, eng.ReactivateKey(ctx, kid), who)
			require.NoError(t, eng.RevokeKey(ctx, kid, "done"), who)
		}
	})
}

func TestPolicyOfAnotherTenantReadsAsMissing(t *testing.T) {
	storetest.Each(t, func(t *testing.T, s store.Store) {
		eng, ctx := newEngine(t, s)
		pol := &policy.Policy{Name: "std", RateLimit: 5, RateLimitWindow: time.Minute}
		require.NoError(t, eng.CreatePolicy(ctx, pol))

		for who, octx := range outsiders() {
			_, err := eng.GetPolicy(octx, pol.ID)
			require.ErrorIs(t, err, keysmith.ErrPolicyNotFound, "GetPolicy by %s", who)

			// The caller fills in TenantID, so a forged one must not help.
			forged := *pol
			forged.RateLimit = 0
			require.ErrorIs(t, eng.UpdatePolicy(octx, &forged), keysmith.ErrPolicyNotFound, "UpdatePolicy by %s", who)
			forged.TenantID = "t2"
			require.ErrorIs(t, eng.UpdatePolicy(octx, &forged), keysmith.ErrPolicyNotFound, "UpdatePolicy by %s", who)

			require.ErrorIs(t, eng.DeletePolicy(octx, pol.ID), keysmith.ErrPolicyNotFound, "DeletePolicy by %s", who)

			_, err = eng.CreateKey(octx, &keysmith.CreateKeyInput{
				Name: "k", Prefix: "sk", Environment: key.EnvLive, PolicyID: &pol.ID,
			})
			require.ErrorIs(t, err, keysmith.ErrPolicyNotFound, "CreateKey by %s", who)
		}

		got, err := eng.GetPolicy(ctx, pol.ID)
		require.NoError(t, err)
		assert.Equal(t, "t1", got.TenantID)
		assert.Equal(t, 5, got.RateLimit)

		// The owner may use, update and delete it, and cannot move it.
		mustCreate(t, eng, ctx, &keysmith.CreateKeyInput{Name: "k", Prefix: "sk", Environment: key.EnvLive, PolicyID: &pol.ID})
		require.ErrorIs(t, eng.DeletePolicy(ctx, pol.ID), keysmith.ErrPolicyInUse)
		got.RateLimit, got.TenantID = 9, "t2"
		require.NoError(t, eng.UpdatePolicy(ctx, got))
		got, err = eng.GetPolicy(ctx, pol.ID)
		require.NoError(t, err)
		assert.Equal(t, 9, got.RateLimit)
		assert.Equal(t, "t1", got.TenantID)

		spare := &policy.Policy{Name: "spare"}
		require.NoError(t, eng.CreatePolicy(ctx, spare))
		require.NoError(t, eng.DeletePolicy(ctx, spare.ID))
	})
}

func TestDeleteScopeOfAnotherTenantReadsAsMissing(t *testing.T) {
	storetest.Each(t, func(t *testing.T, s store.Store) {
		eng, ctx := newEngine(t, s)
		sc := &scope.Scope{Name: "read"}
		require.NoError(t, eng.CreateScope(ctx, sc))
		for who, octx := range outsiders() {
			require.ErrorIs(t, eng.DeleteScope(octx, sc.ID), keysmith.ErrScopeNotFound, who)
		}
		require.NoError(t, eng.DeleteScope(ctx, sc.ID))
	})
}

// seedTenant writes one row of every kind in the tenant ctx speaks for.
func seedTenant(t *testing.T, eng *keysmith.Engine, ctx context.Context, tenant string) id.KeyID { //nolint:revive // same order as mustCreate
	t.Helper()
	kid := mustCreate(t, eng, ctx, nil).Key.ID
	require.NoError(t, eng.CreatePolicy(ctx, &policy.Policy{Name: "p"}))
	require.NoError(t, eng.CreateScope(ctx, &scope.Scope{Name: "s"}))
	_, err := eng.RotateKey(ctx, kid, rotation.ReasonManual)
	require.NoError(t, err)
	require.NoError(t, eng.RecordUsage(ctx, &usage.Record{KeyID: kid, TenantID: tenant, StatusCode: 200}))
	return kid
}

// countRows runs every list with the tenant the filter asks for and an
// optional key, and counts what comes back.
func countRows(t *testing.T, eng *keysmith.Engine, ctx context.Context, asked string, kid *id.KeyID) map[string]int { //nolint:revive // same order as mustCreate
	t.Helper()
	n := map[string]int{}
	recs, err := eng.ListRotations(ctx, &rotation.ListFilter{TenantID: asked, KeyID: kid})
	require.NoError(t, err)
	n["rotations"] = len(recs)
	us, err := eng.QueryUsage(ctx, &usage.QueryFilter{TenantID: asked, KeyID: kid})
	require.NoError(t, err)
	n["usage"] = len(us)
	aggs, err := eng.AggregateUsage(ctx, &usage.QueryFilter{TenantID: asked, KeyID: kid, Period: usage.PeriodDaily})
	require.NoError(t, err)
	n["aggregates"] = len(aggs)
	if kid != nil {
		return n
	}
	keys, err := eng.ListKeys(ctx, &key.ListFilter{TenantID: asked})
	require.NoError(t, err)
	n["keys"] = len(keys)
	pols, err := eng.ListPolicies(ctx, &policy.ListFilter{TenantID: asked})
	require.NoError(t, err)
	n["policies"] = len(pols)
	scs, err := eng.ListScopes(ctx, &scope.ListFilter{TenantID: asked})
	require.NoError(t, err)
	n["scopes"] = len(scs)
	return n
}

func TestListsStayInsideTheCallersTenant(t *testing.T) {
	storetest.Each(t, func(t *testing.T, s store.Store) {
		eng, t1 := newEngine(t, s)
		t2 := keysmith.WithTenant(context.Background(), "app", "t2")
		none := keysmith.WithTenant(context.Background(), "app", "")
		k1 := seedTenant(t, eng, t1, "t1")
		seedTenant(t, eng, t2, "t2")
		k0 := seedTenant(t, eng, none, "")

		each := func(rows int, withKey bool) map[string]int {
			m := map[string]int{"rotations": rows, "usage": rows, "aggregates": rows}
			if !withKey {
				m["keys"], m["policies"], m["scopes"] = rows, rows, rows
			}
			return m
		}
		assert.Equal(t, each(1, false), countRows(t, eng, t1, "", nil), "no tenant in the filter")
		assert.Equal(t, each(1, false), countRows(t, eng, t1, "t1", nil), "own tenant in the filter")
		assert.Equal(t, each(0, false), countRows(t, eng, t1, "t2", nil), "another tenant in the filter")
		assert.Equal(t, each(1, true), countRows(t, eng, t1, "", &k1), "own key")
		assert.Equal(t, each(0, true), countRows(t, eng, t2, "", &k1), "another tenant's key")

		// No tenant means the rows without one, not everybody's.
		assert.Equal(t, each(1, false), countRows(t, eng, none, "", nil), "caller without a tenant")
		assert.Equal(t, each(0, false), countRows(t, eng, none, "t1", nil), "caller without a tenant asks for t1")
		assert.Equal(t, each(1, true), countRows(t, eng, none, "", &k0), "caller without a tenant, own key")
		assert.Equal(t, each(0, true), countRows(t, eng, none, "", &k1), "caller without a tenant, t1's key")

		// In-process code that says nothing still sees what it asks for.
		assert.Equal(t, each(3, false), countRows(t, eng, context.Background(), "", nil), "unscoped code")
		assert.Equal(t, each(1, false), countRows(t, eng, context.Background(), "t2", nil), "unscoped code asks for t2")

		// The filter is the caller's and comes back as it went in.
		f := &key.ListFilter{}
		_, err := eng.ListKeys(t1, f)
		require.NoError(t, err)
		assert.Equal(t, key.ListFilter{}, *f)
		keys, err := eng.ListKeys(t1, nil)
		require.NoError(t, err)
		assert.Len(t, keys, 1, "a nil filter")
	})
}

// A host may record usage without a tenant. The key's owner still reads it by
// key, as before; nobody else does.
func TestUsageRecordedWithoutATenantIsReadThroughTheKey(t *testing.T) {
	storetest.Each(t, func(t *testing.T, s store.Store) {
		eng, ctx := newEngine(t, s)
		kid := mustCreate(t, eng, ctx, nil).Key.ID
		require.NoError(t, eng.RecordUsage(ctx, &usage.Record{KeyID: kid, StatusCode: 200}))

		recs, err := eng.QueryUsage(ctx, &usage.QueryFilter{KeyID: &kid})
		require.NoError(t, err)
		assert.Len(t, recs, 1)
		recs, err = eng.QueryUsage(keysmith.WithTenant(context.Background(), "app", "t2"), &usage.QueryFilter{KeyID: &kid})
		require.NoError(t, err)
		assert.Empty(t, recs)
	})
}
