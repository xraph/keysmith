package storetest_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/xraph/keysmith/id"
	"github.com/xraph/keysmith/internal/storetest"
	"github.com/xraph/keysmith/key"
	"github.com/xraph/keysmith/policy"
	"github.com/xraph/keysmith/store"
	"github.com/xraph/keysmith/usage"
)

// NoTenant narrows a count to the rows without a tenant, an empty TenantID
// alone matches every row, and TenantID wins when both are set. The engine's
// list tests cover the lists.
func TestNoTenantCounts(t *testing.T) {
	storetest.Each(t, func(t *testing.T, s store.Store) {
		ctx := context.Background()
		for _, tenant := range []string{"", "t1", "t1", "t2"} {
			k := newKey(tenant)
			require.NoError(t, s.Keys().Create(ctx, k))
			now := time.Now()
			pid := id.NewPolicyID()
			require.NoError(t, s.Policies().Create(ctx, &policy.Policy{
				ID: pid, TenantID: tenant, Name: pid.String(), CreatedAt: now, UpdatedAt: now,
			}))
			require.NoError(t, s.Usages().Record(ctx, &usage.Record{
				ID: id.NewUsageID(), KeyID: k.ID, TenantID: tenant, CreatedAt: now,
			}))
		}
		for _, tc := range []struct {
			tenant   string
			noTenant bool
			want     int64
		}{{"", true, 1}, {"", false, 4}, {"t1", false, 2}, {"t1", true, 2}} {
			n, err := s.Keys().Count(ctx, &key.ListFilter{TenantID: tc.tenant, NoTenant: tc.noTenant})
			require.NoError(t, err)
			assert.Equal(t, tc.want, n, "keys %+v", tc)
			n, err = s.Policies().Count(ctx, &policy.ListFilter{TenantID: tc.tenant, NoTenant: tc.noTenant})
			require.NoError(t, err)
			assert.Equal(t, tc.want, n, "policies %+v", tc)
			n, err = s.Usages().Count(ctx, &usage.QueryFilter{TenantID: tc.tenant, NoTenant: tc.noTenant})
			require.NoError(t, err)
			assert.Equal(t, tc.want, n, "usage %+v", tc)
		}
	})
}
