package keysmith_test

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/xraph/keysmith"
	"github.com/xraph/keysmith/key"
	"github.com/xraph/keysmith/rotation"
	"github.com/xraph/keysmith/store/memory"
)

// failureRecorder keeps what a hook that logs its arguments would write.
type failureRecorder struct{ hints, errs []string }

func (*failureRecorder) Name() string { return "failure-recorder" }

func (f *failureRecorder) OnKeyValidationFailed(_ context.Context, hint string, err error) error {
	f.hints, f.errs = append(f.hints, hint), append(f.errs, err.Error())
	return nil
}

func TestValidationFailedHookNeverGetsTheRawKey(t *testing.T) {
	rec := &failureRecorder{}
	s := memory.New()
	eng, ctx := newEngine(t, s, keysmith.WithExtension(rec))

	suspended := mustCreate(t, eng, ctx, nil)
	require.NoError(t, eng.SuspendKey(ctx, suspended.Key.ID))
	revoked := mustCreate(t, eng, ctx, nil)
	require.NoError(t, eng.RevokeKey(ctx, revoked.Key.ID, "gone"))
	deleted := mustCreate(t, eng, ctx, nil)
	_, err := eng.RotateKey(ctx, deleted.Key.ID, rotation.ReasonManual)
	require.NoError(t, err)
	require.NoError(t, s.Keys().Delete(ctx, deleted.Key.ID))
	other, _ := newEngine(t, memory.New())
	unknown := mustCreate(t, other, ctx, nil)

	for name, r := range map[string]*key.CreateResult{
		"suspended": suspended, "revoked": revoked, "deleted inside a grace window": deleted, "unknown": unknown,
	} {
		rec.hints, rec.errs = nil, nil
		_, err := eng.ValidateKey(ctx, r.RawKey)
		require.Error(t, err, name)
		require.Len(t, rec.hints, 1, name)
		// Compared by hand: a failure must not print the key either.
		assert.False(t, strings.Contains(rec.hints[0]+rec.errs[0], r.RawKey), "%s: the hook got the raw key", name)
		assert.Equal(t, "sk_live_…"+r.RawKey[len(r.RawKey)-4:], rec.hints[0], name)
	}
}

// What fails validation is whatever the client sent, so the hint cannot
// assume it looks like a key.
func TestValidationFailedHookHint(t *testing.T) {
	random := strings.Repeat("0123456789abcdef", 4)
	for name, tc := range map[string]struct{ raw, want string }{
		"default format":           {"sk_" + "test_" + random, "sk_test_…cdef"},
		"prefix with underscore":   {"my_app_" + "staging_" + random, "my_app_staging_…cdef"},
		"unknown environment":      {"sk_" + "qa_" + random, "…cdef"},
		"no format, long":          {random, "…cdef"},
		"a password with the word": {"hunter2_live_pass", "…"},
		"short":                    {"hunter2", "…"},
		"shorter than the hint":    {"abc", "…"},
		"empty":                    {"", "…"},
		"multi-byte tail":          {strings.Repeat("é", 32), "…éééé"},
		"huge prefix":              {strings.Repeat("x", 64) + "_live_" + random, "…cdef"},
		"control characters":       {"sk\n_" + "live_" + random, "…cdef"},
		"control characters, tail": {random + "\nabc", "…"},
	} {
		rec := &failureRecorder{}
		eng, ctx := newEngine(t, memory.New(), keysmith.WithExtension(rec))
		_, err := eng.ValidateKey(ctx, tc.raw)
		require.ErrorIs(t, err, keysmith.ErrInvalidKey, name)
		assert.Equal(t, []string{tc.want}, rec.hints, name)
	}
}
