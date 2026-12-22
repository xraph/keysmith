package api

import (
	"context"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/xraph/forge"

	"github.com/xraph/keysmith"
	"github.com/xraph/keysmith/internal/tenantctx"
)

// callerContext is the context a handler hands the engine. The engine trusts
// a context that says nothing about a tenant and lets it reach every row. A
// request never gets that: without a tenant it reaches only rows that have
// none.
func callerContext(ctx forge.Context) context.Context {
	return tenantctx.Seal(ctx.Context())
}

// mapStoreError converts keysmith sentinel errors to forge HTTP errors.
func mapStoreError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, keysmith.ErrKeyNotFound),
		errors.Is(err, keysmith.ErrPolicyNotFound),
		errors.Is(err, keysmith.ErrScopeNotFound),
		errors.Is(err, keysmith.ErrRotationNotFound):
		return forge.NotFound(err.Error())
	case errors.Is(err, keysmith.ErrInvalidKey):
		return forge.Unauthorized(err.Error())
	case errors.Is(err, keysmith.ErrKeyLifetimeExceeded):
		return forge.BadRequest(err.Error())
	case errors.Is(err, keysmith.ErrKeyExpired),
		errors.Is(err, keysmith.ErrKeyRevoked),
		errors.Is(err, keysmith.ErrKeySuspended),
		errors.Is(err, keysmith.ErrKeyInactive):
		return forge.Forbidden(err.Error())
	case errors.Is(err, keysmith.ErrRateLimited),
		errors.Is(err, keysmith.ErrQuotaExceeded):
		return forge.NewHTTPError(http.StatusTooManyRequests, err.Error())
	case errors.Is(err, keysmith.ErrPolicyInUse),
		errors.Is(err, keysmith.ErrPolicyNameTaken),
		errors.Is(err, keysmith.ErrScopeNameTaken),
		errors.Is(err, keysmith.ErrScopeHasChildren),
		errors.Is(err, keysmith.ErrScopeAllowedByPolicy),
		errors.Is(err, keysmith.ErrInvalidStateTransition),
		errors.Is(err, keysmith.ErrKeyConflict):
		return forge.NewHTTPError(http.StatusConflict, err.Error())
	case errors.Is(err, keysmith.ErrIPNotAllowed),
		errors.Is(err, keysmith.ErrOriginNotAllowed),
		errors.Is(err, keysmith.ErrScopeNotAllowed):
		return forge.Forbidden(err.Error())
	default:
		return err
	}
}

// listOf maps rows to their API shape. It returns a pointer because forge
// refuses to register a handler whose response type isn't one; the body is
// still a JSON array, and an empty one for no rows.
func listOf[T, R any](rows []T, toResponse func(T) R) *[]R {
	out := make([]R, len(rows))
	for i, row := range rows {
		out[i] = toResponse(row)
	}
	return &out
}

func defaultLimit(limit int) int {
	if limit <= 0 {
		return 50
	}
	if limit > 1000 {
		return 1000
	}
	return limit
}

// timeRange reads the after and before query parameters. One that does not
// parse is a 400: dropping it would answer with rows the caller asked to
// leave out.
func timeRange(after, before string) (from, to *time.Time, err error) {
	if from, err = timeParam("after", after); err != nil {
		return nil, nil, err
	}
	if to, err = timeParam("before", before); err != nil {
		return nil, nil, err
	}
	return from, to, nil
}

func timeParam(name, s string) (*time.Time, error) {
	if s == "" {
		return nil, nil //nolint:nilnil // no value and no error is a parameter left out
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil, forge.BadRequest(name + " must be an RFC 3339 timestamp such as 2024-01-31T23:59:59Z")
	}
	return &t, nil
}

// durationParam reads a duration field: a Go duration, or whole days or weeks
// as in 30d and 2w. An empty string is zero. One that does not parse, is
// negative or is too long to hold is a 400: reading it as zero would lift the
// limit the caller asked for.
func durationParam(name, s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	if d, err := time.ParseDuration(s); err == nil && d >= 0 {
		return d, nil
	}
	for suffix, unit := range map[string]time.Duration{"d": 24 * time.Hour, "w": 7 * 24 * time.Hour} {
		count, ok := strings.CutSuffix(s, suffix)
		if !ok {
			continue
		}
		n, err := strconv.ParseInt(count, 10, 64)
		if err == nil && n >= 0 && n <= math.MaxInt64/int64(unit) {
			return time.Duration(n) * unit, nil
		}
	}
	return 0, forge.BadRequest(name + " must be a duration such as 90s, 24h, 30d or 0s")
}

// policyDurations are the duration fields that creating and updating a policy
// share.
type policyDurations struct {
	rateLimitWindow, maxKeyLifetime, rotationPeriod, gracePeriod time.Duration
}

func parsePolicyDurations(rateLimitWindow, maxKeyLifetime, rotationPeriod, gracePeriod string) (policyDurations, error) {
	var d policyDurations
	for _, f := range []struct {
		name, value string
		dst         *time.Duration
	}{
		{"rate_limit_window", rateLimitWindow, &d.rateLimitWindow},
		{"max_key_lifetime", maxKeyLifetime, &d.maxKeyLifetime},
		{"rotation_period", rotationPeriod, &d.rotationPeriod},
		{"grace_period", gracePeriod, &d.gracePeriod},
	} {
		parsed, err := durationParam(f.name, f.value)
		if err != nil {
			return policyDurations{}, err
		}
		*f.dst = parsed
	}
	return d, nil
}
