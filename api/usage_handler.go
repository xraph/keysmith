package api

import (
	"errors"
	"fmt"

	"github.com/xraph/forge"

	"github.com/xraph/keysmith/id"
	"github.com/xraph/keysmith/usage"
)

func (a *API) getKeyUsage(ctx forge.Context, req *GetKeyUsageRequest) (*[]*UsageResponse, error) {
	keyID, err := id.ParseKeyID(ctx.Param("keyId"))
	if err != nil {
		return nil, forge.BadRequest(fmt.Sprintf("invalid key ID: %v", err))
	}

	after, before, err := timeRange(req.After, req.Before)
	if err != nil {
		return nil, err
	}

	records, err := a.eng.QueryUsage(callerContext(ctx), &usage.QueryFilter{
		KeyID:  &keyID,
		After:  after,
		Before: before,
		Limit:  defaultLimit(req.Limit),
		Offset: req.Offset,
	})
	if err != nil {
		return nil, fmt.Errorf("query usage: %w", err)
	}

	return listOf(records, toUsageResponse), nil
}

func (a *API) getKeyUsageAggregate(ctx forge.Context, req *GetKeyUsageAggregateRequest) (*[]*AggregationResponse, error) {
	keyID, err := id.ParseKeyID(ctx.Param("keyId"))
	if err != nil {
		return nil, forge.BadRequest(fmt.Sprintf("invalid key ID: %v", err))
	}

	after, before, err := timeRange(req.After, req.Before)
	if err != nil {
		return nil, err
	}

	aggs, err := a.eng.AggregateUsage(callerContext(ctx), &usage.QueryFilter{
		KeyID:  &keyID,
		Period: periodOrDefault(req.Period),
		After:  after,
		Before: before,
	})
	if err != nil {
		if errors.Is(err, usage.ErrInvalidPeriod) {
			return nil, forge.BadRequest(err.Error())
		}
		return nil, fmt.Errorf("aggregate usage: %w", err)
	}

	return listOf(aggs, toAggregationResponse), nil
}

func (a *API) listUsage(ctx forge.Context, req *ListUsageRequest) (*[]*AggregationResponse, error) {
	after, before, err := timeRange(req.After, req.Before)
	if err != nil {
		return nil, err
	}

	aggs, err := a.eng.AggregateUsage(callerContext(ctx), &usage.QueryFilter{
		Period: periodOrDefault(req.Period),
		After:  after,
		Before: before,
	})
	if err != nil {
		if errors.Is(err, usage.ErrInvalidPeriod) {
			return nil, forge.BadRequest(err.Error())
		}
		return nil, fmt.Errorf("list usage: %w", err)
	}

	return listOf(aggs, toAggregationResponse), nil
}

// periodOrDefault returns the requested aggregation period, or daily when the
// request did not name one.
func periodOrDefault(period string) string {
	if period == "" {
		return usage.PeriodDaily
	}
	return period
}
