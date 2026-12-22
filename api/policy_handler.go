package api

import (
	"fmt"
	"net/http"
	"time"

	"github.com/xraph/forge"

	"github.com/xraph/keysmith/id"
	"github.com/xraph/keysmith/policy"
)

func (a *API) createPolicy(ctx forge.Context, req *CreatePolicyRequest) (*PolicyResponse, error) {
	durations, err := parsePolicyDurations(req.RateLimitWindow, req.MaxKeyLifetime, req.RotationPeriod, req.GracePeriod)
	if err != nil {
		return nil, err
	}

	pol := &policy.Policy{
		ID:              id.NewPolicyID(),
		Name:            req.Name,
		Description:     req.Description,
		RateLimit:       req.RateLimit,
		RateLimitWindow: durations.rateLimitWindow,
		BurstLimit:      req.BurstLimit,
		AllowedScopes:   req.AllowedScopes,
		AllowedIPs:      req.AllowedIPs,
		AllowedOrigins:  req.AllowedOrigins,
		MaxKeyLifetime:  durations.maxKeyLifetime,
		RotationPeriod:  durations.rotationPeriod,
		GracePeriod:     durations.gracePeriod,
		DailyQuota:      req.DailyQuota,
		MonthlyQuota:    req.MonthlyQuota,
		CreatedAt:       time.Now(),
		UpdatedAt:       time.Now(),
	}

	if err = a.eng.CreatePolicy(callerContext(ctx), pol); err != nil {
		return nil, mapStoreError(err)
	}

	resp := toPolicyResponse(pol)
	return nil, ctx.JSON(http.StatusCreated, resp)
}

func (a *API) getPolicy(ctx forge.Context, _ *GetPolicyRequest) (*PolicyResponse, error) {
	polID, err := id.ParsePolicyID(ctx.Param("policyId"))
	if err != nil {
		return nil, forge.BadRequest(fmt.Sprintf("invalid policy ID: %v", err))
	}

	pol, err := a.eng.GetPolicy(callerContext(ctx), polID)
	if err != nil {
		return nil, mapStoreError(err)
	}

	return toPolicyResponse(pol), nil
}

func (a *API) listPolicies(ctx forge.Context, req *ListPoliciesRequest) (*[]*PolicyResponse, error) {
	policies, err := a.eng.ListPolicies(callerContext(ctx), &policy.ListFilter{
		Limit:  defaultLimit(req.Limit),
		Offset: req.Offset,
	})
	if err != nil {
		return nil, fmt.Errorf("list policies: %w", err)
	}

	return listOf(policies, toPolicyResponse), nil
}

func (a *API) updatePolicy(ctx forge.Context, req *UpdatePolicyRequest) (*PolicyResponse, error) {
	polID, err := id.ParsePolicyID(ctx.Param("policyId"))
	if err != nil {
		return nil, forge.BadRequest(fmt.Sprintf("invalid policy ID: %v", err))
	}

	durations, err := parsePolicyDurations(req.RateLimitWindow, req.MaxKeyLifetime, req.RotationPeriod, req.GracePeriod)
	if err != nil {
		return nil, err
	}

	pol, err := a.eng.GetPolicy(callerContext(ctx), polID)
	if err != nil {
		return nil, mapStoreError(err)
	}

	pol.Name = req.Name
	pol.Description = req.Description
	pol.RateLimit = req.RateLimit
	pol.RateLimitWindow = durations.rateLimitWindow
	pol.BurstLimit = req.BurstLimit
	pol.AllowedScopes = req.AllowedScopes
	pol.AllowedIPs = req.AllowedIPs
	pol.AllowedOrigins = req.AllowedOrigins
	pol.MaxKeyLifetime = durations.maxKeyLifetime
	pol.RotationPeriod = durations.rotationPeriod
	pol.GracePeriod = durations.gracePeriod
	pol.DailyQuota = req.DailyQuota
	pol.MonthlyQuota = req.MonthlyQuota
	pol.UpdatedAt = time.Now()

	if err := a.eng.UpdatePolicy(callerContext(ctx), pol); err != nil {
		return nil, mapStoreError(err)
	}

	return toPolicyResponse(pol), nil
}

func (a *API) deletePolicy(ctx forge.Context, _ *DeletePolicyRequest) (*struct{}, error) {
	polID, err := id.ParsePolicyID(ctx.Param("policyId"))
	if err != nil {
		return nil, forge.BadRequest(fmt.Sprintf("invalid policy ID: %v", err))
	}

	if err := a.eng.DeletePolicy(callerContext(ctx), polID); err != nil {
		return nil, mapStoreError(err)
	}

	return nil, ctx.NoContent(http.StatusNoContent)
}
