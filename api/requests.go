package api

import "time"

// forge's binder treats a field as required unless its tag says otherwise:
// a query parameter of any type has to be there, and a string in a body has
// to be non-empty. Every field a caller may leave out carries
// optional:"true", which also keeps it out of the OpenAPI spec's required
// list.
//
// The binder reads a body only when the request struct itself has a json
// field. It does not look inside an embedded struct, so requests don't embed.

// ── Key DTOs ──────────────────────────────────────

// CreateKeyRequest is the request for creating an API key.
type CreateKeyRequest struct {
	Name        string         `json:"name" description:"Human-readable key name"`
	Description string         `json:"description" optional:"true" description:"Optional description"`
	Prefix      string         `json:"prefix" description:"Key prefix (e.g., sk, pk)"`
	Environment string         `json:"environment" description:"Environment (live, test, staging)"`
	PolicyID    string         `json:"policy_id" optional:"true" description:"Optional policy ID to attach"`
	Scopes      []string       `json:"scopes" optional:"true" description:"Permission scopes to assign"`
	Metadata    map[string]any `json:"metadata" optional:"true" description:"Arbitrary metadata"`
	ExpiresAt   *time.Time     `json:"expires_at" optional:"true" description:"Optional expiration time"`
}

// ListKeysRequest is the request for listing keys.
type ListKeysRequest struct {
	Environment string `query:"environment" optional:"true" description:"Filter by environment"`
	State       string `query:"state" optional:"true" description:"Filter by state (active, suspended, revoked, expired)"`
	PolicyID    string `query:"policy_id" optional:"true" description:"Filter by policy ID"`
	Limit       int    `query:"limit" optional:"true" description:"Max results (default: 50)"`
	Offset      int    `query:"offset" optional:"true" description:"Number of results to skip"`
}

// GetKeyRequest is the request for fetching a single key.
type GetKeyRequest struct {
	KeyID string `path:"keyId" description:"Key ID"`
}

// DeleteKeyRequest is the request for deleting a key.
type DeleteKeyRequest struct {
	KeyID string `path:"keyId" description:"Key ID"`
}

// RotateKeyRequest is the request for rotating a key.
type RotateKeyRequest struct {
	KeyID       string `path:"keyId" description:"Key ID to rotate"`
	Reason      string `json:"reason" description:"Rotation reason (scheduled, manual, compromise, policy)"`
	GracePeriod string `json:"grace_period" optional:"true" description:"How long the previous key keeps working (e.g., 24h, 7d; 0s stops it at once). Default: the policy's grace period, else 24h"`
}

// RevokeKeyRequest is the request for revoking a key.
type RevokeKeyRequest struct {
	KeyID  string `path:"keyId" description:"Key ID to revoke"`
	Reason string `json:"reason" optional:"true" description:"Revocation reason"`
}

// ValidateKeyRequest is the request for validating a raw key.
type ValidateKeyRequest struct {
	RawKey string `json:"raw_key" description:"The raw API key to validate"`
}

// SuspendKeyRequest is the request for suspending a key.
type SuspendKeyRequest struct {
	KeyID string `path:"keyId" description:"Key ID"`
}

// ReactivateKeyRequest is the request for reactivating a key.
type ReactivateKeyRequest struct {
	KeyID string `path:"keyId" description:"Key ID"`
}

// ── Policy DTOs ───────────────────────────────────

// CreatePolicyRequest is the request for creating a policy.
type CreatePolicyRequest struct {
	Name            string   `json:"name" description:"Policy name"`
	Description     string   `json:"description" optional:"true" description:"Optional description"`
	RateLimit       int      `json:"rate_limit" optional:"true" description:"Max requests per window"`
	RateLimitWindow string   `json:"rate_limit_window" optional:"true" description:"Window duration (e.g., 1m, 1h)"`
	BurstLimit      int      `json:"burst_limit" optional:"true" description:"Burst allowance"`
	AllowedScopes   []string `json:"allowed_scopes" optional:"true" description:"Scopes this policy grants"`
	AllowedIPs      []string `json:"allowed_ips" optional:"true" description:"IP allowlist (CIDR)"`
	AllowedOrigins  []string `json:"allowed_origins" optional:"true" description:"Origin allowlist"`
	MaxKeyLifetime  string   `json:"max_key_lifetime" optional:"true" description:"Max key lifetime (e.g., 90d)"`
	RotationPeriod  string   `json:"rotation_period" optional:"true" description:"Suggested rotation period (e.g., 30d)"`
	GracePeriod     string   `json:"grace_period" optional:"true" description:"Rotated key grace period (e.g., 24h)"`
	DailyQuota      int64    `json:"daily_quota" optional:"true" description:"Max requests per day (0 = unlimited)"`
	MonthlyQuota    int64    `json:"monthly_quota" optional:"true" description:"Max requests per month (0 = unlimited)"`
}

// UpdatePolicyRequest is the request for updating a policy. It has the same
// fields as CreatePolicyRequest, and one left out is cleared.
type UpdatePolicyRequest struct {
	PolicyID        string   `path:"policyId" description:"Policy ID"`
	Name            string   `json:"name" description:"Policy name"`
	Description     string   `json:"description" optional:"true" description:"Optional description"`
	RateLimit       int      `json:"rate_limit" optional:"true" description:"Max requests per window"`
	RateLimitWindow string   `json:"rate_limit_window" optional:"true" description:"Window duration (e.g., 1m, 1h)"`
	BurstLimit      int      `json:"burst_limit" optional:"true" description:"Burst allowance"`
	AllowedScopes   []string `json:"allowed_scopes" optional:"true" description:"Scopes this policy grants"`
	AllowedIPs      []string `json:"allowed_ips" optional:"true" description:"IP allowlist (CIDR)"`
	AllowedOrigins  []string `json:"allowed_origins" optional:"true" description:"Origin allowlist"`
	MaxKeyLifetime  string   `json:"max_key_lifetime" optional:"true" description:"Max key lifetime (e.g., 90d)"`
	RotationPeriod  string   `json:"rotation_period" optional:"true" description:"Suggested rotation period (e.g., 30d)"`
	GracePeriod     string   `json:"grace_period" optional:"true" description:"Rotated key grace period (e.g., 24h)"`
	DailyQuota      int64    `json:"daily_quota" optional:"true" description:"Max requests per day (0 = unlimited)"`
	MonthlyQuota    int64    `json:"monthly_quota" optional:"true" description:"Max requests per month (0 = unlimited)"`
}

// ListPoliciesRequest is the request for listing policies.
type ListPoliciesRequest struct {
	Limit  int `query:"limit" optional:"true" description:"Max results (default: 50)"`
	Offset int `query:"offset" optional:"true" description:"Number of results to skip"`
}

// GetPolicyRequest is the request for fetching a single policy.
type GetPolicyRequest struct {
	PolicyID string `path:"policyId" description:"Policy ID"`
}

// DeletePolicyRequest is the request for deleting a policy.
type DeletePolicyRequest struct {
	PolicyID string `path:"policyId" description:"Policy ID"`
}

// ── Scope DTOs ────────────────────────────────────

// CreateScopeRequest is the request for creating a scope.
type CreateScopeRequest struct {
	Name        string `json:"name" description:"Scope name (e.g., read:users)"`
	Description string `json:"description" optional:"true" description:"Optional description"`
	Parent      string `json:"parent" optional:"true" description:"Parent scope (e.g., read)"`
}

// ListScopesRequest is the request for listing scopes.
type ListScopesRequest struct {
	Parent string `query:"parent" optional:"true" description:"Filter by parent scope"`
	Limit  int    `query:"limit" optional:"true" description:"Max results (default: 50)"`
	Offset int    `query:"offset" optional:"true" description:"Number of results to skip"`
}

// DeleteScopeRequest is the request for deleting a scope.
type DeleteScopeRequest struct {
	ScopeID string `path:"scopeId" description:"Scope ID"`
}

// AssignScopesRequest is the request for assigning scopes to a key.
type AssignScopesRequest struct {
	KeyID  string   `path:"keyId" description:"Key ID"`
	Scopes []string `json:"scopes" description:"Scope names to assign"`
}

// RemoveScopesRequest is the request for removing scopes from a key.
type RemoveScopesRequest struct {
	KeyID  string   `path:"keyId" description:"Key ID"`
	Scopes []string `json:"scopes" description:"Scope names to remove"`
}

// ── Usage DTOs ────────────────────────────────────

// GetKeyUsageRequest is the request for fetching key usage.
type GetKeyUsageRequest struct {
	KeyID  string `path:"keyId" description:"Key ID"`
	After  string `query:"after" optional:"true" description:"After timestamp (RFC 3339)"`
	Before string `query:"before" optional:"true" description:"Before timestamp (RFC 3339)"`
	Limit  int    `query:"limit" optional:"true" description:"Max results (default: 50)"`
	Offset int    `query:"offset" optional:"true" description:"Number of results to skip"`
}

// GetKeyUsageAggregateRequest is the request for aggregated usage.
type GetKeyUsageAggregateRequest struct {
	KeyID  string `path:"keyId" description:"Key ID"`
	Period string `query:"period" optional:"true" description:"Aggregation period (hourly, daily, monthly; default daily)"`
	After  string `query:"after" optional:"true" description:"After timestamp (RFC 3339)"`
	Before string `query:"before" optional:"true" description:"Before timestamp (RFC 3339)"`
}

// ListUsageRequest is the request for listing tenant-wide usage.
type ListUsageRequest struct {
	Period string `query:"period" optional:"true" description:"Aggregation period (hourly, daily, monthly; default daily)"`
	After  string `query:"after" optional:"true" description:"After timestamp (RFC 3339)"`
	Before string `query:"before" optional:"true" description:"Before timestamp (RFC 3339)"`
}

// ── Rotation DTOs ─────────────────────────────────

// ListRotationsRequest is the request for listing rotations.
type ListRotationsRequest struct {
	KeyID  string `path:"keyId" description:"Key ID"`
	Limit  int    `query:"limit" optional:"true" description:"Max results (default: 50)"`
	Offset int    `query:"offset" optional:"true" description:"Number of results to skip"`
}
