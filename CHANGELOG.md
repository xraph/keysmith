# Changelog

Notes for changes that need more than a commit subject. Every release's full commit list is on [GitHub](https://github.com/xraph/keysmith/releases).

## v1.10.0 (2026-12-22)

### Security

- **Tenants could reach each other's keys, policies and scopes by ID.** The engine loaded a row by ID and never compared its tenant with the caller's, so anyone who could call the admin API with a key's ID could read, suspend, revoke or rotate it, and rotating returns a working raw key. `GetKey`, `RotateKey`, `RevokeKey`, `EndGrace`, `SuspendKey`, `ReactivateKey`, `AssignScopes`, `RemoveScopes`, `GetPolicy`, `UpdatePolicy`, `DeletePolicy` and `DeleteScope` now answer another tenant's row with the same not-found error a missing one gets, and `CreateKey` does so for another tenant's policy. `ListKeys`, `ListPolicies`, `ListScopes`, `ListRotations`, `QueryUsage` and `AggregateUsage` stay inside the caller's tenant.
- **Raw keys were passed to `KeyValidationFailed` hooks.** A hook that logged its input wrote the secret to the logs, and a suspended key works again once it's reactivated. Hooks now get a hint such as `sk_live_…a3f8`. If a hook of yours logged that argument, treat the keys in those logs as exposed and rotate them.

### Fixed

- **Seven list routes were never served.** `GET /v1/keys`, `/v1/policies`, `/v1/scopes`, `/v1/usage`, `/v1/keys/:keyId/usage`, `/v1/keys/:keyId/usage/aggregate` and `/v1/keys/:keyId/rotations` answered 404 or 405, because forge refused to register them and the error was dropped. They answer a JSON array now, as documented. If you mount the REST API, check that your auth middleware covers these paths before you upgrade: they return data for the first time.
- `PUT /v1/policies/:policyId` answered 400 to every body.
- Optional fields were required. You can now create a key without `description` or `policy_id`, a policy with only a `name`, and a scope without `description` or `parent`, and revoke a key without a `reason`. The OpenAPI spec lists the same required fields the server does.
- Every route with a response body sent it twice, one JSON document after the other, and strict parsers refused it. The body is now one document.
- The rotate route ignored `grace_period`, so the previous key kept working for the default window even if you asked for `0s`. It's honoured now, and one that can't be parsed is a 400.
- Creating or updating a policy read a duration it couldn't parse as zero, so a typo in `max_key_lifetime` stored a policy with no cap. An unreadable or negative `rate_limit_window`, `max_key_lifetime`, `rotation_period` or `grace_period` is now a 400 that names the field. Policies already stored aren't changed, so check yours for a cap that reads `0s`.

### Changed

- `api.API.RegisterRoutes` returns an error, and the Forge extension's `Register` fails with it. `api.API.Handler` registers the routes once and panics if it can't. A route your app already serves under the same path used to be skipped in silence.
- `api.UpdatePolicyRequest` lists its fields instead of embedding `CreatePolicyRequest`.
- The caller's tenant is the one on the context, from `forge.Scope` or `keysmith.WithTenant`. A context that names an empty tenant (a Scope without an org, for example) reaches only rows without a tenant. A context that carries neither isn't checked, so scheduled jobs and other in-process code keep working. The HTTP API never counts as unchecked: a request without a tenant reaches only rows without one.
- A policy created without a tenant can no longer be attached to a tenant's key from a context that carries that tenant.
- `OnKeyValidationFailed(ctx, string, error)` keeps its signature, but the string is the hint. A hook that hashed or compared the raw key has to change.
- `UpdatePolicy` ignores `pol.TenantID` when the context carries a tenant, so an update can't move a policy.
- `RemoveScopes` returns `ErrKeyNotFound` for a missing key on every backend. Only mongo did before.
- The create and rotate routes answer known errors with their own status, such as 404 for a missing key, where they used to answer 500.
- The list filters have a new `NoTenant` field that asks for only the rows without a tenant. If you wrote your own store, honour it in `List`, `Count`, `Query` and `Aggregate`. Until you do, the engine drops the other rows from what your store returns, so a page can come back short.
