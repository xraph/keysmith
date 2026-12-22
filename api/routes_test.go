package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xraph/forge"

	"github.com/xraph/keysmith"
	"github.com/xraph/keysmith/id"
	"github.com/xraph/keysmith/store/memory"
	"github.com/xraph/keysmith/usage"
)

// listRoutes are the routes that answer a JSON array.
var listRoutes = []string{
	"/v1/keys",
	"/v1/policies",
	"/v1/scopes",
	"/v1/usage",
	"/v1/keys/:keyId/usage",
	"/v1/keys/:keyId/usage/aggregate",
	"/v1/keys/:keyId/rotations",
}

func newTestEngine(t *testing.T) *keysmith.Engine {
	t.Helper()
	eng, err := keysmith.NewEngine(keysmith.WithStore(memory.New()))
	require.NoError(t, err)
	return eng
}

// call sends one request and decodes the whole body, so a body that holds
// more than one JSON document fails the test the way it fails a client.
func call[T any](t *testing.T, h http.Handler, method, path, body string, want int) T {
	t.Helper()
	rec := as(context.Background(), h, method, path, body)
	require.Equal(t, want, rec.Code, "%s %s: %s", method, path, rec.Body)
	var out T
	if want != http.StatusNoContent {
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), "%s %s: %s", method, path, rec.Body)
	}
	return out
}

func TestListRoutesAnswerAnEmptyArray(t *testing.T) {
	h := New(newTestEngine(t), nil).Handler()
	for _, route := range listRoutes {
		path := withParam(route, id.NewKeyID().String())
		rec := as(context.Background(), h, http.MethodGet, path, "")
		assert.Equal(t, http.StatusOK, rec.Code, "%s: %s", route, rec.Body)
		assert.JSONEq(t, `[]`, rec.Body.String(), route)
	}
}

func TestListRoutesReadTheirQuery(t *testing.T) {
	eng := newTestEngine(t)
	h := New(eng, nil).Handler()
	ctx := context.Background()

	pol := call[PolicyResponse](t, h, http.MethodPost, "/v1/policies", `{"name":"std"}`, http.StatusCreated)
	call[PolicyResponse](t, h, http.MethodPost, "/v1/policies", `{"name":"other"}`, http.StatusCreated)
	call[ScopeResponse](t, h, http.MethodPost, "/v1/scopes", `{"name":"read"}`, http.StatusCreated)
	call[ScopeResponse](t, h, http.MethodPost, "/v1/scopes", `{"name":"read:users","parent":"read"}`, http.StatusCreated)
	live := call[KeyCreateResponse](t, h, http.MethodPost, "/v1/keys",
		`{"name":"a","prefix":"sk","environment":"live","policy_id":"`+pol.ID+`"}`, http.StatusCreated)
	test := call[KeyCreateResponse](t, h, http.MethodPost, "/v1/keys",
		`{"name":"b","prefix":"sk","environment":"test"}`, http.StatusCreated)
	call[struct{}](t, h, http.MethodPost, "/v1/keys/"+test.Key.ID+"/suspend", "", http.StatusNoContent)
	for range 2 {
		call[KeyCreateResponse](t, h, http.MethodPost, "/v1/keys/"+live.Key.ID+"/rotate", `{"reason":"manual"}`, http.StatusOK)
	}
	keyID, err := id.ParseKeyID(live.Key.ID)
	require.NoError(t, err)
	for _, at := range []string{"2024-01-01T10:00:00Z", "2024-01-01T11:00:00Z", "2024-02-01T10:00:00Z"} {
		created, perr := time.Parse(time.RFC3339, at)
		require.NoError(t, perr)
		require.NoError(t, eng.Store().Usages().Record(ctx, &usage.Record{ID: id.NewUsageID(), KeyID: keyID, StatusCode: 200, CreatedAt: created}))
	}

	kid := "/v1/keys/" + live.Key.ID
	for path, want := range map[string]int{
		"/v1/keys":                      2,
		"/v1/keys?environment=live":     1,
		"/v1/keys?state=suspended":      1,
		"/v1/keys?policy_id=" + pol.ID:  1,
		"/v1/keys?limit=1":              1,
		"/v1/keys?offset=1":             1,
		"/v1/policies?limit=1":          1,
		"/v1/policies?limit=5&offset=1": 1,
		"/v1/scopes":                    2,
		"/v1/scopes?parent=read":        1,
		"/v1/usage":                     2,
		"/v1/usage?period=hourly":       3,
		"/v1/usage?period=monthly&after=2024-01-15T00:00:00Z": 1,
		kid + "/usage":                                      3,
		kid + "/usage?limit=2":                              2,
		kid + "/usage?before=2024-01-15T00:00:00Z":          2,
		kid + "/usage/aggregate":                            2,
		kid + "/usage/aggregate?period=hourly":              3,
		kid + "/usage/aggregate?after=2024-01-15T00:00:00Z": 1,
		kid + "/rotations":                                  2,
		kid + "/rotations?limit=1":                          1,
	} {
		assert.Len(t, call[[]json.RawMessage](t, h, http.MethodGet, path, "", http.StatusOK), want, path)
	}

	// A filter the server cannot read is refused. Dropping it would answer
	// with rows the caller asked to leave out.
	for _, path := range []string{
		"/v1/keys?policy_id=nope",
		"/v1/keys?limit=ten",
		"/v1/usage?after=yesterday",
		"/v1/usage?period=weekly",
		kid + "/usage?before=2024",
		kid + "/usage/aggregate?after=2024",
		kid + "/usage/aggregate?period=weekly",
	} {
		rec := as(ctx, h, http.MethodGet, path, "")
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", path, rec.Body)
	}
}

func TestUpdatePolicyRoute(t *testing.T) {
	h := New(newTestEngine(t), nil).Handler()
	pol := call[PolicyResponse](t, h, http.MethodPost, "/v1/policies",
		`{"name":"std","description":"d","rate_limit":5,"rate_limit_window":"1m"}`, http.StatusCreated)
	other := call[PolicyResponse](t, h, http.MethodPost, "/v1/policies", `{"name":"other"}`, http.StatusCreated)

	// The path names the policy. A body cannot point the update elsewhere.
	got := call[PolicyResponse](t, h, http.MethodPut, "/v1/policies/"+pol.ID,
		`{"PolicyID":"`+other.ID+`","name":"renamed","rate_limit":9,"rate_limit_window":"1h","allowed_ips":["10.0.0.0/8"],`+
			`"max_key_lifetime":"90d","daily_quota":100}`, http.StatusOK)
	assert.Equal(t, pol.ID, got.ID)

	stored := call[PolicyResponse](t, h, http.MethodGet, "/v1/policies/"+pol.ID, "", http.StatusOK)
	assert.Equal(t, "renamed", stored.Name)
	assert.Equal(t, 9, stored.RateLimit)
	assert.Equal(t, "1h0m0s", stored.RateLimitWindow)
	assert.Equal(t, []string{"10.0.0.0/8"}, stored.AllowedIPs)
	assert.Equal(t, "2160h0m0s", stored.MaxKeyLifetime)
	assert.Equal(t, int64(100), stored.DailyQuota)
	assert.Empty(t, stored.Description, "PUT replaces the policy, so a field left out is cleared")

	untouched := call[PolicyResponse](t, h, http.MethodGet, "/v1/policies/"+other.ID, "", http.StatusOK)
	assert.Equal(t, "other", untouched.Name)

	rec := as(context.Background(), h, http.MethodPut, "/v1/policies/"+pol.ID, `{"rate_limit":1}`)
	assert.Equal(t, http.StatusBadRequest, rec.Code, "a policy needs a name: %s", rec.Body)
	rec = as(context.Background(), h, http.MethodPut, "/v1/policies/"+pol.ID, `{"name":"other"}`)
	assert.Equal(t, http.StatusConflict, rec.Code, "another policy has the name: %s", rec.Body)
}

func TestOnlyRequiredFieldsAreRequired(t *testing.T) {
	h := New(newTestEngine(t), nil).Handler()

	call[PolicyResponse](t, h, http.MethodPost, "/v1/policies", `{"name":"std"}`, http.StatusCreated)
	call[ScopeResponse](t, h, http.MethodPost, "/v1/scopes", `{"name":"read"}`, http.StatusCreated)
	k := call[KeyCreateResponse](t, h, http.MethodPost, "/v1/keys", `{"name":"k","prefix":"sk","environment":"live"}`, http.StatusCreated)
	call[struct{}](t, h, http.MethodPost, "/v1/keys/"+k.Key.ID+"/revoke", `{}`, http.StatusNoContent)

	for path, bodies := range map[string][]string{
		"/v1/policies": {`{"description":"d"}`},
		"/v1/scopes":   {`{"description":"d"}`},
		"/v1/keys": {
			`{"prefix":"sk","environment":"live"}`,
			`{"name":"k","environment":"live"}`,
			`{"name":"k","prefix":"sk"}`,
		},
		"/v1/keys/" + k.Key.ID + "/rotate": {`{}`},
		"/v1/keys/validate":                {`{}`},
	} {
		for _, body := range bodies {
			rec := as(context.Background(), h, http.MethodPost, path, body)
			assert.Equal(t, http.StatusBadRequest, rec.Code, "%s %s: %s", path, body, rec.Body)
		}
	}
}

// Every route with a body answers exactly one JSON document.
func TestRoutesAnswerOneDocument(t *testing.T) {
	h := New(newTestEngine(t), nil).Handler()

	pol := call[PolicyResponse](t, h, http.MethodPost, "/v1/policies", `{"name":"std"}`, http.StatusCreated)
	call[PolicyResponse](t, h, http.MethodGet, "/v1/policies/"+pol.ID, "", http.StatusOK)
	call[PolicyResponse](t, h, http.MethodPut, "/v1/policies/"+pol.ID, `{"name":"std"}`, http.StatusOK)
	call[ScopeResponse](t, h, http.MethodPost, "/v1/scopes", `{"name":"read"}`, http.StatusCreated)
	k := call[KeyCreateResponse](t, h, http.MethodPost, "/v1/keys", `{"name":"k","prefix":"sk","environment":"live"}`, http.StatusCreated)
	call[KeyResponse](t, h, http.MethodGet, "/v1/keys/"+k.Key.ID, "", http.StatusOK)
	rotated := call[KeyCreateResponse](t, h, http.MethodPost, "/v1/keys/"+k.Key.ID+"/rotate", `{"reason":"manual"}`, http.StatusOK)
	valid := call[ValidationResponse](t, h, http.MethodPost, "/v1/keys/validate", `{"raw_key":"`+rotated.RawKey+`"}`, http.StatusOK)
	assert.True(t, valid.Valid)
}

func TestRotateRouteReadsTheGracePeriod(t *testing.T) {
	h := New(newTestEngine(t), nil).Handler()
	k := call[KeyCreateResponse](t, h, http.MethodPost, "/v1/keys", `{"name":"k","prefix":"sk","environment":"live"}`, http.StatusCreated)
	rotate := "/v1/keys/" + k.Key.ID + "/rotate"
	validate := func(raw string, want int) {
		t.Helper()
		rec := as(context.Background(), h, http.MethodPost, "/v1/keys/validate", `{"raw_key":"`+raw+`"}`)
		assert.Equal(t, want, rec.Code, rec.Body)
	}

	// A window nobody can read is refused before the key changes.
	for _, bad := range []string{"soon", "-1h", "1.5d"} {
		rec := as(context.Background(), h, http.MethodPost, rotate, `{"reason":"manual","grace_period":"`+bad+`"}`)
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", bad, rec.Body)
	}
	validate(k.RawKey, http.StatusOK)

	second := call[KeyCreateResponse](t, h, http.MethodPost, rotate, `{"reason":"scheduled","grace_period":"2d"}`, http.StatusOK)
	validate(k.RawKey, http.StatusOK)

	third := call[KeyCreateResponse](t, h, http.MethodPost, rotate, `{"reason":"compromise","grace_period":"0s"}`, http.StatusOK)
	validate(second.RawKey, http.StatusUnauthorized)
	validate(third.RawKey, http.StatusOK)

	records := call[[]RotationResponse](t, h, http.MethodGet, "/v1/keys/"+k.Key.ID+"/rotations", "", http.StatusOK)
	ttls := make([]string, len(records))
	for i, r := range records {
		ttls[i] = r.GraceTTL
	}
	assert.ElementsMatch(t, []string{"48h0m0s", "0s"}, ttls)
}

func TestRegistrationErrorsAreReported(t *testing.T) {
	eng := newTestEngine(t)

	router := forge.NewRouter()
	require.NoError(t, New(eng, nil).RegisterRoutes(router))
	require.Error(t, New(eng, nil).RegisterRoutes(router), "every route is taken")

	taken := forge.NewRouter()
	require.NoError(t, taken.GET("/v1/usage", func(forge.Context) error { return nil }))
	require.ErrorContains(t, New(eng, nil).RegisterRoutes(taken), "/v1/usage")

	conflicting := forge.NewRouter()
	require.NoError(t, conflicting.GET("/v1/usage", func(forge.Context) error { return nil }))
	assert.Panics(t, func() { New(eng, conflicting).Handler() })
}

func TestHandlerCanBeCalledTwice(t *testing.T) {
	a := New(newTestEngine(t), nil)
	a.Handler()
	call[[]KeyResponse](t, a.Handler(), http.MethodGet, "/v1/keys", "", http.StatusOK)
}

// A duration nobody can read used to be stored as zero, which for
// max_key_lifetime means no cap at all.
func TestPolicyRoutesRefuseUnreadableDurations(t *testing.T) {
	h := New(newTestEngine(t), nil).Handler()
	pol := call[PolicyResponse](t, h, http.MethodPost, "/v1/policies", `{"name":"std","max_key_lifetime":"90d"}`, http.StatusCreated)

	for _, field := range []string{"rate_limit_window", "max_key_lifetime", "rotation_period", "grace_period"} {
		// The last two are past what a duration can hold.
		for _, bad := range []string{"soon", "90", "1.5d", "d", "-1h", "200000d", "99999999999999999999w"} {
			body := `{"name":"new","` + field + `":"` + bad + `"}`
			for method, path := range map[string]string{
				http.MethodPost: "/v1/policies",
				http.MethodPut:  "/v1/policies/" + pol.ID,
			} {
				rec := as(context.Background(), h, method, path, body)
				assert.Equal(t, http.StatusBadRequest, rec.Code, "%s %s: %s", method, body, rec.Body)
				assert.Contains(t, rec.Body.String(), field, "%s %s", method, body)
			}
		}
	}

	policies := call[[]PolicyResponse](t, h, http.MethodGet, "/v1/policies", "", http.StatusOK)
	require.Len(t, policies, 1, "a refused create stores nothing")
	assert.Equal(t, "std", policies[0].Name)
	assert.Equal(t, "2160h0m0s", policies[0].MaxKeyLifetime, "a refused update changes nothing")

	// What the API answers, zeros included, can be sent back.
	got := call[PolicyResponse](t, h, http.MethodPut, "/v1/policies/"+pol.ID,
		`{"name":"std","rate_limit_window":"0s","max_key_lifetime":"2160h0m0s","rotation_period":"2w","grace_period":""}`, http.StatusOK)
	assert.Equal(t, "2160h0m0s", got.MaxKeyLifetime)
	assert.Equal(t, "336h0m0s", got.RotationPeriod)
}
