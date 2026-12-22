package extension

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xraph/forge"

	"github.com/xraph/keysmith"
	"github.com/xraph/keysmith/store/memory"
)

func TestExtensionServesListRoutesUnderTheBasePath(t *testing.T) {
	app := forge.New(forge.WithAppName("keysmith-routes-test"), forge.WithAppLogger(forge.NewNoopLogger()))
	require.NoError(t, New(WithEngineOptions(keysmith.WithStore(memory.New()))).Register(app))

	rec := httptest.NewRecorder()
	app.Router().Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/keysmith/v1/keys", nil))
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body)
	assert.JSONEq(t, `[]`, rec.Body.String())
}

// A route the app already serves stops the registration instead of leaving
// that keysmith route out in silence.
func TestExtensionReportsRoutesItCannotRegister(t *testing.T) {
	app := forge.New(forge.WithAppName("keysmith-routes-test"), forge.WithAppLogger(forge.NewNoopLogger()))
	require.NoError(t, app.Router().GET("/keysmith/v1/keys", func(forge.Context) error { return nil }))

	err := New(WithEngineOptions(keysmith.WithStore(memory.New()))).Register(app)
	require.ErrorContains(t, err, "/keysmith/v1/keys")
}
