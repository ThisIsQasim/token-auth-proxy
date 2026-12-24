package jwtverify

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ThisIsQasim/token-auth-proxy/pkg/jwtverify/jwtverifytest"
)

func liveSource(idp *jwtverifytest.TestIDP, name string) Source {
	src := Source{Name: name, Issuer: idp.Issuer, JWKSURL: idp.JWKSURL}
	src.ApplyDefaults()
	return src
}

func validClaims(idp *jwtverifytest.TestIDP) jwt.MapClaims {
	return jwt.MapClaims{"iss": idp.Issuer, "sub": "ci", "exp": time.Now().Add(time.Hour).Unix()}
}

func TestRegistryVerify_ValidToken(t *testing.T) {
	idp := jwtverifytest.NewTestIDP(t)
	r := NewRegistry(testLogger())
	t.Cleanup(r.Close)

	res := r.Verify(t.Context(), []Source{liveSource(idp, "a")}, idp.Sign(t, validClaims(idp)), nil)
	require.Empty(t, res.Reason)
	assert.Equal(t, "a", res.Source.Name)
	assert.Equal(t, "ci", res.Claims["sub"])
}

func TestRegistryVerify_Refusals(t *testing.T) {
	idp := jwtverifytest.NewTestIDP(t)
	r := NewRegistry(testLogger())
	t.Cleanup(r.Close)
	sources := []Source{liveSource(idp, "a")}

	other := jwtverifytest.NewTestIDP(t, jwtverifytest.WithIssuer("https://other.example.com"))
	expired := validClaims(idp)
	expired["exp"] = time.Now().Add(-time.Hour).Unix()

	for _, tc := range []struct {
		name string
		raw  string
		want Reason
	}{
		{"not a token", "not-a-jwt", ReasonMalformedToken},
		{"unknown issuer", other.Sign(t, jwt.MapClaims{"iss": "https://other.example.com", "exp": time.Now().Add(time.Hour).Unix()}), ReasonUnknownIssuer},
		{"expired", idp.Sign(t, expired), ReasonExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := r.Verify(t.Context(), sources, tc.raw, nil)
			assert.Equal(t, tc.want, res.Reason)
			assert.Nil(t, res.Claims)
		})
	}
}

func TestRegistryVerify_CheckRefuses(t *testing.T) {
	idp := jwtverifytest.NewTestIDP(t)
	r := NewRegistry(testLogger())
	t.Cleanup(r.Close)

	res := r.Verify(t.Context(), []Source{liveSource(idp, "a")}, idp.Sign(t, validClaims(idp)),
		func(Source, jwt.MapClaims) Reason { return "denied" })
	assert.Equal(t, Reason("denied"), res.Reason)
}

// A shared issuer: the first source fails (wrong audience), the second
// verifies the token.
func TestRegistryVerify_TriesEverySourceOfTheIssuer(t *testing.T) {
	idp := jwtverifytest.NewTestIDP(t)
	r := NewRegistry(testLogger())
	t.Cleanup(r.Close)

	strict := liveSource(idp, "strict")
	strict.Audiences = []string{"somewhere-else"}
	open := liveSource(idp, "open")

	res := r.Verify(t.Context(), []Source{strict, open}, idp.Sign(t, validClaims(idp)), nil)
	require.Empty(t, res.Reason)
	assert.Equal(t, "open", res.Source.Name)
}

func TestRegistryVerify_KeysUnavailableWinsTheReport(t *testing.T) {
	idp := jwtverifytest.NewTestIDP(t)
	var mu sync.Mutex
	var calls []fakeKeyfuncCall
	r := newTestRegistry(t, newFakeNewKeyfunc(&calls, &mu, func(url string) error {
		if url == "https://down.example.com/jwks.json" {
			return errors.New("unreachable")
		}
		return nil
	}))

	down := liveSource(idp, "down")
	down.JWKSURL = "https://down.example.com/jwks.json"
	up := liveSource(idp, "up") // the fake keyfunc never verifies anything

	res := r.Verify(t.Context(), []Source{down, up}, idp.Sign(t, validClaims(idp)), nil)
	assert.Equal(t, ReasonKeysUnavailable, res.Reason)
	require.Error(t, res.Err)
	assert.Contains(t, res.Err.Error(), `source "down"`)
}

func TestRegistryVerify_InProcessKeys(t *testing.T) {
	idp := jwtverifytest.NewTestIDP(t)
	r := NewRegistry(testLogger())
	t.Cleanup(r.Close)

	src := Source{Name: "local", Issuer: "https://local.example.com", Keys: func(*jwt.Token) (any, error) { return idp.PublicKey(), nil }}
	src.ApplyDefaults()
	require.NoError(t, src.Validate(), "a source with in-process keys needs no key URL")
	r.Reconcile([]Source{src})

	claims := validClaims(idp)
	claims["iss"] = "https://local.example.com"
	res := r.Verify(t.Context(), []Source{src}, idp.Sign(t, claims), nil)
	require.Empty(t, res.Reason)
	assert.Equal(t, 0, idp.JWKSHits(), "in-process keys fetch nothing")
}

func TestRegistry_KeyfuncSelfHealSetsDrifted(t *testing.T) {
	var mu sync.Mutex
	var calls []fakeKeyfuncCall
	r := newTestRegistry(t, newFakeNewKeyfunc(&calls, &mu, nil))

	src := jwtSourceNamed("a", "https://a.example.com/jwks.json")
	r.Reconcile(nil)
	assert.False(t, r.Drifted())

	_, err := r.Keyfunc(t.Context(), src)
	require.NoError(t, err)
	assert.True(t, r.Drifted(), "a resolver added outside Reconcile must be flagged")

	r.Reconcile(nil)
	assert.False(t, r.Drifted())
	r.mu.Lock()
	n := len(r.resolvers)
	r.mu.Unlock()
	assert.Equal(t, 0, n, "the next Reconcile evicts it")
}
