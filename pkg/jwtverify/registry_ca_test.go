package jwtverify

import (
	"context"
	"crypto/x509"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ThisIsQasim/token-auth-proxy/pkg/jwtverify/jwtverifytest"
)

func caJWTSource(name, jwksURL, caCert string) Source {
	src := jwtSourceNamed(name, jwksURL)
	src.CACert = caCert
	return src
}

// rootCAsOf digs the trust roots out of a client built by
// newCACertClient, so a test can assert the pool really is the
// configured one rather than just that *some* client was made.
func rootCAsOf(tb testing.TB, client *http.Client) *x509.CertPool {
	tb.Helper()
	transport, ok := client.Transport.(*http.Transport)
	require.True(tb, ok, "expected an *http.Transport, got %T", client.Transport)
	require.NotNil(tb, transport.TLSClientConfig)
	return transport.TLSClientConfig.RootCAs
}

func TestRegistry_Keyfunc_NoCACertUsesTheSharedClient(t *testing.T) {
	var mu sync.Mutex
	var calls []fakeKeyfuncCall
	r := newTestRegistry(t, newFakeNewKeyfunc(&calls, &mu, nil))

	_, err := r.Keyfunc(context.Background(), jwtSourceNamed("a", "https://a.example.com/jwks.json"))
	require.NoError(t, err)

	require.Len(t, calls, 1)
	assert.Same(t, r.client, calls[0].client, "a source with no ca_cert should share the registry's default client")
}

func TestRegistry_Keyfunc_CACertGetsItsOwnClient(t *testing.T) {
	caPEM := jwtverifytest.CAPEM(t)

	var mu sync.Mutex
	var calls []fakeKeyfuncCall
	r := newTestRegistry(t, newFakeNewKeyfunc(&calls, &mu, nil))

	_, err := r.Keyfunc(context.Background(), caJWTSource("a", "https://a.example.com/jwks.json", caPEM))
	require.NoError(t, err)

	require.Len(t, calls, 1)
	client := calls[0].client
	require.NotNil(t, client)
	assert.NotSame(t, r.client, client, "a ca_cert source needs its own client, not the shared one")
	assert.Equal(t, KeyFetchTimeout, client.Timeout)

	want, err := ParseCACertPool(caPEM)
	require.NoError(t, err)
	assert.True(t, rootCAsOf(t, client).Equal(want), "the client's trust roots should be exactly the configured ca_cert")
}

func TestRegistry_Keyfunc_TwoCACertSourcesGetSeparateClients(t *testing.T) {
	caA := jwtverifytest.CAPEM(t)
	caB := jwtverifytest.CAPEM(t)
	require.NotEqual(t, caA, caB, "the fixture must produce distinguishable certificates")

	var mu sync.Mutex
	var calls []fakeKeyfuncCall
	r := newTestRegistry(t, newFakeNewKeyfunc(&calls, &mu, nil))

	_, err := r.Keyfunc(context.Background(), caJWTSource("a", "https://a.example.com/jwks.json", caA))
	require.NoError(t, err)
	_, err = r.Keyfunc(context.Background(), caJWTSource("b", "https://b.example.com/jwks.json", caB))
	require.NoError(t, err)

	require.Len(t, calls, 2)
	assert.NotSame(t, calls[0].client, calls[1].client)

	wantA, err := ParseCACertPool(caA)
	require.NoError(t, err)
	wantB, err := ParseCACertPool(caB)
	require.NoError(t, err)
	assert.True(t, rootCAsOf(t, calls[0].client).Equal(wantA))
	assert.True(t, rootCAsOf(t, calls[1].client).Equal(wantB))
	assert.False(t, rootCAsOf(t, calls[0].client).Equal(wantB), "one source's pin must not leak into another's")
}

// A rotated CA is the whole point of putting CACert in the fingerprint:
// the PEM content changes with no other field moving, and the resolver
// must be rebuilt against the new roots rather than serving on with the
// old ones.
func TestRegistry_Keyfunc_CACertChangeRebuildsTheResolver(t *testing.T) {
	oldCA := jwtverifytest.CAPEM(t)
	newCA := jwtverifytest.CAPEM(t)

	var mu sync.Mutex
	var calls []fakeKeyfuncCall
	r := newTestRegistry(t, newFakeNewKeyfunc(&calls, &mu, nil))

	src := caJWTSource("a", "https://a.example.com/jwks.json", oldCA)
	_, err := r.Keyfunc(context.Background(), src)
	require.NoError(t, err)
	// Same source again: cached, no rebuild.
	_, err = r.Keyfunc(context.Background(), src)
	require.NoError(t, err)
	require.Len(t, calls, 1)

	rotated := caJWTSource("a", "https://a.example.com/jwks.json", newCA)
	assert.NotEqual(t, src.fingerprint(), rotated.fingerprint())

	_, err = r.Keyfunc(context.Background(), rotated)
	require.NoError(t, err)
	require.Len(t, calls, 2, "rotating ca_cert should rebuild the resolver")

	want, err := ParseCACertPool(newCA)
	require.NoError(t, err)
	assert.True(t, rootCAsOf(t, calls[1].client).Equal(want), "the rebuilt resolver should use the new trust roots")
}

func TestRegistry_Keyfunc_InvalidCACertFailsAndIsNegativeCached(t *testing.T) {
	var mu sync.Mutex
	var calls []fakeKeyfuncCall
	r := newTestRegistry(t, newFakeNewKeyfunc(&calls, &mu, nil))

	now := time.Now()
	r.now = func() time.Time { return now }

	// Reachable only for a source that never went through
	// config.Validate, which rejects this at load time.
	src := caJWTSource("a", "https://a.example.com/jwks.json", "not a certificate")

	_, err := r.Keyfunc(context.Background(), src)
	require.Error(t, err)
	assert.ErrorContains(t, err, "ca_cert")
	assert.Empty(t, calls, "the resolver must not be built with unusable trust roots")

	// Inside the retry window the same error comes back without another
	// attempt, like every other build failure.
	_, err2 := r.Keyfunc(context.Background(), src)
	require.Error(t, err2)
	assert.Equal(t, err.Error(), err2.Error())
	assert.Empty(t, calls)
}
