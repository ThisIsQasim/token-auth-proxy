package jwtverify

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ThisIsQasim/token-auth-proxy/pkg/jwtverify/jwtverifytest"
)

func TestSource_ApplyDefaults(t *testing.T) {
	s := Source{Issuer: "https://issuer.example.com", JWKSURL: "https://issuer.example.com/jwks"}
	s.ApplyDefaults()
	assert.Equal(t, "https://issuer.example.com", s.Name)
	assert.Equal(t, DefaultJWKSCacheTTL, s.JWKSCacheTTL)
	assert.Equal(t, DefaultClockSkew, s.ClockSkew)
	assert.Equal(t, []string{DefaultAlgorithm}, s.Algorithms)
}

func TestSource_Validate(t *testing.T) {
	base := func() Source {
		s := Source{Issuer: "https://issuer.example.com", OIDCDiscoveryURL: "https://issuer.example.com/.well-known/openid-configuration"}
		s.ApplyDefaults()
		return s
	}
	require.NoError(t, func() error { s := base(); return s.Validate() }())

	for _, tc := range []struct {
		name   string
		mutate func(*Source)
		want   string
	}{
		{"no issuer", func(s *Source) { s.Issuer = "" }, "issuer is required"},
		{"no key URL", func(s *Source) { s.OIDCDiscoveryURL = "" }, "one of jwks_url or oidc_discovery_url is required"},
		{"both key URLs", func(s *Source) { s.JWKSURL = "https://issuer.example.com/jwks" }, "mutually exclusive"},
		{"relative URL", func(s *Source) { s.OIDCDiscoveryURL = "/discovery" }, "scheme must be http or https"},
		{"HMAC algorithm", func(s *Source) { s.Algorithms = []string{"HS256"} }, `"HS256" is not a supported algorithm`},
		{"none algorithm", func(s *Source) { s.Algorithms = []string{"none"} }, "not a supported algorithm"},
		{"bad CA", func(s *Source) { s.CACert = "not a cert" }, "ca_cert"},
		{"CA on http", func(s *Source) {
			s.OIDCDiscoveryURL = "http://issuer.example.com/.well-known/openid-configuration"
			s.CACert = jwtverifytest.CAPEM(t)
		}, "would never be used"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := base()
			tc.mutate(&s)
			err := s.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}
