package jwtverify

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Defaults for fields left zero-valued in a Source.
const (
	DefaultJWKSCacheTTL = 5 * time.Minute  // matches Envoy jwt_authn's cache_duration default
	DefaultClockSkew    = 60 * time.Second // matches Envoy jwt_authn's clock_skew default
	DefaultAlgorithm    = "RS256"
)

// allowedAlgorithms is the set of JWT signing algorithms a source may
// configure. No HS* (key material only ever comes from a JWKS or OIDC
// discovery URL, so there's no shared secret to hold); "none" is never
// valid regardless of what's fetched.
var allowedAlgorithms = map[string]bool{
	"RS256": true, "RS384": true, "RS512": true,
	"ES256": true, "ES384": true, "ES512": true,
	"PS256": true, "PS384": true, "PS512": true,
}

// AllowedAlgorithm reports whether alg may be listed in Source.Algorithms.
func AllowedAlgorithm(alg string) bool { return allowedAlgorithms[alg] }

// Source is one trusted token issuer and the rules its tokens must meet.
type Source struct {
	// Name identifies the source in logs and keys its cached signing keys.
	// Defaults to Issuer; must be unique among the sources given to a
	// Registry.
	Name string
	// Issuer is the exact iss a token must carry.
	Issuer string
	// Audiences, if set, are the aud values accepted: a token must carry
	// at least one. Empty accepts any audience.
	Audiences []string
	// JWKSURL and OIDCDiscoveryURL: exactly one. A discovery document's
	// issuer must equal Issuer.
	JWKSURL          string
	OIDCDiscoveryURL string
	// CACert is a PEM (or base64 PEM) CA bundle that replaces the system
	// trust store for this source's key and discovery fetches. See
	// ParseCACertPool.
	CACert string
	// Algorithms the source signs with; defaults to [DefaultAlgorithm].
	Algorithms []string
	// JWKSCacheTTL is how often signing keys are refreshed; a token with
	// an unknown kid also triggers a (rate-limited) refresh.
	JWKSCacheTTL time.Duration
	// ClockSkew is the leeway applied to exp and nbf.
	ClockSkew time.Duration

	// Keys, when set, verifies the source's tokens with in-process keys
	// instead of fetching any; JWKSURL and OIDCDiscoveryURL are then unused.
	Keys jwt.Keyfunc
}

// ApplyDefaults fills in every field left zero-valued.
func (s *Source) ApplyDefaults() {
	if s.Name == "" {
		s.Name = s.Issuer
	}
	if s.JWKSCacheTTL == 0 {
		s.JWKSCacheTTL = DefaultJWKSCacheTTL
	}
	if s.ClockSkew == 0 {
		s.ClockSkew = DefaultClockSkew
	}
	if len(s.Algorithms) == 0 {
		s.Algorithms = []string{DefaultAlgorithm}
	}
}

// Validate checks the source on its own. Run ApplyDefaults first.
func (s *Source) Validate() error {
	if s.Issuer == "" {
		return fmt.Errorf("issuer is required")
	}
	if s.Keys == nil {
		if s.JWKSURL == "" && s.OIDCDiscoveryURL == "" {
			return fmt.Errorf("one of jwks_url or oidc_discovery_url is required")
		}
		if s.JWKSURL != "" && s.OIDCDiscoveryURL != "" {
			return fmt.Errorf("jwks_url and oidc_discovery_url are mutually exclusive")
		}
		endpoint, field := s.JWKSURL, "jwks_url"
		if endpoint == "" {
			endpoint, field = s.OIDCDiscoveryURL, "oidc_discovery_url"
		}
		if err := CheckAbsoluteHTTPURL(endpoint); err != nil {
			return fmt.Errorf("%s %q: %w", field, endpoint, err)
		}
		if s.CACert != "" {
			if _, err := ParseCACertPool(s.CACert); err != nil {
				return fmt.Errorf("ca_cert: %w", err)
			}
			// A CA bundle on an http:// endpoint is inert: no handshake
			// ever happens, so the trust requirement written down would
			// silently not be enforced.
			if strings.HasPrefix(strings.ToLower(endpoint), "http://") {
				return fmt.Errorf("ca_cert is set but %s is http://, so it would never be used; use https:// or remove ca_cert", field)
			}
		}
	}
	for _, alg := range s.Algorithms {
		if !allowedAlgorithms[alg] {
			return fmt.Errorf("algorithms: %q is not a supported algorithm", alg)
		}
	}
	return nil
}

// fingerprint identifies everything a source's key resolver is built
// from: a change to any of these (and only these) means the old resolver
// must be rebuilt, not reused. CACert is full PEM content, not a digest,
// so rotating the CA evicts the resolver; PEM can't contain the NUL
// separator.
func (s Source) fingerprint() string {
	return s.JWKSURL + "\x00" + s.OIDCDiscoveryURL + "\x00" + s.JWKSCacheTTL.String() + "\x00" + s.CACert
}

// CheckAbsoluteHTTPURL checks raw is an absolute http(s) URL with a host.
func CheckAbsoluteHTTPURL(raw string) error {
	u, err := url.ParseRequestURI(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("scheme must be http or https, got %q", u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("missing host")
	}
	return nil
}
