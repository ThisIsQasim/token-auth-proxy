package jwtverify

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// maxDiscoveryBodyBytes caps how much of an OIDC discovery document
// is read, so a hostile or misbehaving discovery endpoint
// can't balloon memory.
const maxDiscoveryBodyBytes = 1 << 20 // 1 MiB

// Discovery is the only part of an OpenID Provider Metadata document
// (OpenID Connect Discovery 1.0 §3) that is read. Nothing else in
// the document is trusted or consulted — in particular, the advertised
// id_token_signing_alg_values_supported is deliberately ignored, since
// deriving trust parameters from the same remote document being
// verified is the algorithm-confusion foot-gun the package doc
// warns about; Source.Algorithms stays the sole authority.
type Discovery struct {
	Issuer                string `json:"issuer"`
	JWKSURI               string `json:"jwks_uri"`
	AuthorizationEndpoint string `json:"authorization_endpoint"` // read only for browser login
	TokenEndpoint         string `json:"token_endpoint"`         // read only for browser login
	EndSessionEndpoint    string `json:"end_session_endpoint"`   // read only for logout
}

// FetchJWKSURI fetches the OIDC discovery document at discoveryURL
// using client and returns its jwks_uri, after checking:
//   - the response is 200 and valid JSON;
//   - the document's issuer equals wantIssuer exactly — the one real
//     security property OIDC discovery adds over a bare jwks_url
//     (OpenID Connect Discovery 1.0 §4.3), cheap to check and worth
//     doing;
//   - jwks_uri is present and an absolute http(s) URL, the same rule
//     as Source.Validate applies to the configured URLs.
//
// Once resolved, the caller treats jwks_uri exactly like a directly
// configured jwks_url — one key-resolution code path for both, see
// registry.go.
func FetchJWKSURI(ctx context.Context, client *http.Client, discoveryURL, wantIssuer string) (string, error) {
	doc, err := FetchDiscovery(ctx, client, discoveryURL, wantIssuer)
	if err != nil {
		return "", err
	}
	return doc.JWKSURI, nil
}

// FetchDiscovery fetches and checks the document as FetchJWKSURI describes.
func FetchDiscovery(ctx context.Context, client *http.Client, discoveryURL, wantIssuer string) (*Discovery, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build discovery request: %w", err)
	}

	resp, err := client.Do(req) // #nosec G107 -- discoveryURL comes from validated operator config, not request input
	if err != nil {
		return nil, fmt.Errorf("fetch discovery document: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("discovery document: unexpected status %d", resp.StatusCode)
	}

	var doc Discovery
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxDiscoveryBodyBytes)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode discovery document: %w", err)
	}

	if doc.Issuer != wantIssuer {
		return nil, fmt.Errorf("discovery document issuer %q does not match configured issuer %q", doc.Issuer, wantIssuer)
	}

	if err := CheckAbsoluteHTTPURL(doc.JWKSURI); err != nil {
		return nil, fmt.Errorf("discovery document jwks_uri: %w", err)
	}

	return &doc, nil
}
