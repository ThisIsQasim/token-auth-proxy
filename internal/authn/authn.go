// Package authn verifies inbound credentials on requests arriving at
// the proxy, before they reach the reverse proxy handler.
//
// Three modes are implemented — HTTP Basic (username/password against
// bcrypt hashes), JWT bearer verification, and interactive SAML SP
// login (ACS route, SP-initiated redirects, session cookies) — and
// composed by NewMiddleware; see its doc comment for the precedence
// order between them.
package authn

import (
	"github.com/ThisIsQasim/token-auth-proxy/internal/config"
	"github.com/ThisIsQasim/token-auth-proxy/pkg/jwtverify"
)

// ConfigSource supplies the currently-live config, identically to
// proxy.ConfigSource. It's re-declared here rather than imported from
// internal/proxy so this package doesn't depend on proxy for a
// single-method interface it merely consumes — a value already typed
// as proxy.ConfigSource (e.g. *config.Watcher or *config.StaticSource)
// is assignable to this one without an adapter, since Go interface
// satisfaction is structural.
type ConfigSource interface {
	Current() *config.Config
}

// reason identifies why a request was rejected, for structured logging
// only — it is never included in the response body (see middleware.go's
// reject), so nothing here leaks verification internals to a caller.
type reason string

const (
	reasonNoCredential    reason = "no_credential" // #nosec G101 -- a log-field label, not a credential value
	reasonMalformedToken  reason = reason(jwtverify.ReasonMalformedToken)
	reasonUnknownIssuer   reason = reason(jwtverify.ReasonUnknownIssuer)
	reasonKeysUnavailable reason = reason(jwtverify.ReasonKeysUnavailable)
	reasonExpired         reason = reason(jwtverify.ReasonExpired)
	reasonNotYetValid     reason = reason(jwtverify.ReasonNotYetValid)
	// reasonBadSignature also covers "algorithm not in the source's
	// allowlist" — golang-jwt v5 reports both as ErrTokenSignatureInvalid
	// (only the wrapped message text differs, and that text is not part
	// of its stable API), so there's no reliable sentinel to split them
	// on. See jwtverify.Classify.
	reasonBadSignature  reason = reason(jwtverify.ReasonBadSignature)
	reasonBadAudience   reason = reason(jwtverify.ReasonBadAudience)
	reasonBadIssuer     reason = reason(jwtverify.ReasonBadIssuer)
	reasonInvalidClaims reason = reason(jwtverify.ReasonInvalidClaims)
	// reasonSubjectDenied covers a valid token of the proxy's own OAuth server
	// whose subject is on the denylist.
	reasonSubjectDenied reason = "subject_denied"

	// reasonBadCredential covers a Basic credential that didn't verify.
	// It deliberately does NOT distinguish "no such user" from "wrong
	// password": /metrics is unauthenticated and always mounted, so a
	// split label would turn authn_rejections_total into a public
	// username-enumeration oracle — the exact thing Verify's
	// constant-time username match and padded compare exist to prevent.
	reasonBadCredential reason = "bad_credential" // #nosec G101 -- a log-field label, not a credential value
	// reasonMalformedCredential covers an Authorization header that
	// announced a scheme this proxy handles but couldn't be parsed
	// (bad base64, no colon after decoding).
	reasonMalformedCredential reason = "malformed_credential" // #nosec G101 -- a log-field label, not a credential value
	// reasonBasicSaturated indicates every bcrypt slot was busy for
	// longer than basicVerifyTimeout. Like reasonSAMLMetadataUnavailable
	// below, this is an operator/capacity problem rather than a caller
	// one, and gets a 503 rather than a 401.
	reasonBasicSaturated reason = "basic_saturated"

	// reasonSAMLMetadataUnavailable indicates SAMLRegistry.Provider
	// couldn't build/refresh a provider — the configured
	// idp_metadata_url is unreachable or malformed. Unlike every other
	// reason here, this is an operator problem, not a caller one; see
	// saml_middleware.go's rejectUnavailable.
	reasonSAMLMetadataUnavailable reason = "saml_metadata_unavailable"

	// reasonLoginUnavailable is SAML's counterpart for OIDC browser
	// login: the source's discovery document couldn't be fetched, so
	// there is no authorization or token endpoint to use.
	reasonLoginUnavailable reason = "login_unavailable"

	// reasonACLDenied is the ACL's 403 reason: the request authenticated
	// (or no auth is enabled) but no ACL rule allows it, or its path isn't
	// clean enough to match rules against safely.
	reasonACLDenied reason = "acl_denied"
	// reasonPromLabelDenied is a 403 from outbound.prom_label_proxy: the ACL
	// allowed the request but no label enforcement could be applied to it.
	reasonPromLabelDenied reason = "prom_label_denied"
)
