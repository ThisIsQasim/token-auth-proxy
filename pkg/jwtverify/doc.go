// Package jwtverify verifies JWT bearer tokens against OpenID Providers:
// discovery, signing-key caching and rotation, per-source CA trust, the
// algorithm allowlist, expiry, issuer and audience checks, and claim
// matching. token-auth-proxy verifies its JWT sources with it; other
// programs import it to accept the same tokens under the same rules.
//
// A token's unverified iss selects the sources to try. Nothing else from an
// unverified token is ever read, and the algorithms come only from the
// source, never from the token or the provider's metadata (RFC 8725 §3.1).
package jwtverify
