package jwtverify

import (
	"errors"

	"github.com/golang-jwt/jwt/v5"
)

// Reason says why a token was refused. It's for logs and metrics only:
// never send it to the caller, so nothing about verification leaks.
type Reason string

// The reasons Registry.Verify reports; Check functions may add their own.
const (
	ReasonMalformedToken  Reason = "malformed_token"
	ReasonUnknownIssuer   Reason = "unknown_issuer"
	ReasonKeysUnavailable Reason = "keys_unavailable"
	ReasonExpired         Reason = "expired"
	ReasonNotYetValid     Reason = "not_yet_valid"
	// ReasonBadSignature also covers "algorithm not in the source's
	// allowlist": golang-jwt v5 reports both as ErrTokenSignatureInvalid
	// (only the wrapped message text differs, and that text is not part
	// of its stable API), so there's no reliable sentinel to split them on.
	ReasonBadSignature  Reason = "bad_signature"
	ReasonBadAudience   Reason = "bad_audience"
	ReasonBadIssuer     Reason = "issuer_mismatch"
	ReasonInvalidClaims Reason = "invalid_claims"
)

// UnverifiedIssuer returns raw's iss claim without verifying anything
// about the token: no signature check, no claims validation. This is the
// only value ever read from an unverified token, and it exists solely to
// select which source's keys and policy to verify under; whether it was
// truthful is settled by jwt.WithIssuer inside the real,
// signature-checked parse in Verify.
func UnverifiedIssuer(raw string) (string, error) {
	var claims jwt.RegisteredClaims
	if _, _, err := jwt.NewParser().ParseUnverified(raw, &claims); err != nil {
		return "", err
	}
	return claims.Issuer, nil
}

// parserFor builds the verification policy for src:
//   - the algorithm allowlist (RFC 8725 §3.1: the token's own alg
//     header is never consulted to choose which algorithms are
//     trusted, only checked against this pre-configured list);
//   - the clock-skew leeway applied to exp/nbf;
//   - the required issuer, which doubles as the post-routing recheck
//     that the now-verified iss still equals what was used to select
//     src in the first place;
//   - the any-of audience set, only when src restricts audiences
//     (jwt.WithAudience is variadic any-of matching).
//
// Expiration is unconditionally required: golang-jwt does not require
// an exp claim by default, so an eternal bearer token would otherwise
// verify forever.
func parserFor(src Source) *jwt.Parser {
	opts := []jwt.ParserOption{
		jwt.WithValidMethods(src.Algorithms),
		jwt.WithLeeway(src.ClockSkew),
		jwt.WithIssuer(src.Issuer),
		jwt.WithExpirationRequired(),
	}
	if len(src.Audiences) > 0 {
		opts = append(opts, jwt.WithAudience(src.Audiences...))
	}
	return jwt.NewParser(opts...)
}

// Verify parses and fully validates raw under src's policy, resolving
// signing keys via kf. Every claim is returned, not just the registered
// ones, so callers can match on custom claims.
func Verify(raw string, src Source, kf jwt.Keyfunc) (jwt.MapClaims, error) {
	claims := jwt.MapClaims{}
	if _, err := parserFor(src).ParseWithClaims(raw, claims, kf); err != nil {
		return nil, err
	}
	return claims, nil
}

// Classify maps a Verify error to its Reason. golang-jwt v5 joins
// multiple validation failures into one error, so errors.Is (not ==) is
// required; check order determines which single reason is reported when
// more than one applies.
func Classify(err error) Reason {
	switch {
	case errors.Is(err, jwt.ErrTokenExpired):
		return ReasonExpired
	case errors.Is(err, jwt.ErrTokenNotValidYet):
		return ReasonNotYetValid
	case errors.Is(err, jwt.ErrTokenInvalidAudience):
		return ReasonBadAudience
	case errors.Is(err, jwt.ErrTokenInvalidIssuer):
		return ReasonBadIssuer
	case errors.Is(err, jwt.ErrTokenSignatureInvalid):
		return ReasonBadSignature
	case errors.Is(err, jwt.ErrTokenMalformed), errors.Is(err, jwt.ErrTokenUnverifiable):
		return ReasonMalformedToken
	default:
		return ReasonInvalidClaims
	}
}
