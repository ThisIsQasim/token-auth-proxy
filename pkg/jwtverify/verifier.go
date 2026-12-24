package jwtverify

import (
	"context"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

// maxLoggedIssuerLen bounds how much of a token's (attacker-controlled,
// pre-verification) iss claim is ever written to a log field.
const maxLoggedIssuerLen = 256

// Result is the outcome of Registry.Verify: the source and claims of a
// verified token (Reason empty), or why it was refused. LogArgs are
// slog key/value pairs worth logging with Reason; for
// ReasonKeysUnavailable, Err is the fetch error.
type Result struct {
	Source  Source
	Claims  jwt.MapClaims
	Reason  Reason
	LogArgs []any
	Err     error
}

// Check is an extra test a verified token must pass, run after Verify
// succeeds under a source. A non-empty Reason refuses the token under
// that source.
type Check func(src Source, claims jwt.MapClaims) Reason

// Verify verifies raw against sources: the token's unverified iss selects
// the sources with that Issuer, and each is tried in order until one
// fully verifies it (and check, if given, passes).
//
// What gets reported if every candidate fails isn't simply "the last one
// tried": a ReasonKeysUnavailable failure (a key or discovery endpoint is
// unreachable, an operator problem, not a token problem) always wins over
// a routine verification failure (bad signature, expired, ...) on another
// candidate, and the first source to hit it is what's kept. Otherwise a
// down endpoint, during exactly the key or CA migration that sharing an
// issuer exists for, could go unnoticed whenever a working sibling source
// happened to be tried last.
func (r *Registry) Verify(ctx context.Context, sources []Source, raw string, check Check) Result {
	iss, err := UnverifiedIssuer(raw)
	if err != nil {
		return Result{Reason: ReasonMalformedToken}
	}

	var report Result
	haveKeysUnavailable := false
	tried := false
	for _, src := range sources {
		if src.Issuer != iss {
			continue
		}
		tried = true
		kf, err := r.Keyfunc(ctx, src)
		if err != nil {
			if !haveKeysUnavailable {
				report = Result{
					Reason:  ReasonKeysUnavailable,
					LogArgs: []any{"source", src.Name, "err", err},
					Err:     fmt.Errorf("source %q: %w", src.Name, err),
				}
				haveKeysUnavailable = true
			}
			continue
		}

		claims, err := Verify(raw, src, kf)
		if err != nil {
			if !haveKeysUnavailable {
				report = Result{Reason: Classify(err), LogArgs: []any{"source", src.Name}}
			}
			continue
		}
		if check != nil {
			if why := check(src, claims); why != "" {
				if !haveKeysUnavailable {
					report = Result{Reason: why, LogArgs: []any{"source", src.Name}}
				}
				continue
			}
		}
		return Result{Source: src, Claims: claims}
	}
	if !tried {
		return Result{Reason: ReasonUnknownIssuer, LogArgs: []any{"issuer", truncate(iss, maxLoggedIssuerLen)}}
	}
	return report
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
