package authn

import (
	"net/http"
	"strings"

	"github.com/ThisIsQasim/token-auth-proxy/internal/config"
)

// extractFrom returns the credential at loc in r, with loc.Prefix
// stripped, or ("", false) if that location is absent, doesn't carry
// the required prefix, or is empty once the prefix is removed.
//
// The prefix match is case-insensitive: RFC 7235 auth-scheme tokens are
// case-insensitive, and real clients send "bearer" as often as
// "Bearer". A location that exists but fails the prefix check is
// treated the same as an absent one — the caller moves on to the next
// configured location rather than stopping here.
func extractFrom(r *http.Request, loc config.CredentialLocation) (string, bool) {
	var v string
	switch loc.Location {
	case "header":
		v = r.Header.Get(loc.Name)
	case "cookie":
		c, err := r.Cookie(loc.Name)
		if err != nil {
			return "", false
		}
		v = c.Value
	case "query":
		v = r.URL.Query().Get(loc.Name)
	case "basic":
		// The username says nothing the token does not, so it is ignored.
		_, v, _ = extractBasic(r)
	default:
		// Unreachable in practice: config.Validate already restricts
		// Location to header/cookie/query/basic before this ever runs.
		return "", false
	}

	if v == "" {
		return "", false
	}

	if loc.Prefix != "" {
		if len(v) < len(loc.Prefix) || !strings.EqualFold(v[:len(loc.Prefix)], loc.Prefix) {
			return "", false
		}
		v = v[len(loc.Prefix):]
	}

	v = strings.TrimSpace(v)
	if v == "" {
		return "", false
	}
	return v, true
}

// basicPrefix is the scheme prefix an Authorization header must carry
// to be treated as a Basic credential. Matched case-insensitively for
// the same reason extractFrom matches its prefixes that way: RFC 7235
// auth-scheme tokens are case-insensitive. The trailing space is part
// of the match, so a different scheme whose name merely starts the same
// way ("BasicPlus ...") isn't mistaken for this one.
const basicPrefix = "Basic "

// basicExtraction is the tri-state result of looking for a Basic
// credential. "Present but unparseable" has to be distinguishable from
// "absent" so the middleware can reject the former outright rather than
// letting a garbled Basic header fall through to another auth leg that
// would only reject it more confusingly.
type basicExtraction int

const (
	basicAbsent    basicExtraction = iota // no Authorization header, or it names another scheme
	basicMalformed                        // Basic scheme, but not decodable as "user:pass"
	basicPresent                          // a credential was extracted (not that it verifies)
)

// extractBasic returns the username and password from r's Authorization
// header. Parsing is delegated to net/http's own BasicAuth (base64 plus
// the split on the first colon, per RFC 7617), with the scheme checked
// first so that a header belonging to some other scheme is reported as
// absent rather than malformed.
func extractBasic(r *http.Request) (username, password string, res basicExtraction) {
	v := r.Header.Get("Authorization")
	if len(v) < len(basicPrefix) || !strings.EqualFold(v[:len(basicPrefix)], basicPrefix) {
		return "", "", basicAbsent
	}

	u, p, ok := r.BasicAuth()
	if !ok {
		return "", "", basicMalformed
	}
	return u, p, basicPresent
}

// extractToken walks every enabled JWT source's Credentials, in
// configuration order, source by source, and returns the first
// successfully extracted credential — "first non-empty wins" means
// first successful extraction, not first location that merely exists
// (see extractFrom). Which source's Credentials list produced the
// value is irrelevant beyond this point: routing happens by the
// token's (unverified) iss claim, not by where it was found. Disabled
// sources are skipped — their Credentials are never consulted.
func extractToken(r *http.Request, auth config.InboundAuthConfig) (string, bool) {
	raw, _, ok := extractTokenFrom(r, auth)
	return raw, ok
}

// extractTokenFrom is extractToken that also reports the JWT source whose
// browser login cookie the credential came from, or nil if it came from
// anywhere else (a header, a query parameter, some other cookie). The
// distinction matters for a rejected token: one the user sent on purpose
// is a 401, but a stale login cookie is just a session to renew.
func extractTokenFrom(r *http.Request, auth config.InboundAuthConfig) (string, *config.JWTSource, bool) {
	for i := range auth.JWT {
		src := &auth.JWT[i]
		if src.Disabled {
			continue
		}
		for _, loc := range src.Credentials {
			if v, ok := extractFrom(r, loc); ok {
				if loc.Location == "cookie" && src.LoginEnabled() && loc.Name == src.Login.CookieName {
					return v, src, true
				}
				return v, nil, true
			}
		}
	}
	return "", nil, false
}
