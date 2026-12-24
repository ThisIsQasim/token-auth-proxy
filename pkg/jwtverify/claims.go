package jwtverify

import (
	"fmt"
	"strconv"
)

// ClaimsMatch reports whether claims carries every name/value in want,
// each as ClaimContains compares them. An empty want matches any claims.
func ClaimsMatch(claims map[string]any, want map[string]string) bool {
	for name, value := range want {
		if !ClaimContains(claims[name], value) {
			return false
		}
	}
	return true
}

// ClaimContains reports whether claim equals want, or is an array with an
// element equal to want. Non-string scalars (bool, number) compare by
// their printed form, so a rule can say "true" or "42". Objects never
// match.
func ClaimContains(claim any, want string) bool {
	switch c := claim.(type) {
	case nil:
		return false
	case []any:
		for _, v := range c {
			if scalarEquals(v, want) {
				return true
			}
		}
		return false
	case []string:
		for _, v := range c {
			if v == want {
				return true
			}
		}
		return false
	default:
		return scalarEquals(c, want)
	}
}

func scalarEquals(v any, want string) bool {
	s, ok := ClaimString(v)
	return ok && s == want
}

// ClaimString returns a scalar claim value in the written form
// ClaimContains compares: strings as they are, numbers without an
// exponent, bools as "true"/"false". Arrays, objects and null have none.
func ClaimString(v any) (string, bool) {
	switch s := v.(type) {
	case nil, []any, map[string]any:
		return "", false
	case string:
		return s, true
	case float64:
		// JSON numbers decode as float64; %v would print 1000000 as "1e+06".
		return strconv.FormatFloat(s, 'f', -1, 64), true
	default:
		return fmt.Sprint(s), true
	}
}
