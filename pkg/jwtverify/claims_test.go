package jwtverify

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestClaimContains(t *testing.T) {
	for _, tc := range []struct {
		name  string
		claim any
		want  string
		match bool
	}{
		{"equal string", "acme", "acme", true},
		{"different string", "acme", "other", false},
		{"missing", nil, "acme", false},
		{"array element", []any{"a", "acme"}, "acme", true},
		{"array without it", []any{"a", "b"}, "acme", false},
		{"string slice", []string{"a", "acme"}, "acme", true},
		{"number in written form", float64(1000000), "1000000", true},
		{"bool", true, "true", true},
		{"number in array", []any{float64(42)}, "42", true},
		{"object never matches", map[string]any{"acme": "acme"}, "acme", false},
		{"nested array never matches", []any{[]any{"acme"}}, "acme", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.match, ClaimContains(tc.claim, tc.want))
		})
	}
}

func TestClaimsMatch(t *testing.T) {
	claims := map[string]any{
		"repository_owner": "acme",
		"groups":           []any{"ci", "sre"},
		"env":              "prod",
	}
	assert.True(t, ClaimsMatch(claims, nil), "no wanted claims match any token")
	assert.True(t, ClaimsMatch(claims, map[string]string{"groups": "ci", "env": "prod"}))
	assert.False(t, ClaimsMatch(claims, map[string]string{"groups": "ci", "env": "dev"}), "every wanted claim must match")
	assert.False(t, ClaimsMatch(claims, map[string]string{"team": "x"}))
}
