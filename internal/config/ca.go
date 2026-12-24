package config

import (
	"crypto/x509"

	"github.com/ThisIsQasim/token-auth-proxy/pkg/jwtverify"
)

// ParseCACertPool parses a PEM (or base64 PEM) CA bundle into a pool that
// replaces the system roots; see jwtverify.ParseCACertPool.
func ParseCACertPool(raw string) (*x509.CertPool, error) {
	return jwtverify.ParseCACertPool(raw)
}
