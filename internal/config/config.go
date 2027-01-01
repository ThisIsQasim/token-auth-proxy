// Package config loads and validates the proxy's YAML configuration and
// watches it on disk for live, hot-reloadable changes.
package config

import (
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"slices"
	"time"
)

// defaultListenAddr is used when listen_addr is omitted from the config file.
const defaultListenAddr = ":8080"

// Default timeouts applied to any zero-value timeout field.
const (
	defaultReadHeaderTimeout     = 5 * time.Second
	defaultReadTimeout           = 30 * time.Second
	defaultWriteTimeout          = 30 * time.Second
	defaultIdleTimeout           = 120 * time.Second
	defaultDialTimeout           = 5 * time.Second
	defaultResponseHeaderTimeout = 15 * time.Second
)

// TimeoutConfig holds the HTTP server/client timeouts used by the proxy.
// These are only read once at startup — see Config's doc comment.
type TimeoutConfig struct {
	ReadHeader     time.Duration `yaml:"read_header,omitempty"`
	Read           time.Duration `yaml:"read,omitempty"`
	Write          time.Duration `yaml:"write,omitempty"`
	Idle           time.Duration `yaml:"idle,omitempty"`
	Dial           time.Duration `yaml:"dial,omitempty"`
	ResponseHeader time.Duration `yaml:"response_header,omitempty"`
}

// Config is the proxy's configuration, as loaded from a YAML file.
//
// ListenAddr, Timeouts and TargetCACert are the only fields that don't
// hot-reload: they're consumed once at startup to build the listener and
// outbound transport, so changing them requires a process restart. Every other
// field (Target, Inbound.Auth, ACL) hot-reloads while the process is
// running — see Watcher.reload, which detects a hot-reloadable change
// by excluding just these two fields rather than enumerating the rest,
// so a future field added here needs no matching update there.
type Config struct {
	ListenAddr string `yaml:"listen_addr"`
	Target     string `yaml:"target"`

	// TargetCACert is a PEM (or base64 PEM) CA bundle that verifies an https
	// Target, for a backend with a private CA. Like a source's ca_cert it
	// replaces the system roots for that connection instead of adding to them,
	// so a mistake in it fails loudly. Only valid with an https Target. It is
	// read once at startup with the transport, like ListenAddr and Timeouts.
	TargetCACert string `yaml:"target_ca_cert,omitempty"`

	// TrustForwardedHeaders keeps the X-Forwarded-Host and -Proto a request
	// arrives with and adds to its X-Forwarded-For, instead of replacing all
	// three. For a proxy that only a gateway can reach: anyone else could
	// make them up.
	TrustForwardedHeaders bool `yaml:"trust_forwarded_headers,omitempty"`

	Timeouts TimeoutConfig  `yaml:"timeouts,omitempty"`
	Inbound  InboundConfig  `yaml:"inbound,omitempty"`
	Outbound OutboundConfig `yaml:"outbound,omitempty"`
	ACL      []ACLRule      `yaml:"acl,omitempty"`

	targetURL    *url.URL
	targetCAPool *x509.CertPool
}

// applyDefaults fills in zero-value fields with their defaults.
func (c *Config) applyDefaults() {
	if c.ListenAddr == "" {
		c.ListenAddr = defaultListenAddr
	}
	if c.Timeouts.ReadHeader == 0 {
		c.Timeouts.ReadHeader = defaultReadHeaderTimeout
	}
	if c.Timeouts.Read == 0 {
		c.Timeouts.Read = defaultReadTimeout
	}
	if c.Timeouts.Write == 0 {
		c.Timeouts.Write = defaultWriteTimeout
	}
	if c.Timeouts.Idle == 0 {
		c.Timeouts.Idle = defaultIdleTimeout
	}
	if c.Timeouts.Dial == 0 {
		c.Timeouts.Dial = defaultDialTimeout
	}
	if c.Timeouts.ResponseHeader == 0 {
		c.Timeouts.ResponseHeader = defaultResponseHeaderTimeout
	}
	c.Inbound.applyDefaults()
	if c.Outbound.Token != nil {
		var mcpURL string
		if c.Inbound.OAuthServer != nil {
			mcpURL = c.Inbound.OAuthServer.MCPURL
		}
		c.Outbound.Token.applyDefaults(mcpURL)
	}
	applyACLDefaults(c.ACL)
}

// Validate checks the config for correctness and, on success, caches the
// parsed target URL for TargetURL() to return.
func (c *Config) Validate() error {
	if _, _, err := net.SplitHostPort(c.ListenAddr); err != nil {
		return fmt.Errorf("listen_addr %q: %w", c.ListenAddr, err)
	}

	if c.Target == "" {
		return fmt.Errorf("target is required")
	}

	u, err := parseAbsoluteHTTPURL("target", c.Target)
	if err != nil {
		return err
	}

	// The OAuth source is derived below, so Validate can run more than once on
	// the same Config without piling up copies.
	c.Inbound.Auth.JWT = slices.DeleteFunc(c.Inbound.Auth.JWT, func(j JWTSource) bool { return j.Local })

	if err := c.Inbound.Validate(); err != nil {
		return err
	}

	if err := c.validateOAuth(); err != nil {
		return err
	}
	if c.Inbound.OAuthServer != nil && c.Outbound.Token != nil {
		// Present even when the server is disabled, but then disabled itself, so
		// that ACL rules naming it stay valid while it is switched off (as they do
		// for a disabled JWT source) and are not what makes a reload fail.
		src := c.oauthSource()
		src.Disabled = c.Inbound.OAuthServer.Disabled
		c.Inbound.Auth.JWT = append(c.Inbound.Auth.JWT, src)
	}

	if err := validateACL(c.ACL, c.Inbound.Auth); err != nil {
		return err
	}

	if p := c.Outbound.PromLabelProxy; p != nil {
		if err := p.validate(c.Inbound.Auth); err != nil {
			return fmt.Errorf("outbound.prom_label_proxy: %w", err)
		}
	}

	c.targetCAPool = nil
	if c.TargetCACert != "" {
		if u.Scheme != "https" {
			return fmt.Errorf("target_ca_cert only applies to an https target, not %q", c.Target)
		}
		pool, err := ParseCACertPool(c.TargetCACert)
		if err != nil {
			return fmt.Errorf("target_ca_cert: %w", err)
		}
		c.targetCAPool = pool
	}

	c.targetURL = u
	return nil
}

// TargetCAPool returns the CA pool that verifies an https Target, or nil when
// the system roots apply. It is nil until Validate has succeeded.
func (c *Config) TargetCAPool() *x509.CertPool {
	return c.targetCAPool
}

// TargetURL returns the parsed backend target URL. It is nil until
// Validate has succeeded.
func (c *Config) TargetURL() *url.URL {
	return c.targetURL
}

// parseAbsoluteHTTPURL parses raw as an absolute http(s) URL, returning
// an error that names field (e.g. "target", "jwks_url") on failure.
// Shared by Config.Validate and JWTSource/SAMLSource's own validation so
// the same rule — and the same error message shape — isn't duplicated
// per caller.
func parseAbsoluteHTTPURL(field, raw string) (*url.URL, error) {
	u, err := url.ParseRequestURI(raw)
	if err != nil {
		return nil, fmt.Errorf("%s %q: %w", field, raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("%s %q: scheme must be http or https, got %q", field, raw, u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("%s %q: missing host", field, raw)
	}
	return u, nil
}
