package authn

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/ThisIsQasim/token-auth-proxy/internal/config"
	"github.com/ThisIsQasim/token-auth-proxy/pkg/jwtverify"
)

// Registry verifies the JWT sources' tokens with jwtverify, adding what is
// the proxy's own: sources come from the live config, and the Local source
// uses the OAuth server's keys and denylist.
//
// It is reconciled lazily against the live config on every request via
// Reconcile. config.Watcher publishes a brand-new *Config pointer on every
// successful reload and never mutates a published one, so the steady state
// is one atomic load and a pointer comparison.
type Registry struct {
	keys *jwtverify.Registry

	// local and denied are the keys and denylist of the proxy's own OAuth
	// server, used for the source marked Local. Set once by SetLocalSource
	// before the proxy serves.
	local  jwt.Keyfunc
	denied func(sub string) bool

	mu   sync.Mutex
	seen atomic.Pointer[reconciled]
}

// reconciled is the config last reconciled and its sources, so a request
// doesn't rebuild the source list.
type reconciled struct {
	cfg     *config.Config
	sources []jwtverify.Source
}

// NewRegistry constructs a Registry. Call Close when done to stop every
// resolver's background refresh goroutine.
func NewRegistry(logger *slog.Logger) *Registry {
	return &Registry{keys: jwtverify.NewRegistry(logger)}
}

// Close stops every resolver's background refresh goroutine.
func (r *Registry) Close() { r.keys.Close() }

// retry is how long a failed key fetch is cached, for Retry-After.
func (r *Registry) retry() time.Duration { return r.keys.RetryAfter() }

// errNoLocalKeys means a Local source exists but the OAuth server never gave
// the registry its keys; nothing it issued can then be verified.
var errNoLocalKeys = errors.New("no keys for the local OAuth source")

// SetLocalSource gives the registry what it needs to verify the tokens the
// proxy's own OAuth server issues: their signing keys, and the denylist
// that cuts a person off before their token expires. It must be called
// before the proxy serves.
func (r *Registry) SetLocalSource(kf jwt.Keyfunc, denied func(sub string) bool) {
	r.local, r.denied = kf, denied
}

// source is src as jwtverify checks it, with the OAuth server's keys for
// the Local source.
func (r *Registry) source(src config.JWTSource) jwtverify.Source {
	v := src.Verifier()
	if src.Local {
		// Read at verification time, so a source list built before
		// SetLocalSource still finds the keys.
		v.Keys = func(t *jwt.Token) (any, error) {
			if r.local == nil {
				return nil, errNoLocalKeys
			}
			return r.local(t)
		}
	}
	return v
}

// sources is every enabled JWT source of cfg, in config order.
func (r *Registry) sources(cfg *config.Config) []jwtverify.Source {
	out := make([]jwtverify.Source, 0, len(cfg.Inbound.Auth.JWT))
	for _, j := range cfg.Inbound.Auth.JWT {
		if !j.Disabled {
			out = append(out, r.source(j))
		}
	}
	return out
}

// Reconcile brings the key resolvers in line with cfg. It only does work
// when cfg is a new pointer, or when a stale caller made the resolver set
// drift since (see jwtverify.Registry.Drifted). r.mu keeps the resolver
// set and seen consistent with the same config.
func (r *Registry) Reconcile(cfg *config.Config) {
	if seen := r.seen.Load(); seen != nil && seen.cfg == cfg && !r.keys.Drifted() {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	sources := r.sources(cfg)
	r.keys.Reconcile(sources)
	r.seen.Store(&reconciled{cfg: cfg, sources: sources})
}

// sourcesFor is cfg's sources, from the last Reconcile when it was cfg.
func (r *Registry) sourcesFor(cfg *config.Config) []jwtverify.Source {
	if seen := r.seen.Load(); seen != nil && seen.cfg == cfg {
		return seen.sources
	}
	return r.sources(cfg)
}

// verify verifies raw against cfg's enabled JWT sources. A token of the
// Local source whose subject is denylisted is refused.
func (r *Registry) verify(ctx context.Context, cfg *config.Config, raw string) jwtverify.Result {
	return r.keys.Verify(ctx, r.sourcesFor(cfg), raw, func(src jwtverify.Source, claims jwt.MapClaims) jwtverify.Reason {
		if src.Keys != nil && r.denied != nil { // only the Local source has in-process keys
			if sub, _ := claims["sub"].(string); r.denied(sub) {
				return jwtverify.Reason(reasonSubjectDenied)
			}
		}
		return ""
	})
}
