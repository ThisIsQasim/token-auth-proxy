# token-auth-proxy

A minimal HTTP reverse proxy built on Go's standard library (`net/http` /
`net/http/httputil`). It forwards every request to a single backend
target, configured via a YAML file (with hot-reload), CLI flags, and/or
environment variables. It can check inbound HTTP Basic credentials,
verify JWT bearer tokens, and/or enforce an interactive SAML SP or OIDC
browser login
before forwarding (see [Auth](#auth) below), and restrict which
authenticated identities may use which methods and paths (see
[Authorization (ACLs)](#authorization-acls)). There's still no per-path
routing: every allowed request goes to the same `target`.

📖 **New here?** This README is the exhaustive technical reference. For
an introduction, example use cases, a getting-started walkthrough, and
task-oriented guides (Basic, JWT, SAML, OIDC login, hot-reload, observability), see
**[the docs](./docs/README.md)**.

## How it works

- Config comes from up to three layers, in this precedence — **flag >
  env > file > built-in default**:
  - `--config`/`TAP_CONFIG` points at a YAML file. When set, the proxy
    watches that file's parent directory for changes (covers plain
    in-place writes, atomic rename-based saves, and Kubernetes ConfigMap
    volume symlink-swaps alike) and debounces bursts of filesystem
    events into a single reload.
  - Every other flag/env var (see [Configuration](#configuration) below)
    is re-applied on top of the file on *every* load, including every
    hot-reload — so e.g. a `--target` flag keeps winning even if the
    file changes `target` underneath it, while fields you didn't
    override still hot-reload normally from the file.
  - If `--config`/`TAP_CONFIG` isn't set at all, the proxy runs with a
    static configuration built entirely from flags/env — no file, no
    watch, no hot-reload.
- `listen_addr`, `timeouts` and `target_ca_cert` are the only fields that
  *don't* hot-reload: they're read once, when the listener/transport are
  built at startup, so a later file change to those is logged as requiring a
  restart, not silently ignored. Everything else hot-reloads at
  runtime: `target`, `inbound.auth` (the trusted Basic/JWT/SAML
  sources and the login page, see [Auth](#auth) below) and `acl`.
- A malformed or invalid config write is logged and discarded — the
  previously loaded config stays live, so a transient bad write never
  takes the proxy down.
- The backend target swaps atomically: a request already in flight when
  the target changes always completes against the backend it started
  with.

## Configuration

Every field is settable via a flag, an environment variable (`TAP_`
prefixed), or a YAML file field — see [`config.example.yaml`](./config.example.yaml)
for the file form:

| Flag | Env var | YAML key | Default |
|---|---|---|---|
| `--config` | `TAP_CONFIG` | *(n/a — this selects the file itself)* | — |
| `--target` | `TAP_TARGET` | `target` | *(required if `--config` isn't set)* |
| `--target-ca-cert` | `TAP_TARGET_CA_CERT` | `target_ca_cert` | *(none: the system roots verify an `https` target)* |
| `--trust-forwarded-headers` | `TAP_TRUST_FORWARDED_HEADERS` | `trust_forwarded_headers` | `false` |
| `--listen-addr` | `TAP_LISTEN_ADDR` | `listen_addr` | `:8080` |
| `--timeout-read-header` | `TAP_TIMEOUT_READ_HEADER` | `timeouts.read_header` | `5s` |
| `--timeout-read` | `TAP_TIMEOUT_READ` | `timeouts.read` | `30s` |
| `--timeout-write` | `TAP_TIMEOUT_WRITE` | `timeouts.write` | `30s` |
| `--timeout-idle` | `TAP_TIMEOUT_IDLE` | `timeouts.idle` | `120s` |
| `--timeout-dial` | `TAP_TIMEOUT_DIAL` | `timeouts.dial` | `5s` |
| `--timeout-response-header` | `TAP_TIMEOUT_RESPONSE_HEADER` | `timeouts.response_header` | `15s` |
| `--inbound-auth-jwt-json` | `TAP_INBOUND_AUTH_JWT_JSON` | `inbound.auth.jwt` | *(none — file's list, if any, passes through)* |
| `--inbound-auth-saml-json` | `TAP_INBOUND_AUTH_SAML_JSON` | `inbound.auth.saml` | *(none — file's source, if any, passes through)* |
| `--inbound-auth-basic-json` | `TAP_INBOUND_AUTH_BASIC_JSON` | `inbound.auth.basic` | *(none — file's source, if any, passes through)* |
| `--inbound-auth-login-page-json` | `TAP_INBOUND_AUTH_LOGIN_PAGE_JSON` | `inbound.auth.login_page` | *(none, file's value, if any, passes through)* |
| `--inbound-oauth-server-json` | `TAP_INBOUND_OAUTH_SERVER_JSON` | `inbound.oauth_server` | *(none; the file's block, if any, passes through)* |
| `--outbound-token-json` | `TAP_OUTBOUND_TOKEN_JSON` | `outbound.token` | *(none; the file's block, if any, passes through)* |
| `--acl-json` | `TAP_ACL_JSON` | `acl` | *(none; the file's rules, if any, pass through)* |

A no-file, flags-only run, for example:

```sh
token-auth-proxy --target http://localhost:9000 --listen-addr :8080
```

`GET /healthz` always returns `200 OK` without touching the backend —
mount it as a Kubernetes liveness/readiness probe.

**An `https` target with a private CA.** Set `target_ca_cert` to the CA bundle (PEM, or
that PEM base64 encoded; in YAML `target_ca_cert: "${file:/path/to/ca.crt}"`). It
*replaces* the system roots for the backend connection, like a source's `ca_cert`, so a
wrong bundle fails the connection instead of quietly falling back to public trust. The
server name is still verified against the certificate. It only applies to an `https`
target, and is read at startup: changing it needs a restart.

**Behind a gateway that ends TLS.** The backend is told how each request came in through
`X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto`. The proxy sets these itself,
so behind such a gateway the backend hears `http` and may build links that start with it, as
a container registry does for uploads. Set `trust_forwarded_headers: true` to keep the
gateway's host and scheme and add to its `X-Forwarded-For`. Only do so when nothing but the
gateway can reach the proxy, or when the backend doesn't rely on them, since any client can
send these headers.

### Value references (`${env:...}` / `${file:...}`)

Any string value **in the config file** can pull its content in from
somewhere else, resolved after the YAML is parsed and before it's
validated:

```yaml
target: "${env:BACKEND_URL}"
inbound:
  auth:
    basic:
      users:
        - username: alice
          password_hash: "${file:/run/secrets/alice.bcrypt}"
```

- **`${env:NAME}`** — the environment variable `NAME`. An unset
  variable is an error: the load fails rather than silently
  substituting an empty value. A variable that's set but empty resolves
  to `""`.
- **`${file:/path}`** — the file's contents, with exactly one trailing
  newline stripped so `echo secret > f` and `printf secret > f` behave
  the same. A relative path resolves against **the config file's own
  directory**, not the process's working directory. Files over 1 MiB
  are rejected.
- Both forms can appear mid-string and more than once:
  `"https://${env:IDP_HOST}/metadata"`.
- **`$` is only special immediately before `{`.** Everything else —
  including a bcrypt hash like `$2y$12$...`, the one value in this
  schema guaranteed to contain `$` — passes through byte-for-byte with
  no escaping. Write `$${` if you need a literal `${`.
- A `${...}` that isn't a reference (`${HOME}`, `${C:\path}`) is left
  exactly as written. A reference naming a type that doesn't exist
  (`${vault:x}`) is an error rather than a passthrough, since that's a
  typo in something clearly meant as a reference.
- Errors name the config key that failed, and a failure during a
  *reload* keeps the previously loaded config live, exactly like a
  malformed file does.
- **Only the config file is interpolated.** Flags, `TAP_` environment
  variables and the `TAP_*_JSON` blobs are taken literally — they're
  already coming from the environment.
- **Referenced files aren't watched.** The watcher watches the config
  file's directory only, so rotating a `${file:...}` secret takes
  effect on the next config reload or restart.

The existing `session_signing_key_env` / `sp_key_env` fields, which
name an environment *variable* rather than holding a value, are
unchanged and keep working.

## Auth

`inbound`/`outbound` are top-level config sections, siblings of
`target`/`listen_addr`/`timeouts`. `inbound.auth.jwt` (a **list**),
`inbound.auth.saml` (**at most one** source, not a list — no per-path
routing exists to pick among multiple IdPs by) and `inbound.auth.basic`
(**at most one** source, for its own reason — a challenge names exactly
one realm, and two user lists guarding one backend is one user list)
describe trusted credential sources. `inbound.oauth_server` and
`outbound.token`, which go together, turn the proxy into an OAuth server
that issues tokens the backend trusts (see [OAuth server](#oauth-server)). `outbound.prom_label_proxy` enforces
Prometheus label matchers on forwarded requests (see
[Prometheus label enforcement](#prometheus-label-enforcement)). See
[`config.example.yaml`](./config.example.yaml) for a full commented-out
example of each.

**There is no separate `enabled` switch** for any of them — a source
counts as active unless it's `disabled: true`; the same field also lets
you pull one JWT source out of rotation, or stage a source without
going live, without touching the rest. Both `target` and `inbound.auth`
hot-reload together when `--config`/`TAP_CONFIG` is set — add, remove,
edit, or (re-)enable a source and it takes effect on the next request,
no restart.

### JWT (enforced)

A request matching a configured, non-disabled JWT source's `issuer`
must carry a valid token or the proxy responds `401` before the request
reaches the backend. With zero non-disabled JWT sources configured,
nothing is enforced and every request passes through unchanged — unless
a SAML source is also configured and enabled, in which case SAML takes
over; see below for how the two combine.

- **Credential extraction**: `credentials` is a list of places to look
  for the token (`header`/`cookie`/`query`, each with an optional
  prefix like `"Bearer "`), tried in order, first successful extraction
  wins — it defaults to the `Authorization` header if omitted.
  `location: basic` takes the token from the password of an
  `Authorization: Basic` credential and ignores the username, for clients
  such as `docker` that can only send a username and password. It takes no
  `name` or `prefix`, and can't be combined with `inbound.auth.basic`.
- **Routing**: the token's own (unverified) `iss` claim selects which
  configured source's keys and policy to verify under — never any other
  unverified field. Usually one source per issuer, but more than one
  is allowed (e.g. rolling a JWKS/CA migration): they're tried in the
  order they're listed, and the first to fully verify the token wins.
  Each source is identified by `name`, which defaults to its own
  `issuer` and only needs setting explicitly once two sources share
  one.
- **Key material**: a `jwks_url` or `oidc_discovery_url` (exactly one).
  An OIDC discovery document's `jwks_uri` is resolved once and then
  treated exactly like a directly configured `jwks_url`; the
  document's `issuer` must match the source's configured `issuer`, and
  its advertised signing algorithms are never consulted.
- **TLS trust for those endpoints**: `ca_cert`, an optional PEM CA
  bundle (or that same PEM, base64-encoded — handy for pasting inline
  into `--inbound-auth-jwt-json`/`TAP_INBOUND_AUTH_JWT_JSON`, which
  have no `${file:...}` support and no YAML block-scalar syntax to
  carry raw PEM's newlines) used to verify the certificate presented by
  `jwks_url` / `oidc_discovery_url` (and the `jwks_uri` a discovery
  document resolves to). It **replaces** the system trust store for
  this source rather than adding to it, so pinning the wrong bundle
  fails the fetch instead of quietly falling back to public trust. It
  covers key material only — the backend and the SAML IdP metadata
  fetch are unaffected (a SAML source has its own `ca_cert`). Write `ca_cert: "${file:/path/to/ca.crt}"`
  ([value references](#value-references-env--file)) to load it from a
  mounted file; a rotated CA takes effect on the next reload. Setting it
  on an `http://` endpoint is a config error, since it would never be
  used. An invalid `ca_cert` (bad PEM, bad base64, or content that
  isn't a certificate) fails the config load.
- **Verification**: signature under one of `algorithms` (defaults to
  `["RS256"]` — this list is always authoritative, never the token's own
  `alg` header or anything a JWKS/discovery document claims about
  itself, per [RFC 8725 §3.1](https://www.rfc-editor.org/rfc/rfc8725#section-3.1)),
  `exp` (required — a token with no expiration is always rejected) and
  `nbf` within `clock_skew` leeway, `aud` against `audiences` (any-of,
  unrestricted if omitted), and `iss` matching exactly.
- **On rejection**: `401` with a `WWW-Authenticate: Bearer` header (or
  `Bearer error="invalid_token"` if a credential was present but
  invalid) and a minimal plaintext body — the specific reason
  (expired, wrong issuer, bad signature, ...) is never included in the
  response, only in the proxy's own structured logs.
- **When the keys can't be fetched**: `503` with `Retry-After` (30 seconds, the
  resolver's retry window) and no `WWW-Authenticate`, logged as
  `keys_unavailable` at warn level. The token was never judged, so this is
  not a `401 invalid_token`.
- **Limitation**: a `query`-location credential is forwarded to the
  backend as part of the URL, which [RFC 6750 §2.3](https://www.rfc-editor.org/rfc/rfc6750#section-2.3)
  discourages (it can end up in access logs, `Referer` headers, browser
  history) — prefer `header` or `cookie` where the client supports it.

`inbound.auth.jwt` is also settable via
`--inbound-auth-jwt-json`/`TAP_INBOUND_AUTH_JWT_JSON`, a **JSON array**
fully replacing the list (not merged with the file's value), using the
same snake_case field names as YAML:

```sh
TAP_INBOUND_AUTH_JWT_JSON='[{"name":"internal-k8s","issuer":"https://kubernetes.default.svc","jwks_url":"https://kubernetes.default.svc/openid/v1/jwks"}]'
```

The value is always inline JSON, never a file path — for a larger or
more complex source list, use `--config`/`TAP_CONFIG` instead. Like
every other override, a flag wins over its env var, and (when
`--config` is also set) it's re-applied on every hot-reload, so it keeps
winning over whatever the file says for that field. Duration fields
inside the JSON (`jwks_cache_ttl`, ...) should be written as strings
(`"10m"`), the same as in YAML.

### Browser login with OIDC

A JWT source whose issuer is an OpenID Provider can also sign browsers
in. Add a `login` block to the source (the source needs
`oidc_discovery_url`, since the authorization and token endpoints come
from the discovery document):

```yaml
inbound:
  auth:
    jwt:
      - issuer: https://idp.example.com/application/o/proxy/
        oidc_discovery_url: https://idp.example.com/application/o/proxy/.well-known/openid-configuration
        login:
          client_id: my-proxy
          client_secret: ${env:PROXY_OIDC_CLIENT_SECRET}   # omit for a public client
          sp_base_url: https://proxy.example.com
```

**`login` fields** (all per source):

| Field | Default | Meaning |
|---|---|---|
| `client_id` | required | OAuth client ID; also the default `audiences` (if you set `audiences` it must include it) |
| `client_secret` | none | Makes it a confidential client. Use `${env:NAME}` or `${file:PATH}`. Omit for a public client |
| `token_auth_method` | `client_secret_basic` | `client_secret_basic` or `client_secret_post`; only with a secret |
| `sp_base_url` | required | The proxy's own origin as the browser sees it |
| `callback_path` | `/_tap/oidc/callback` | Register `sp_base_url + callback_path` as the redirect URI |
| `scopes` | `openid profile email` | Requested scopes; must include `openid` |
| `cookie_name` | `tap_id_token` | The ID token cookie; letters, digits and `!#$%&'*+-.^_`|~` only, and not starting with `tap_login_` |
| `label` | the source name | Button text on the login picker |
| `refresh` | `false` | Renew the session with a refresh token (see below) |
| `refresh_max_age` | `720h` | Lifetime of the refresh cookie; only with `refresh` |
| `end_session` | `false` | Make `/_tap/logout` also end the session at the identity provider (see [Logging out](#logging-out)) |
| `post_logout_redirect_uri` | none | Where the provider sends the browser afterwards; must be registered with it; only with `end_session` |

- **Confidential or public.** With `client_secret` (write it as `${env:NAME}` or `${file:PATH}`,
  not inline) the proxy authenticates to the token
  endpoint with the secret, via `token_auth_method`
  (`client_secret_basic`, the default, or `client_secret_post`).
  Without it the proxy is a public client and relies on PKCE alone. PKCE
  (S256) is used in both cases.
- **Flow.** A credential-less browser navigation (`GET`/`HEAD` accepting
  `text/html`) is redirected to the IdP with `state`, `nonce` and a PKCE
  challenge. The callback (`callback_path`, default `/_tap/oidc/callback`,
  relative to `sp_base_url`; register `sp_base_url + callback_path` as
  the redirect URI) checks `state`, exchanges the code, verifies the ID
  token and its `nonce`, and stores the ID token in a cookie
  (`cookie_name`, default `tap_id_token`), then returns the browser to
  the page it asked for.
- **Scopes and claims.** `login.scopes` (default `openid profile email`)
  decides which claims the ID token carries, and ACL `claims` can only
  match what is in it. Many IdPs only include `groups` (or similar) when
  that scope is requested, so add it, e.g. `scopes: [openid, profile, email, groups]`.
  `openid` is required.
- **No separate session.** The login cookie is added to the source's
  `credentials`, so every later request is verified by the ordinary JWT
  leg and ACLs use `mode: jwt` with `source` and `claims` as for any
  bearer token. The session therefore lasts as long as the ID token (unless
  refresh is on, below); the token must also fit in a cookie (about 4KB).
  `audiences` defaults to the `client_id`; if you set it, it must contain
  the `client_id`.
- **Logging out.** <a id="logging-out"></a>`/_tap/logout` (GET, HEAD or POST) clears the SAML session cookie, every login source's ID token and refresh cookies, and the remembered sign-in choice, then redirects to `return_to` (a same-origin path, default `/`, which lands on the sign-in page). It is served by the proxy and skips ACLs, like the other `/_tap/` routes, and is only available when SAML or a login source is configured. Clearing cookies forgets the session here only: if the identity provider's own session is still alive, signing in again is instant. Set `login.end_session: true` and the redirect goes to the provider's `end_session_endpoint` (from its discovery document) with the ID token as `id_token_hint`, ending that session too; add `post_logout_redirect_uri` to bring the browser back, after registering it with the provider. A provider that advertises no `end_session_endpoint` gets the local logout. Basic credentials are held by the browser itself, so no response can clear them, and SAML single logout is not supported.
- **Refresh tokens.** Set `login.refresh: true` to keep a browser signed in
  past the ID token's expiry. The refresh token is stored in a second
  cookie (`<cookie_name>_refresh`, lasting `refresh_max_age`, default
  30 days) and never forwarded to the backend. When a request arrives
  with that cookie but no ID token, the proxy redeems it, sets fresh
  cookies, and the request carries on as if the session had not expired,
  for browser and API requests alike. The IdP has to issue refresh
  tokens to this client, which usually means adding `offline_access` to
  `scopes` yourself (it is not added for you, since some IdPs reject
  it); a warning is logged at login if none is issued. If the IdP
  refuses the token (revoked, expired) the cookie is cleared and a
  browser goes through a full login; if the IdP is unreachable the
  request gets a `503` and the cookie is kept. A login cookie that
  fails verification (the browser's clock is behind and the token has
  expired by the proxy's, or the IdP rotated its signing key) is treated
  as an expired session: it is dropped and renewed the same way, or the
  browser goes through login again. A token sent in a header is never
  treated like this; it is a plain `401`. Parallel requests share
  one redemption (for 30 seconds per refresh token, per process), so a
  rotating IdP sees each token once; behind several replicas without
  sticky routing a rotating IdP can still see a reuse.
- **Other clients.** Requests that are not browser navigations still get
  the plain `401`. Bearer tokens in the `Authorization` header keep
  working on the same source.
- **More than one source.** Each source with a `login` block is a
  separate login method with its own client, scopes and cookies, and
  gets its own button on the picker. Their `callback_path` and
  `cookie_name` values must differ (validation rejects duplicates):

  ```yaml
  inbound:
    auth:
      jwt:
        - name: authentik
          issuer: https://auth.example.com/application/o/proxy/
          oidc_discovery_url: https://auth.example.com/application/o/proxy/.well-known/openid-configuration
          login:
            client_id: proxy-a
            client_secret: ${env:AUTHENTIK_SECRET}
            sp_base_url: https://proxy.example.com
            scopes: [openid, profile, email, groups]
        - name: google
          issuer: https://accounts.google.com
          oidc_discovery_url: https://accounts.google.com/.well-known/openid-configuration
          login:
            client_id: proxy-b
            sp_base_url: https://proxy.example.com
            callback_path: /_tap/oidc/google/callback
            cookie_name: tap_id_token_google
            scopes: [openid, email]
  ```

- **Several methods, one picker.** When more than one interactive method
  is configured (SAML, Basic, and each JWT source with `login`), a
  credential-less browser navigation is redirected to `/_tap/login`, a
  page with one button per method (`login.label` names a JWT source's
  button, defaulting to the source name). Choosing Basic answers with a
  `401` challenge so the browser shows its password prompt; choosing
  SAML or OIDC starts that flow. The choice is remembered in a
  `tap_login_method` cookie so the picker is skipped next time. With a
  single method there is no picker. The `/_tap/login` paths and the default
  callback (`/_tap/oidc/callback`) are served by the proxy and never reach
  the backend; keep `/_tap/` out of your backend routes.
- **Styling the picker.** `inbound.auth.login_page.css` is appended
  after the built-in styles. Override the custom properties `--bg`,
  `--fg`, `--card`, `--line`, `--accent` and `--accent-fg`, or target
  the classes `tap-login` (the card), `tap-login-title` and
  `tap-login-method` (each button). `${file:/path/to.css}` keeps the
  stylesheet in its own file. It may not contain `</style`.

### Basic (enforced)

`inbound.auth.basic` is a fixed list of users with bcrypt password
hashes. With it configured and not disabled, a request must present a
matching `Authorization: Basic` credential or it never reaches the
backend.

```yaml
inbound:
  auth:
    basic:
      realm: "internal tools"      # optional, defaults to "restricted"
      users:
        - username: alice
          password_hash: "$2y$12$..."
        - username: bob
          password_hash: "${file:/run/secrets/bob.bcrypt}"
```

- **bcrypt only.** `password_hash` must be a bcrypt hash; a plaintext
  password is rejected at config-load time, naming the user, rather
  than silently rejecting every login afterwards. Generate one with
  `htpasswd -bnBC 12 "" 'password' | tr -d ':\n'`. A hash is a
  verifier, not a credential, so it's fine directly in the config file;
  `${file:...}`/`${env:...}` ([above](#value-references-env--file))
  work here too.
- **`realm`** is what a browser shows in its login dialog and what
  clients scope a saved password to. Quotes, backslashes and control
  characters are rejected at load time.
- **On rejection**: `401` with
  `WWW-Authenticate: Basic realm="...", charset="UTF-8"` and a minimal
  plaintext body. An unknown username and a wrong password are answered
  identically, log the same `bad_credential` reason, and take the same
  time to answer — there's no way to tell from the outside which of the
  two happened.
- **Verified credentials are cached for 5 minutes**, since bcrypt costs
  tens to hundreds of milliseconds by design and a Basic credential is
  re-presented on every request. This is not a revocation window: any
  change to the basic source drops the cache, so removing a user takes
  effect immediately.
- **Under sustained load, verification can shed requests.** Concurrent
  bcrypt comparisons are capped; past a 5-second wait a request gets
  `503` with `Retry-After` and logs `basic_saturated`, rather than a
  `401` that would wrongly blame the credential.
- The `Authorization` header is **forwarded to the backend unchanged**,
  like every other leg.
- **Limitation**: browsers don't send `Authorization` on a CORS
  preflight `OPTIONS`, so preflights get a `401` — already true of the
  JWT leg.

`inbound.auth.basic` is also settable via
`--inbound-auth-basic-json`/`TAP_INBOUND_AUTH_BASIC_JSON`, a **JSON
object** fully replacing the source, following the same
precedence/hot-reload rules as the JWT and SAML overrides:

```sh
TAP_INBOUND_AUTH_BASIC_JSON='{"realm":"internal","users":[{"username":"alice","password_hash":"$2y$12$..."}]}'
```

Note this path is **not** interpolated (it's already an environment
value), so `${file:...}` inside the JSON stays literal text.

### SAML (enforced)

The SAML source is a full interactive SP integration: SP-initiated
redirect to the IdP, ACS callback, session cookie — all hot-reloadable.
A persistent SP keypair (`sp_key_env`/`sp_cert`) is optional: without
it, this proxy has no SP identity beyond its entity ID, which is fine
for most SaaS IdPs; with it, the IdP can send (and this proxy will
transparently decrypt) `EncryptedAssertion` elements — see the
limitation below for exactly who that does and doesn't unblock.

- **Unauthenticated request**: redirected (`302`) to the IdP's SSO URL
  with a short-lived, HS256-signed tracking cookie (`saml_`-prefixed)
  recording the original URL and the expected SAML request ID.
- **ACS callback** (`acs_path`, default `/_tap/saml/acs`): the IdP's `POST`ed assertion is
  signature-verified against `idp_metadata_url` (cross-checked that its
  `entityID` matches `issuer` — the SAML analogue of the JWT leg's
  issuer check), then a session cookie (`session_cookie`) is issued and
  the browser is redirected back to the URL it originally requested.
- **Session cookie**: HS256-signed with the secret named by
  `session_signing_key_env` (an env var *name*, never the key itself in
  YAML; that env var's value must be **at least 32 bytes**), valid for
  `session_duration` (default 12h). A missing, tampered, or expired
  session redirects back to the IdP exactly like a fresh unauthenticated
  request — never a `401`.
- **IdP metadata**: fetched from `idp_metadata_url` and cached for
  `idp_metadata_cache_ttl` (default 1h), or until the earliest signing
  certificate in it expires if that comes sooner (never refetched more
  than once a minute, so an IdP that still publishes an expired
  certificate isn't hammered); a refresh failure keeps serving
  the last-known-good metadata rather than logging every active session
  out, but the *first* fetch (nothing cached yet) fails closed — there's
  no sensible degraded behavior without at least one working fetch. A
  failed refresh is retried after 5 minutes (or the TTL, if shorter). An
  ACS callback that fails validation triggers one extra fetch and a
  second try with the fresh metadata, at most once a minute, so an IdP
  that rotated its signing key doesn't lock users out until the cache
  expires.
- **`ca_cert`** (optional): a PEM CA bundle (or that same PEM,
  base64-encoded) used to verify the TLS certificate of
  `idp_metadata_url`, for an IdP behind a private CA. Like the JWT
  source's, it **replaces** the system trust store for that fetch rather
  than adding to it, and it covers the metadata fetch only: the
  browser talks to the IdP's SSO endpoint directly. Write
  `ca_cert: "${file:/path/to/ca.crt}"` to load it from a mounted file.
  An invalid bundle, or one set on an `http://` metadata URL, fails the
  config load.
- **`sp_base_url`** (required): this proxy's own externally-reachable
  origin, e.g. `https://proxy.example.com` — used to build the ACS URL
  advertised to the IdP. **Must be `https://` in any real deployment**:
  the IdP's ACS `POST` is cross-site, so the tracking cookie needs
  `SameSite=None`, which browsers only honor on `Secure` (https)
  cookies. `http://` is accepted (and warned about at startup) purely
  for local dev/test, where the IdP is reachable over plain HTTP too.
- **`sp_key_env`/`sp_cert`** (optional, must be set together or not at
  all): an RSA keypair this proxy persists and advertises as an
  encryption key in its own SP metadata. `sp_key_env` is an env var
  *name* holding a PEM-encoded RSA private key (PKCS#1 or PKCS#8),
  never the key itself in YAML — same convention as
  `session_signing_key_env`. `sp_cert` is the matching PEM-encoded
  X.509 certificate; being public, it's fine directly in YAML. When
  set, an IdP that encrypts assertions (rather than sending them
  plaintext) is decrypted transparently on the ACS callback — this
  does **not** enable signed `AuthnRequest`s, a separate, still
  unimplemented capability (see the limitation below).

`inbound.auth.saml` is also settable via
`--inbound-auth-saml-json`/`TAP_INBOUND_AUTH_SAML_JSON`, a
**JSON object** (not an array) fully replacing the source, following
the same precedence/hot-reload rules as the JWT override above.

**When more than one mode is configured and enabled**, per request, in
order:

1. The **ACS path** is always dispatched to SAML first, regardless of
   anything else.
2. If an `Authorization: Basic` credential was presented, **basic alone
   decides** — a bad password gets `401`, never a SAML redirect and
   never a JWT check. Basic is ahead of JWT deliberately: a JWT source
   configured to read the `Authorization` header with no `prefix` would
   otherwise swallow a Basic credential and reject it as a malformed
   token. (That exact pairing is rejected at config-load time, so this
   ordering is a second line of defense rather than the only one.) The
   consequence to know: a client sending a Basic header *and* a JWT in
   a cookie or query parameter is judged on the Basic credential alone.
3. Otherwise, if a **JWT**-shaped credential was actually presented
   (any configured `credentials` location had a non-empty value), JWT
   alone decides — a bad bearer token gets `401`, never a SAML
   redirect.
4. Otherwise a credential-less request is handled as a browser login,
   depending on how many interactive methods (SAML, Basic, and JWT
   sources with `login`) are configured. With two or more, a browser
   navigation goes to the method it chose before, or to the login picker
   (see "Browser login with OIDC"). With exactly one: **SAML** makes the
   redirect-or-forward decision; a JWT source with `login` redirects a
   browser navigation to the IdP. Note this comes *before* step 5, so
   with SAML enabled a credential-less request is redirected to the IdP
   and never sees a Basic challenge, unless the picker is in play and
   Basic was chosen. Callbacks (SAML ACS, OIDC) and `/_tap/login` are
   dispatched ahead of step 2.
5. Otherwise the `401` carries a challenge for **each** enabled mode
   (`Basic realm="..."` and/or `Bearer`), as separate
   `WWW-Authenticate` header lines. With a JWT source that reads
   `location: basic`, JWT's challenge is `Basic` instead of `Bearer`,
   since `docker` gives up on a `Bearer` challenge that names no token
   endpoint. With the OAuth server enabled both are sent, so `docker`
   can't log in there.

A request that's neither a JWT-only nor a SAML-only shape (e.g. a JSON
API client with no way to display an IdP login page) has no special
handling — see the content-negotiation gap below.

**Not implemented, deliberately out of scope for now:**

- **Signed `AuthnRequest`s.** `sp_key_env`/`sp_cert` (above) enable
  decrypting `EncryptedAssertion` elements, but never turn on
  `SignRequest` — the two are independent capabilities in the
  underlying SAML library, and this proxy never signs its own
  `AuthnRequest`s regardless of whether a keypair is configured. An IdP
  that specifically requires signed `AuthnRequest`s (`WantAuthnRequestsSigned`
  in its metadata) won't accept requests from this proxy. Commercial
  SaaS IdPs (Okta, Entra ID, and similar) don't require this by
  default; some individual Shibboleth deployments opt into requiring it
  per-SP, though it isn't the InCommon/eduGAIN federation-wide default
  the way encrypted assertions are.
- **Single Logout** and **IdP-initiated login** — no SLO URL field, and
  IdP-initiated login is never accepted (accepting it would require
  disabling the `InResponseTo` replay check entirely).
- **Content negotiation on the redirect-vs-401 decision.** A
  credential-less request always gets SAML's `302` when SAML is
  enabled, even a `POST` or a JSON API call for which a redirect to an
  HTML login page is useless and loses the request body. There's no
  `Accept`-header sniffing to choose `401` over `302` in this build.
- **SP metadata endpoint.** No schema field for its path; most real
  deployments exchange SP metadata with the IdP out-of-band anyway.

**Breaking change note**: `sp_base_url` is a required field with no
default. Any existing SAML source config predating this needs it added
— previously a SAML source only affected config validation, so this
couldn't have been silently relied upon before.

### OAuth server

`inbound.oauth_server` and `outbound.token`, configured together, make the
proxy an OAuth 2.0 authorization server for tools that need a token to call
the backend (an MCP client such as Claude Code, for instance). People sign in
with a login method the proxy already has (SAML, OIDC login or Basic) and the
proxy hands the client an access token and a refresh token. For a walkthrough
see the [MCP OAuth server guide](docs/guides/mcp-oauth-server.md); this is the
reference.

- **Stateless.** Nothing is stored. A login request, an authorization code and
  a refresh token are AES-256-GCM sealed values that carry what they need, each
  bound to its own kind so one never opens as another. Access tokens are ES256
  JWTs. Any number of replicas can serve the same flow with no sticky routing.
- **Public clients only**, with PKCE `S256` required. The only grants are
  `authorization_code` and `refresh_token`. A redirect URI is an exact `https`
  URL, or an `http` loopback URL (`localhost`, `127.0.0.1`, `[::1]`) that matches
  scheme, host and path with any port.
- **Tokens** carry `iss` (`<sp_base_url>/_tap/oauth`), `aud`, `sub`, `groups`,
  `email` (when the login has one), `client_id`, `iat`, `nbf`, `exp` and `jti`.
  They are verified by the ordinary [JWT leg](#jwt-enforced) as a source named
  `tap-oauth` (derived from the configuration; it has no JWKS URL and cannot be
  declared by hand), so audience, issuer, expiry, algorithm and
  [ACL](#authorization-acls) rules apply as they do to any token, and the token
  is forwarded to the backend unchanged. A request is refused when its token's
  subject is on the denylist.
- **Discovery.** With the server enabled, the proxy's bearer challenges carry
  `resource_metadata="<sp_base_url>/_tap/oauth/protected-resource"` (RFC 9728),
  both the plain `Bearer` challenge and the `invalid_token` one.

#### Configuration

`inbound.oauth_server`:

| Field | Default | Meaning |
|---|---|---|
| `sp_base_url` | required | The proxy's origin as the browser sees it; no path, query or credentials |
| `mcp_url` | required | Public URL of the protected endpoint; same origin as `sp_base_url`, with a path that is not one the proxy serves itself |
| `code_ttl` | `60s` | Lifetime of a finished login and the authorization code made from it (5s to 5m) |
| `refresh_absolute_lifetime` | `24h` | Counted from the login; refreshing never extends it (up to 365d) |
| `sealing_keys` | required | List of base64 32-byte keys. The first seals; every key opens |
| `clients` | required unless `dynamic_registration` is on | List of `{id, redirect_uris}`; ids unique |
| `dynamic_registration.enabled` | `false` | Lets clients register themselves at `/_tap/oauth/register` ([RFC 7591](#dynamic-client-registration)), so nobody has to enter a client ID |
| `dynamic_registration.redirect_uris` | none | The exact `https` redirect URIs a registering client may use (at most 20). With none, only loopback `http` URIs are accepted. Read live |
| `denylist.subjects` | none | Subjects (compared ignoring case; no surrounding whitespace) refused at login, at code exchange, at refresh and on every request |
| `disabled` | `false` | Staged but off, like a source's `disabled` |

`outbound.token`:

| Field | Default | Meaning |
|---|---|---|
| `signing_keys` | required | List of `{kid, private_key}`, P-256 in PEM (PKCS#8 or SEC1). The first signs; all are published and verify |
| `access_token_ttl` | `15m` | 1m to 1h |
| `audience` | `mcp_url` | The `aud` of issued tokens, checked by the proxy |
| `claims.subject` / `.email` / `.groups` | `sub` / `email` / `groups` | The claim (JWT login) or attribute (SAML) of the login that each value is copied from. A Basic login's subject is its username |

Both blocks hot-reload, and are overridable with `--inbound-oauth-server-json`
and `--outbound-token-json` (or the matching `TAP_` variables). Keys are best
written as `${file:PATH}` references. Validation rejects: one block without the
other; no way to log in (`inbound.auth.saml`, a JWT source with `login`, or
`inbound.auth.basic`); `mcp_url` on another origin; a JWT source named
`tap-oauth`; a SAML `acs_path` or login `callback_path` under `/_tap/oauth`.
The `tap-oauth` source stays present, disabled, while the server is `disabled`,
so ACL rules that name it keep the configuration valid.

The server rebuilds itself when keys, clients or URLs change; lifetimes,
claim names and the denylist are read live.

With `inbound.auth.saml` as the login, a request that is not a browser navigation
(a `GET` or `HEAD` accepting `text/html`) and has no valid SAML session is answered
with the bearer challenge instead of a redirect to the IdP, so a client that probes the
protected URL can find the login. Sessions are still honored and browsers still redirected.

#### Login

`/_tap/oauth/login` runs the proxy's own authentication (the same legs, in the
same order, as for any request) and hands the result to the OAuth flow. Only
what the proxy itself authenticated is used; nothing about the person is read
from the request. Before a code is issued:

- the person's subject is checked against the denylist;
- the [ACL](#authorization-acls) is evaluated for the token they would get (the
  `tap-oauth` source with their `sub`, `email` and `groups`) on `POST` to the
  `mcp_url` path, and a person it would refuse is refused now; with no ACL rules
  everyone authenticated passes;
- a request that authenticated with a token this server issued is refused, so a
  stolen access token cannot be turned into a new refresh token.

A login request is valid for 10 minutes; the finished login for `code_ttl`.
Only `GET` reaches the login route.

#### Dynamic client registration

With `dynamic_registration.enabled`, a client posts its metadata to
`/_tap/oauth/register` and gets a client ID back, so a person adds the server
by its URL alone. The discovery document then carries `registration_endpoint`.

- **Stateless.** The client ID is the registration, sealed like the other
  values (its own kind, so it opens as nothing else). It never expires on its
  own; replacing every sealing key revokes all registered clients.
- **Public clients only.** `token_endpoint_auth_method` must be `none` (or
  absent), `grant_types` a subset of `authorization_code` and `refresh_token`,
  `response_types` `["code"]`. PKCE is required as for any client.
- **Redirect URIs are the control.** Each must be an `http` loopback URI
  (`localhost`, `127.0.0.1`, `[::1]`, any port) or an exact entry of
  `dynamic_registration.redirect_uris`; up to 10, no fragment or credentials.
  Anything else is `invalid_redirect_uri`. A registered client is checked
  against the live configuration on every request, so removing an entry, or
  turning registration off, ends the clients that relied on it.
- **No authentication and no consent screen.** Anyone who can reach the server
  can register, but only for a callback the operator allowed, and a login still
  needs the person to sign in. A registration says nothing about who the client
  is: its name is only a label in the log.
- The body is limited to 16 KiB. The endpoint answers cross-origin requests.

#### Routes

Served by the proxy under `<sp_base_url>/_tap/oauth` and never forwarded; they
are outside the ACL and need no credential, except `/login`, which performs
one.

| Path | Purpose |
|---|---|
| `/authorize`, `/authorize/callback`, `/token`, `/jwks.json` | The flow and the public keys |
| `/login` | The hand-off described above |
| `/register` | `POST` client registration; `404` unless `dynamic_registration` is on |
| `/.well-known/openid-configuration` | Discovery: authorization code and refresh grants, public clients (`none`), `S256` only |
| `/protected-resource` | RFC 9728 metadata for `mcp_url` |

The same two documents are also served at the locations a client that ignores the
`resource_metadata` hint looks in: `/.well-known/oauth-protected-resource` (also
with the `mcp_url` path appended), and for the issuer
`/.well-known/oauth-authorization-server/_tap/oauth` and
`/.well-known/openid-configuration/_tap/oauth`. Every other path under
`/_tap/oauth`, including introspection, revocation, userinfo and device
authorization, answers `404`.
The two documents answer cross-origin requests (`Access-Control-Allow-Origin: *`, and
the preflight), for clients that run in a browser.

#### Limits

- An authorization code is not single use; it is bound to the PKCE challenge and
  expires after `code_ttl`.
- A refresh token is not single use. Each refresh issues a new one, but the old one
  stays valid until `refresh_absolute_lifetime` is over and reuse is not detected, so a
  stolen refresh token lasts that long. Keep the lifetime short; the denylist cuts a
  person off at once.
- There is no per-token revocation. Cut a person off with the denylist (takes
  effect on their next request), or sign everyone out by replacing the sealing
  keys.
- Groups are a snapshot taken at login. They are not refreshed; a changed
  membership applies at the next login, at the latest `refresh_absolute_lifetime`
  after the last.
- The login request and the finished login travel in URLs as encrypted values, and
  the proxy never logs them, but a load balancer or ingress in front of it will.
- Tokens are bearer tokens. Use `https` outside local testing.


## Authorization (ACLs)

`acl` is a top-level list of rules, a sibling of `target` and `inbound`.
It decides which authenticated identities may use which methods and
paths.

```yaml
acl:
  - principals:
      - mode: basic
        username: ingest
    methods:
      - POST
    paths:
      - /api/v1/push
  - principals:
      - mode: jwt
        source: github
        claims:
          repository_owner: my-org
      - mode: saml
        claims:
          groups: admins
    methods:
      - GET
    paths:
      - /prometheus/*
```

- **No `acl` (or an empty one) allows everything** that passes
  authentication, exactly as if ACLs didn't exist.
- **With any rule, the default is deny.** A request is allowed if at
  least one rule matches it, and otherwise gets `403 forbidden`. A
  request that fails authentication still gets its usual `401` (or SAML
  redirect); ACLs only ever apply after authentication succeeds.
- **A rule matches** when its method, its path and at least one of its
  principals all match.
  - `methods`: any of the listed methods, case-insensitive. `*` matches
    every method. Omitted means every method.
  - `paths`: an exact path, or a prefix when it ends in `/*` (`/x/*`
    matches `/x/` and `/x/a/b`, not `/x` or `/xy`). Omitted means every
    path.
- **A principal matches** when its `mode` matches the auth mode that
  authenticated the request and every other field it sets matches:
  - `username`: the Basic username (`basic` only).
  - `source`: the `name` of the JWT source that verified the token
    (`jwt` only).
  - `claims`: JWT claims or SAML attributes (not available for
    `basic`). The JWT `sub` claim and the SAML NameID are both exposed
    as a `sub` claim, so match either with `claims: {sub: ...}` -
    there's no separate subject field for `jwt`/`saml`. A value matches
    a claim equal to it, or an array claim containing it. Numbers and
    booleans compare by their written form (`"42"`, `"true"`). Only
    top-level claims are matched.
- **Paths must be clean.** While any rule exists, a request path
  containing `..`, `.` or `//` segments, or an encoded slash (`%2F`),
  gets a `403`, since the backend might resolve it differently from the
  path the rules were matched against.
- **Mistakes fail the load, not the request.** An unknown `mode`, a
  `source` that isn't a configured JWT source, a Basic `username` that
  isn't a configured user, a principal with only `mode`, or a malformed
  method or path is a config error, and on hot-reload the previous
  config stays live.
- The SAML ACS path is never subject to ACLs, so login keeps working.
- With no auth mode enabled at all, a non-empty `acl` denies every
  request.
- Denials log `reason=acl_denied` with the mode, source, subject,
  method and path, and count toward
  `authn_rejections_total{reason="acl_denied"}`. The subject is never a
  metric label.

## Prometheus label enforcement

`outbound.prom_label_proxy` restricts callers to their own Prometheus series,
in the manner of [prom-label-proxy](https://github.com/prometheus-community/prom-label-proxy),
with the label values taken from their token claims. It runs after the ACL
and is off unless the block is present. For a walkthrough see the
[Prom label proxy guide](docs/guides/prom-label-proxy.md); this is the reference.

```yaml
outbound:
  prom_label_proxy:
    path_prefixes:
      - /
    exempt:
      - mode: basic
        username: writer
    rules:
      - principals:
          - mode: jwt
            source: idp
        labels:
          - name: namespace
            claim: groups
            pattern: "tenant-(.+)"
      - principals:
          - mode: jwt
            source: k8s
        labels:
          - name: namespace
            claim: sub
            pattern: "system:serviceaccount:([^:]+):.+"
          - name: cluster
            claim: iss
    passthrough_paths:
      - /api/v1/status/buildinfo
```

| Field | Meaning |
| --- | --- |
| `path_prefixes` | Where the Prometheus and Alertmanager APIs live on the target. Defaults to `/`. |
| `exempt` | Principals forwarded unchanged, on any path. Same syntax as an ACL principal. |
| `rules` | Tried in order; the first whose `principals` match applies. `mode: jwt` or `mode: saml` alone matches every such caller. |
| `rules[].labels` | The labels enforced, all of them together. `claim` names a top-level JWT claim or SAML attribute. |
| `rules[].labels[].pattern` | Optional regular expression. A value must match it in full or is dropped, and its capture group, if any, becomes the label value. |
| `passthrough_paths` | Forwarded unchanged for callers a rule matched. Same syntax as ACL paths. |

Also settable as `--outbound-prom-label-proxy-json` or
`TAP_OUTBOUND_PROM_LABEL_PROXY_JSON`. Unknown top-level keys and unknown keys under
`outbound` fail the load, since a mistyped key here would otherwise disable
enforcement.

**Every request ends one of three ways.** An exempt principal is forwarded
unchanged. A caller matching a rule, with a value for each of its labels, is
enforced on the endpoints below or passed through on `passthrough_paths`.
Everything else gets a 403: no matching rule, a label left without a value, or
any other path.

One value gives `label="v"`, several give an escaped `label=~"a|b"`. A selector
of the caller's that can't overlap the enforced matcher is a 400, not a silent
rewrite.

| Endpoint | Enforcement |
| --- | --- |
| `/api/v1/query`, `query_range`, `query_exemplars` | Matchers injected into the PromQL, in the URL and in a urlencoded POST body. |
| `/api/v1/series`, `labels`, `label/<name>/values`, `/federate` | Matchers enforced on each `match[]`, or added if there are none. |
| `/api/v1/rules`, `/api/v1/alerts` | Response filtered to entries carrying every enforced label with an allowed value. |
| `/api/v2/alerts`, `/api/v2/alerts/groups` | Matchers added to the `filter` parameter. |
| `/api/v2/silences` (GET) | Response filtered to the caller's silences. |
| `/api/v2/silences` (POST), `/api/v2/silence/<id>` (DELETE) | See below. |

**Silences.** A silence belongs to a caller when every enforced label has an
equality matcher on a value they hold. Regex and negative matchers on an
enforced label never count. To create one, a caller with a single value has
its matcher set for them, and a caller with several names one. At least one
other matcher is required. Updating or deleting a silence first looks it up on
the target and answers 403 unless the caller owns it.

Rule and alert responses that can't be parsed answer 502 rather than being
forwarded unfiltered. Rejections count under the `prom_label_denied` reason.

## Observability

- **`GET /metrics`** is always mounted, unauthenticated, in Prometheus
  exposition format — point a Prometheus scrape config at it directly.
  No flag/env var turns this off; it costs nothing extra to leave on.
- **Traces and logs**, and *additionally* pushing metrics via OTLP, are
  off until you configure them — no YAML/`TAP_` fields for this, only
  the [standard OpenTelemetry environment
  variables](https://opentelemetry.io/docs/specs/otel/protocol/exporter/)
  every OTel-instrumented service already reads, e.g.
  `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_SERVICE_NAME`,
  `OTEL_RESOURCE_ATTRIBUTES`, and the per-signal
  `OTEL_EXPORTER_OTLP_{TRACES,METRICS,LOGS}_ENDPOINT` overrides. Setting
  the general endpoint (or a signal-specific one) turns that signal on;
  leaving all of them unset keeps the proxy fully inert on that front —
  no connection attempts, no export-failure log noise.
- Server-side spans (`otelhttp`) cover the proxied route only — not
  `/healthz` or `/metrics`, so probe/scrape traffic doesn't spam traces
  or double-count in its own metrics. Client-side spans cover every
  outbound call to the backend, and trace context propagates to it
  automatically.
- One custom metric: `authn_rejections_total{reason="..."}` — a
  Prometheus counter (regardless of OTLP config, since `/metrics` is
  always live) attributed by the same rejection reason already used in
  structured logs (`no_credential`, `bad_signature`, `expired`,
  `keys_unavailable`, `bad_credential`, `saml_metadata_unavailable`,
  `acl_denied`, ...). Generic HTTP metrics can't tell you *why* a request got a
  401/403/503; this can.
- Logs stay the same stdout JSON either way (`slog`); when trace export
  is configured, request-scoped log lines additionally carry
  `trace_id`/`span_id` and get forwarded to the OTel Logs SDK.
- This is a meaningfully larger dependency footprint than the rest of
  this project (the OTel SDK, its OTLP exporters, and
  `prometheus/client_golang`) — the accepted cost of speaking the real
  OTLP wire protocol rather than a lighter, non-standard alternative.

## Go package

`github.com/ThisIsQasim/token-auth-proxy/pkg/jwtverify` is the proxy's JWT
verification, for other Go programs that need to accept the same tokens
under the same rules: discovery with the issuer check, signing-key caching
and refresh, per-source `ca_cert`, the algorithm allowlist, required `exp`,
clock skew, any-of audiences, and claim matching (a value equal to the
claim or contained in an array claim). `pkg/jwtverify/jwtverifytest` is a
stand-in provider for tests.

```go
reg := jwtverify.NewRegistry(logger)
defer reg.Close()

src := jwtverify.Source{
	Issuer:           "https://token.actions.githubusercontent.com",
	OIDCDiscoveryURL: "https://token.actions.githubusercontent.com/.well-known/openid-configuration",
	Audiences:        []string{"https://collector.example.com"},
}
src.ApplyDefaults()
if err := src.Validate(); err != nil {
	return err
}
sources := []jwtverify.Source{src}
reg.Reconcile(sources)

res := reg.Verify(ctx, sources, rawToken, nil)
if res.Reason != "" {
	// Refused: log res.Reason with res.LogArgs, never send it back.
}
if jwtverify.ClaimsMatch(res.Claims, map[string]string{"repository_owner": "acme"}) {
	// ...
}
```

## Running locally

```sh
make run   # builds and runs against config.example.yaml
```

Or directly:

```sh
go build -o bin/token-auth-proxy ./cmd/token-auth-proxy
./bin/token-auth-proxy --config config.example.yaml
```

## Docker

```sh
docker build -t token-auth-proxy .
docker run -p 8080:8080 \
  -v $(pwd)/config.example.yaml:/etc/token-auth-proxy/config.yaml:ro \
  token-auth-proxy
```

Multi-arch (`linux/amd64` + `linux/arm64`) builds are validated in CI on
every push/PR and published to
[`ghcr.io/thisisqasim/token-auth-proxy`](https://github.com/ThisIsQasim/token-auth-proxy/pkgs/container/token-auth-proxy)
on merges to `main` (tagged by commit SHA).

## Testing

```sh
make test              # unit tests, race detector
make test-integration  # exec's the real binary; proves hot-reload end-to-end
make test-load         # soak test: config keeps flipping under concurrent traffic
make test-all          # all three
make bench             # throughput/allocation benchmark (not gated in CI)
```

`test-integration` and `test-load` build and run the real binary as a
subprocess rather than mocking anything — they need Go installed but
nothing else.

## Releases

Pushing a `vX.Y.Z` tag triggers [GoReleaser](https://goreleaser.com/) to:

- cross-compile binaries for linux/darwin/windows × amd64/arm64,
- publish a GitHub Release with archives, `checksums.txt`, and a
  changelog,
- build and push a multi-arch (`linux/amd64` + `linux/arm64`) Docker
  image to `ghcr.io/thisisqasim/token-auth-proxy:X.Y.Z` (note: no `v`
  prefix on the image tag — GoReleaser's `{{ .Version }}` strips it, even
  though the git tag itself is `vX.Y.Z`) and `:latest`.

Validate release config changes locally without publishing anything:

```sh
make release-dry-run
```

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md), particularly the one-time
`pre-commit install` step — commits are expected to pass `gofmt`,
`goimports`, `go vet`, and `golangci-lint` before they land.
