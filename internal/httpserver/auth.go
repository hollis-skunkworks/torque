package httpserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/hollis-labs/libs/security/auth"
	"github.com/hollis-labs/torque/internal/mcpscopes"
)

// AuthApp is the app id Torque uses for its scope strings, its audience
// default and the HOLLIS_AUTH_<APP> mode override.
const AuthApp = "torque"

// AuthConfig configures the shared go-auth guard (libs/security/auth).
// Tether is the token issuer: it mints Ed25519 JWTs that Torque verifies
// offline against the issuer's JWKS.
type AuthConfig struct {
	// Mode is off, permissive or enforce. Empty means ModeFromEnv with the
	// pre-cutover default, off: a presented token is verified and attributed,
	// but the legacy TORQUE_API_TOKEN gate still decides admission, so
	// current clients keep working.
	Mode auth.Mode
	// Issuer is the Tether base URL (also the required "iss" value). With no
	// Issuer and no JWKSURL/BootstrapKeyFile, JWT verification is off and
	// only the static token is recognised.
	Issuer           string
	Audience         string // default "torque"
	JWKSURL          string // default <Issuer>/.well-known/jwks.json
	BootstrapKeyFile string
	DenyListURL      string // default <Issuer>/auth/denylist when Issuer is set
	// AdditionalIssuers are further trusted JWT issuers (e.g. Warden) checked
	// beside the primary one above. A token is routed to the verifier whose
	// issuer matches its (unverified) "iss" claim, so a token from one issuer
	// never makes another issuer's JWKS refetch. Each admission is logged with
	// the issuer that admitted it (see admitLog).
	AdditionalIssuers []IssuerConfig
	// DenyListInterval is the deny-list poll period; default 30s. Revocation
	// takes effect within one interval after a successful poll. If the
	// deny-list endpoint is unreachable the last list stays in force (stale),
	// so this is not an upper bound during an outage, which matters for
	// long-lived service tokens.
	DenyListInterval time.Duration
	// StaticToken is the legacy TORQUE_API_TOKEN. It is registered as an
	// API-key principal with torque.* so it keeps working under enforce.
	StaticToken string
	// LocalKeysFile is the provider-owned named-key store (see LocalKeysFileName).
	// Empty disables local keys. The store is read on every request when it
	// changes, so mint and revoke need no reload.
	LocalKeysFile string
	// Addr is the listen address. It does not change how Torque starts (the
	// token-gated non-loopback rule in ValidateBind still governs startup), but
	// a reload may not relax the mode (enforce -> permissive/off, permissive ->
	// off) on a listener that is not loopback (a tailnet address is not).
	Addr string
	// ModeSource and File say where Mode came from and which auth.yaml (if any)
	// contributed, for the log line naming the effective mode. Informational.
	ModeSource string
	File       string
	Audit      func(auth.Event)
	Logger     *slog.Logger
}

// IssuerConfig is one additional trusted JWT issuer. Issuer is required (it is
// the "iss" value tokens are routed and checked by). Audience defaults to
// "torque"; JWKSURL defaults to <Issuer>/.well-known/jwks.json. DenyListURL has
// no default (issuers differ in where they publish it): set it explicitly.
type IssuerConfig struct {
	Issuer           string
	Audience         string
	JWKSURL          string
	BootstrapKeyFile string
	DenyListURL      string
}

// reloadFetchTimeout bounds the first JWKS / deny-list fetch a reload requires.
const reloadFetchTimeout = 10 * time.Second

// Auth is the go-auth guard plus what has to outlive a configuration reload:
// the deny-list and the one poller that feeds it, the static token, and the
// loops of the current verifier. Reload swaps the mode and verifier through
// Guard.Apply (security/auth v0.2.1), which pins {mode, verifier} per request.
// Torque keeps no per-generation application data, so the guard's own pin is
// the whole generation.
type Auth struct {
	Guard *auth.Guard
	// LocalKeys is the named-key store behind the chain's local-key verifier
	// (nil when no store is configured). The admin API mints and revokes through it.
	LocalKeys *LocalKeys

	base   context.Context
	static string // TORQUE_API_TOKEN / --token: a startup input, kept across reloads
	addr   string // the listener, a startup input: bounds what a reload may relax
	log    *slog.Logger
	scopes *auth.ScopeTable

	mu  sync.Mutex // serializes Reload
	cur *generation

	admits *admitLog // which issuer admitted whom; shared across reloads
}

// denyFeed is one deny-list endpoint: the list and the one poller that feeds
// it. A feed is shared across generations (and across issuers) while its URL
// is unchanged, so a reload cannot forget a revocation.
type denyFeed struct {
	list *auth.DenyList
	stop context.CancelFunc
}

// generation is what one configuration started: its mode and verifier, and the
// loops (JWKS refresh per issuer, deny-list polls) that belong to it.
type generation struct {
	mode     auth.Mode
	verifier auth.Verifier
	verStops []context.CancelFunc // JWKS refresh loops of this generation's verifiers
	denies   map[string]*denyFeed // by deny-list URL
}

// has reports whether f is one of g's deny feeds.
func (g *generation) has(f *denyFeed) bool {
	if g == nil {
		return false
	}
	for _, x := range g.denies {
		if x == f {
			return true
		}
	}
	return false
}

func (g *generation) stopNew(prev *generation) {
	// Stop only what this generation started: its verifier loops, and the
	// pollers it did not inherit from the previous generation.
	for _, s := range g.verStops {
		s()
	}
	for _, f := range g.denies {
		if f.stop != nil && !prev.has(f) {
			f.stop()
		}
	}
}

// NewGuard builds the guard and starts its background refreshers (JWKS,
// deny-list), which stop when ctx is cancelled.
func NewGuard(ctx context.Context, c AuthConfig) (*auth.Guard, error) {
	a, err := NewAuth(ctx, c)
	if err != nil {
		return nil, err
	}
	return a.Guard, nil
}

// NewAuth is NewGuard plus the handle Reload and Watch need.
func NewAuth(ctx context.Context, c AuthConfig) (*Auth, error) {
	lg := c.Logger
	if lg == nil {
		lg = slog.Default()
	}
	a := &Auth{base: ctx, static: c.StaticToken, addr: c.Addr, scopes: scopeTable(), log: lg, admits: newAdmitLog(lg)}
	if c.LocalKeysFile != "" {
		a.LocalKeys = NewLocalKeys(c.LocalKeysFile, lg)
	}
	gen, err := a.build(c, nil)
	if err != nil {
		return nil, err
	}
	g, err := auth.New(auth.Config{Mode: gen.mode, Verifier: gen.verifier, Scopes: a.scopes, Audit: c.Audit, Logger: c.Logger, ReloadBind: c.Addr})
	if err != nil {
		gen.stopNew(nil)
		return nil, err
	}
	a.Guard, a.cur = g, gen
	a.logMode(c, gen.mode, "start")
	return a, nil
}

// Reload applies c as the new auth configuration, all or nothing. The next
// generation (verifier chain, a fresh JWKS loop) is built and validated first:
// a reload must not publish a verifier that cannot verify yet (a JWKS URL with
// no bootstrap key needs its first fetch to succeed) or a deny-list endpoint it
// has never heard from (that needs a validated first poll). The deny-list of an
// unchanged endpoint is kept, so an edit or SIGHUP during an outage of that
// endpoint cannot un-revoke a token. Any failure leaves the running
// configuration untouched. The static token comes from startup and is kept.
func (a *Auth) Reload(c AuthConfig) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.checkRelaxation(c); err != nil {
		return fmt.Errorf("auth reload: %w", err)
	}
	next, err := a.build(c, a.cur)
	if err != nil {
		return fmt.Errorf("auth reload: %w", err)
	}
	if err := a.Guard.Apply(next.mode, next.verifier); err != nil {
		next.stopNew(a.cur)
		return fmt.Errorf("auth reload: %w", err)
	}
	prev := a.cur
	a.cur = next
	for _, s := range prev.verStops {
		s()
	}
	for _, f := range prev.denies {
		if f.stop != nil && !next.has(f) {
			f.stop() // an endpoint no longer configured: its poller and list go
		}
	}
	a.logMode(c, next.mode, "reload")
	return nil
}

// logMode says which mode is in effect and where it came from, at WARN, at
// start and after every successful reload.
func (a *Auth) logMode(c AuthConfig, mode auth.Mode, when string) {
	src, file := c.ModeSource, c.File
	if src == "" {
		src = "unspecified"
	}
	if file == "" {
		file = "none"
	}
	a.log.Warn("auth mode in effect", "when", when, "mode", string(mode), "source", src, "auth_file", file)
}

// checkRelaxation refuses a reload that would weaken the mode on a listener
// that is not loopback (tailnet included), using the shared rule from
// security/auth v0.3.0 (IsLoopbackAddr, Mode.WeakerThan, ErrLoosenRefused).
// Relaxing on loopback is allowed (the guard logs a WARN naming the old and new
// mode when it is applied). It runs before anything is built or started; the
// guard's own Config.ReloadBind refuses the same thing at Apply as a backstop.
func (a *Auth) checkRelaxation(c AuthConfig) error {
	next, err := resolveMode(c)
	if err != nil {
		return err
	}
	cur := a.Guard.Mode()
	if a.addr == "" || !next.WeakerThan(cur) {
		return nil
	}
	if !auth.IsLoopbackAddr(a.addr) {
		return fmt.Errorf("%w: refusing to relax %s to %s: the listener is not loopback (a reload may only relax on loopback; restart to change it)", auth.ErrLoosenRefused, cur, next)
	}
	return nil
}

// resolveMode is the configured mode, else HOLLIS_AUTH_TORQUE / HOLLIS_AUTH,
// else off (a file-derived config always carries an explicit mode). An invalid value is an error, never a fall-through.
func resolveMode(c AuthConfig) (auth.Mode, error) {
	if c.Mode != "" {
		return auth.ParseMode(string(c.Mode))
	}
	return auth.ModeFromEnv(AuthApp, auth.ModeOff)
}

// build resolves the mode and builds the verifier chain for c. prev is the
// running generation (nil at startup); a non-nil prev means this is a reload.
// Anything build starts is stopped again if build fails.
//
// The chain is: the primary issuer (jwt: block), then each additional issuer,
// then the provider's own local keys, then the static token. Every JWT verifier is wrapped so it only sees tokens
// whose "iss" names its issuer, and so each admission is attributed in the log.
func (a *Auth) build(c AuthConfig, prev *generation) (*generation, error) {
	mode, err := resolveMode(c)
	if err != nil {
		return nil, err
	}
	gen := &generation{mode: mode, denies: map[string]*denyFeed{}}
	ok := false
	defer func() {
		if !ok {
			gen.stopNew(prev)
		}
	}()
	var vs []auth.Verifier
	if c.Issuer != "" || c.JWKSURL != "" || c.BootstrapKeyFile != "" {
		issuer := strings.TrimRight(c.Issuer, "/")
		denyURL := c.DenyListURL
		if denyURL == "" && issuer != "" {
			denyURL = issuer + "/auth/denylist"
		}
		v, err := a.buildIssuer(gen, prev, IssuerConfig{Issuer: c.Issuer, Audience: c.Audience, JWKSURL: c.JWKSURL,
			BootstrapKeyFile: c.BootstrapKeyFile, DenyListURL: denyURL}, c.DenyListInterval)
		if err != nil {
			return nil, err
		}
		vs = append(vs, v)
	}
	for i, ic := range c.AdditionalIssuers {
		if strings.TrimSpace(ic.Issuer) == "" {
			return nil, fmt.Errorf("auth: additional_issuers[%d]: issuer is required", i)
		}
		if ic.Issuer == c.Issuer {
			return nil, fmt.Errorf("auth: additional_issuers[%d]: issuer %q is already the primary issuer", i, ic.Issuer)
		}
		v, err := a.buildIssuer(gen, prev, ic, c.DenyListInterval)
		if err != nil {
			return nil, fmt.Errorf("auth: additional_issuers[%d] (%s): %w", i, ic.Issuer, err)
		}
		vs = append(vs, v)
	}
	if a.LocalKeys != nil {
		vs = append(vs, admitting{name: "local-key", log: a.admits, v: a.LocalKeys})
	}
	if a.static != "" {
		vs = append(vs, admitting{name: "static-token", log: a.admits, v: auth.NewAPIKeyVerifier(auth.APIKey{
			Hash: auth.HashKey(a.static), ID: "torque/static-token", Display: "TORQUE_API_TOKEN",
			Scopes: []string{AuthApp + ".*"},
		})})
	}
	gen.verifier = auth.Chain(vs...)
	ok = true
	return gen, nil
}

// buildIssuer builds and starts one issuer's JWT verifier (JWKS loop, deny-list
// feed) into gen and returns it wrapped for issuer routing and attribution.
func (a *Auth) buildIssuer(gen, prev *generation, ic IssuerConfig, denyInterval time.Duration) (auth.Verifier, error) {
	reload := prev != nil
	issuer := strings.TrimRight(ic.Issuer, "/")
	jwksURL := ic.JWKSURL
	if jwksURL == "" && issuer != "" {
		jwksURL = issuer + "/.well-known/jwks.json"
	}
	audience := ic.Audience
	if audience == "" {
		audience = AuthApp
	}
	cfg := auth.JWTConfig{Issuer: ic.Issuer, Audience: audience, JWKSURL: jwksURL, BootstrapKeyFile: ic.BootstrapKeyFile}
	if denyURL := ic.DenyListURL; denyURL != "" {
		feed, err := a.denyFeed(gen, prev, denyURL, denyInterval)
		if err != nil {
			return nil, err
		}
		cfg.DenyList = feed.list
	}
	jv, err := auth.NewJWTVerifier(cfg)
	if err != nil {
		return nil, fmt.Errorf("auth: %w", err)
	}
	if reload && jwksURL != "" && ic.BootstrapKeyFile == "" {
		rctx, cancel := context.WithTimeout(a.base, reloadFetchTimeout)
		rerr := jv.Refresh(rctx)
		cancel()
		if rerr != nil {
			return nil, fmt.Errorf("auth: first JWKS fetch failed (the running configuration is kept): %s", scrubTransport(rerr))
		}
	}
	vctx, vcancel := context.WithCancel(a.base)
	gen.verStops = append(gen.verStops, vcancel)
	go jv.Run(vctx)
	name := ic.Issuer
	if name == "" {
		name = "bootstrap-key"
	}
	return admitting{name: name, iss: ic.Issuer, log: a.admits, v: jv}, nil
}

// denyFeed returns gen's feed for url: the previous generation's when it had
// one (an unchanged endpoint keeps its list across reloads), one this
// generation already made for another issuer, or a new one, whose first poll
// must succeed on a reload.
func (a *Auth) denyFeed(gen, prev *generation, url string, interval time.Duration) (*denyFeed, error) {
	if f, ok := gen.denies[url]; ok {
		return f, nil
	}
	if prev != nil {
		if f, ok := prev.denies[url]; ok {
			gen.denies[url] = f
			return f, nil
		}
	}
	f := &denyFeed{list: auth.NewDenyList()}
	poller := &auth.DenyListPoller{URL: url, List: f.list, Interval: interval}
	if prev != nil {
		pctx, cancel := context.WithTimeout(a.base, reloadFetchTimeout)
		perr := poller.Poll(pctx)
		cancel()
		if perr != nil {
			return nil, fmt.Errorf("auth: first fetch from the new deny-list endpoint failed (the running configuration is kept): %s", scrubTransport(perr))
		}
	}
	dctx, dcancel := context.WithCancel(a.base)
	f.stop = dcancel
	gen.denies[url] = f
	go poller.Run(dctx)
	return f, nil
}

// scrubTransport describes a fetch error without the request URL, which comes
// from configuration and may embed a credential.
func scrubTransport(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err.Error()
	}
	msg := err.Error()
	if i := strings.Index(msg, "http"); i >= 0 {
		return strings.TrimSpace(msg[:i]) + " (request URL omitted)"
	}
	return msg
}

// scopeTable maps the HTTP surface: torque.read for safe methods and
// torque.write for the rest, except the routes that start work or change the
// scheduler, which need the same scope as their MCP tools (torque.dispatch or
// torque.admin), so a ledger grant cannot reach them over REST either. /mcp
// needs authentication only at the transport; each tool call is scoped by
// mcpscopes (AuthorizeTool). The first matching route wins.
func scopeTable() *auth.ScopeTable {
	t := mcpscopes.AddTo(auth.NewScopeTable())
	for _, r := range executionRoutes {
		t.Route(r.method, r.pattern, r.scope)
	}
	return t.
		Route("GET", "*", AuthApp+".read").
		Route("HEAD", "*", AuthApp+".read").
		Route("*", "*", AuthApp+".write")
}

// executionRoutes are the REST counterparts of the dispatch and admin MCP
// tools in mcpscopes (same handlers, so the same scope).
var executionRoutes = []struct{ method, pattern, scope string }{
	{"POST", "/api/v1/units/dispatch", mcpscopes.Dispatch},       // torque_unit_dispatch
	{"POST", "/api/v1/workstreams/claim", mcpscopes.Dispatch},    // torque_workstream_claim_next
	{"POST", "/api/v1/workstreams/claims/*", mcpscopes.Dispatch}, // heartbeat, release
	{"POST", "/api/v1/scheduler/toggle", mcpscopes.Admin},        // torque_scheduler_toggle
	{"PUT", "/api/v1/settings", mcpscopes.Admin},                 // torque_settings_save
	{"PUT", "/api/v1/settings/{key}", mcpscopes.Admin},           // torque_settings_save
	{"POST", "/api/v1/sessions/launch", mcpscopes.Admin},         // torque_session_launch
	{"POST", "/api/v1/sessions/{id}/stop", mcpscopes.Admin},      // torque_session_stop
	{"POST", "/api/v1/sessions/{id}/resume", mcpscopes.Admin},    // torque_session_resume
	{"POST", "/api/v1/plans/{id}/start", mcpscopes.Admin},        // torque_plan_start
	{"GET", "/api/identity/keys", mcpscopes.Admin},               // named keys (localkeys.go)
	{"POST", "/api/identity/keys", mcpscopes.Admin},              //
	{"DELETE", "/api/identity/keys/{id}", mcpscopes.Admin},       //
	{"POST", "/api/identity/keys/{id}/rotate", mcpscopes.Admin},  //
	{"POST", "/api/identity/pairing-codes", mcpscopes.Admin},     //
}
