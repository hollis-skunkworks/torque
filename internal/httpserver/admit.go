package httpserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/hollis-labs/libs/security/auth"
)

// admitting wraps one verifier of the chain. With iss set it only considers
// tokens whose unverified "iss" claim equals iss (anything else is
// ErrInvalidToken, so the chain moves on without this verifier fetching its
// JWKS for a foreign kid). On success it records which issuer admitted the
// caller in the admit log.
type admitting struct {
	name string // issuer as logged: the iss value, "static-token" or "bootstrap-key"
	iss  string // required iss; empty accepts any token
	log  *admitLog
	v    auth.Verifier
}

func (w admitting) Verify(ctx context.Context, token string) (auth.Principal, error) {
	if w.iss != "" && peekIssuer(token) != w.iss {
		return auth.Principal{}, auth.ErrInvalidToken
	}
	p, err := w.v.Verify(ctx, token)
	if err == nil {
		w.log.admitted(w.name, p)
	}
	return p, err
}

// peekIssuer is the "iss" claim of a JWT, unverified (it only routes the token
// to the verifier that checks it), or "" when token is not a JWT.
func peekIssuer(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(parts[1]) > 16<<10 {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var c struct {
		Iss string `json:"iss"`
	}
	if json.Unmarshal(b, &c) != nil {
		return ""
	}
	return c.Iss
}

// admitInfoEvery is how often the same (issuer, sub, kind) admission is
// repeated at INFO; every admission is logged at DEBUG.
const admitInfoEvery = 10 * time.Minute

// admitLog logs which issuer admitted each caller ("auth admitted" with
// issuer, sub, kind, sid, parent), so the remaining callers of an issuer
// that is being retired can be listed from the log. It is shared across
// reloads.
type admitLog struct {
	log  *slog.Logger
	now  func() time.Time
	mu   sync.Mutex
	last map[string]time.Time
}

func newAdmitLog(lg *slog.Logger) *admitLog {
	return &admitLog{log: lg, now: time.Now, last: map[string]time.Time{}}
}

func (l *admitLog) admitted(issuer string, p auth.Principal) {
	if l == nil {
		return
	}
	attrs := []any{"issuer", issuer, "sub", p.ID, "kind", p.Kind, "sid", p.SessionID, "parent", p.Parent}
	key := issuer + "\x00" + p.ID + "\x00" + p.Kind
	now := l.now()
	l.mu.Lock()
	t, seen := l.last[key]
	info := !seen || now.Sub(t) >= admitInfoEvery
	if info {
		if len(l.last) >= 10000 {
			l.last = map[string]time.Time{} // bounded: forget and re-announce
		}
		l.last[key] = now
	}
	l.mu.Unlock()
	if info {
		l.log.Info("auth admitted", attrs...)
		return
	}
	l.log.Debug("auth admitted", attrs...)
}
