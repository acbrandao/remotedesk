// Package api is the HTTP control plane: authentication, connection
// management, administration and the authenticated tunnel endpoints that
// bridge browsers to gateway sessions.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"remotedesk/internal/config"
	"remotedesk/internal/gateway"
	np "remotedesk/internal/netpolicy"
	"remotedesk/internal/scan"
	"remotedesk/internal/security"
	"remotedesk/internal/store"
)

const (
	Version          = "1.0.0"
	cookieName       = "rd_session"        // plain HTTP
	cookieNameSecure = "__Host-rd_session" // HTTPS: host-only, cannot be planted by web pass-through hosts
	sessionTTL       = 12 * time.Hour
	maxBodyBytes     = 256 * 1024
	csrfHeader       = "X-CSRF-Token"
)

type Server struct {
	Cfg     *config.Config
	Store   *store.Store
	Policy  *np.Policy
	Sealer  *security.Sealer
	Gateway *gateway.Manager
	Scanner *scan.Manager
	Started time.Time

	authLimiter *rateLimiter
	scanLimiter *rateLimiter
	statusMu    sync.Mutex
	statusCache map[int64]statusEntry
	httpTunnels sync.Map // tunnel id -> *httpTunnel
	web         webState
	static      http.Handler
}

type ctxKey int

const (
	keyUser ctxKey = iota
	keyAuth
)

func New(cfg *config.Config, st *store.Store, policy *np.Policy, sealer *security.Sealer, gw *gateway.Manager) *Server {
	s := &Server{Cfg: cfg, Store: st, Policy: policy, Sealer: sealer, Gateway: gw, Started: time.Now(),
		authLimiter: newRateLimiter(10, time.Minute), scanLimiter: newRateLimiter(12, 10*time.Minute), statusCache: map[int64]statusEntry{}}
	s.static = newStaticHandler()
	s.web = webState{tickets: map[string]*webTicket{}, sessions: map[string]*webSession{}}
	go s.webJanitor()
	s.Scanner = scan.NewManager(policy)
	s.Scanner.OnFinish = func(userID int64, ip string, snap scan.Snapshot) {
		hosts := map[string]bool{}
		for _, e := range snap.Found {
			hosts[e.IP] = true
		}
		s.Store.Audit(userID, "network.scan_done", 0, ip, fmt.Sprintf("%s: %s, %d service(s) on %d computer(s)", snap.Range, snap.State, len(snap.Found), len(hosts)))
	}
	return s
}

// Handler builds the route table. Every /api route except the explicitly
// public ones passes through auth (session cookie) and, for anything that
// changes state, CSRF validation.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	pub := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, s.guard(h, false, false)) }
	user := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, s.guard(h, true, false)) }
	admin := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, s.guard(h, true, true)) }

	mux.HandleFunc("GET /healthz", s.handleHealthz)
	pub("GET /api/bootstrap", s.handleBootstrap)
	pub("POST /api/auth/register", s.handleRegister)
	pub("POST /api/auth/login", s.handleLogin)
	pub("POST /api/auth/logout", s.handleLogout)
	pub("POST /api/auth/forgot", s.handleForgot)
	pub("POST /api/auth/reset", s.handleReset)

	user("GET /api/me", s.handleMe)
	user("PATCH /api/me", s.handleUpdateMe)
	user("POST /api/me/password", s.handleChangePassword)
	user("POST /api/me/mfa/setup", s.handleMFASetup)
	user("POST /api/me/mfa/enable", s.handleMFAEnable)
	user("POST /api/me/mfa/disable", s.handleMFADisable)
	user("GET /api/me/known-hosts", s.handleKnownHosts)
	user("DELETE /api/me/known-hosts/{id}", s.handleDeleteKnownHost)

	user("GET /api/connections", s.handleListConnections)
	user("POST /api/connections", s.handleCreateConnection)
	user("POST /api/connections/test", s.handleTestConnection)
	user("POST /api/connections/status", s.handleConnectionStatus)
	user("GET /api/connections/{id}", s.handleGetConnection)
	user("PUT /api/connections/{id}", s.handleUpdateConnection)
	user("DELETE /api/connections/{id}", s.handleDeleteConnection)
	user("POST /api/connections/{id}/favorite", s.handleFavorite)
	user("GET /api/connections/{id}/preview", s.handleGetPreview)
	user("PUT /api/connections/{id}/preview", s.handlePutPreview)
	user("DELETE /api/connections/{id}/preview", s.handleDeletePreview)
	user("POST /api/connections/{id}/web/launch", s.handleWebLaunch)
	user("POST /api/me/previews", s.handlePreviewSetting)

	user("GET /api/sessions", s.handleListSessions)
	user("GET /api/sessions/active", s.handleActiveSessions)
	user("DELETE /api/sessions/{id}", s.handleEndOwnSession)
	user("GET /api/activity", s.handleActivity)
	user("GET /api/gateway/status", s.handleGatewayStatus)
	user("GET /api/scan/suggest", s.handleScanSuggest)
	user("POST /api/scan", s.handleScanStart)
	user("GET /api/scan/{id}", s.handleScanGet)
	user("DELETE /api/scan/{id}", s.handleScanCancel)

	user("GET /api/tunnel/ws", s.handleTunnelWS)
	user("POST /api/tunnel/http/open", s.handleTunnelHTTPOpen)
	user("GET /api/tunnel/http/{tid}/read", s.handleTunnelHTTPRead)
	user("POST /api/tunnel/http/{tid}/write", s.handleTunnelHTTPWrite)

	admin("GET /api/admin/users", s.handleAdminUsers)
	admin("POST /api/admin/users", s.handleAdminCreateUser)
	admin("PATCH /api/admin/users/{id}", s.handleAdminUpdateUser)
	admin("DELETE /api/admin/users/{id}", s.handleAdminDeleteUser)
	admin("POST /api/admin/users/{id}/reset-link", s.handleAdminResetLink)
	admin("GET /api/admin/sessions", s.handleAdminSessions)
	admin("POST /api/admin/sessions/{id}/terminate", s.handleAdminTerminate)
	admin("GET /api/admin/audit", s.handleAdminAudit)
	admin("GET /api/admin/settings", s.handleAdminGetSettings)
	admin("PUT /api/admin/settings", s.handleAdminPutSettings)
	admin("GET /api/admin/health", s.handleAdminHealth)

	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		fail(w, http.StatusNotFound, "not_found", "Unknown API endpoint.")
	})
	mux.Handle("/", s.static)
	app := s.securityHeaders(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/__rd/tls-ask" {
			s.handleTLSAsk(w, r)
			return
		}
		// Web pass-through hostnames never see RemoteDesk's UI or API.
		if slug, ok := s.webSlugFromHost(r.Host); ok {
			s.serveWeb(w, r, slug)
			return
		}
		app.ServeHTTP(w, r)
	})
}

// ---------- request helpers ----------

type apiError struct {
	Error   string            `json:"error"`
	Message string            `json:"message"`
	Fields  map[string]string `json:"fields,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, apiError{Error: code, Message: message})
}

func failFields(w http.ResponseWriter, fields map[string]string) {
	writeJSON(w, http.StatusBadRequest, apiError{Error: "validation", Message: "Please correct the highlighted fields.", Fields: fields})
}

func serverError(w http.ResponseWriter, r *http.Request, err error) {
	slog.Error("request failed", "method", r.Method, "path", r.URL.Path, "err", err)
	fail(w, http.StatusInternalServerError, "internal_error", "Something went wrong on the server.")
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		fail(w, http.StatusUnsupportedMediaType, "bad_request", "Expected application/json.")
		return false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		fail(w, http.StatusRequestEntityTooLarge, "bad_request", "Request body too large.")
		return false
	}
	if len(body) == 0 {
		body = []byte("{}")
	}
	if err := json.Unmarshal(body, v); err != nil {
		fail(w, http.StatusBadRequest, "bad_request", "Malformed JSON.")
		return false
	}
	return true
}

func pathID(r *http.Request) int64 {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id
}

func queryInt(r *http.Request, key string, def, max int) int {
	v, err := strconv.Atoi(r.URL.Query().Get(key))
	if err != nil || v < 1 {
		return def
	}
	if v > max {
		return max
	}
	return v
}

func currentUser(r *http.Request) *store.User { return r.Context().Value(keyUser).(*store.User) }
func currentAuth(r *http.Request) *store.AuthSession {
	return r.Context().Value(keyAuth).(*store.AuthSession)
}

// clientIP returns the caller's address. Forwarded headers are honoured only
// for the configured number of trusted proxy hops, counted from the right,
// so a client cannot spoof its address by sending its own header.
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if s.Cfg.ProxyHops == 0 {
		return host
	}
	var chain []string
	for _, h := range r.Header.Values("X-Forwarded-For") {
		for _, p := range strings.Split(h, ",") {
			if p = strings.TrimSpace(p); p != "" {
				chain = append(chain, p)
			}
		}
	}
	if i := len(chain) - s.Cfg.ProxyHops; i >= 0 && net.ParseIP(chain[i]) != nil {
		return chain[i]
	}
	if len(chain) > 0 && net.ParseIP(chain[0]) != nil {
		return chain[0]
	}
	return host
}

func (s *Server) isHTTPS(r *http.Request) bool {
	switch s.Cfg.CookieSecure {
	case "true", "always", "1":
		return true
	case "false", "never", "0":
		return false
	}
	if r.TLS != nil {
		return true
	}
	return s.Cfg.ProxyHops > 0 && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func (s *Server) baseURL(r *http.Request) string {
	if s.Cfg.PublicURL != "" {
		return s.Cfg.PublicURL
	}
	scheme := "http"
	if s.isHTTPS(r) {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

// sameOrigin verifies that a browser request originates from this site.
// Requests without an Origin header (non-browser clients) are accepted only
// where a CSRF token is also required.
func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return r.Header.Get("Sec-Fetch-Site") == "" || r.Header.Get("Sec-Fetch-Site") == "same-origin"
	}
	u, err := url.Parse(origin)
	return err == nil && strings.EqualFold(u.Host, r.Host)
}

// ---------- middleware ----------

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(r.Host)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if len(s.Cfg.AllowedHosts) > 0 && r.URL.Path != "/healthz" {
			ok := false
			for _, a := range s.Cfg.AllowedHosts {
				ok = ok || a == host
			}
			if !ok {
				http.Error(w, "unknown host", http.StatusMisdirectedRequest)
				return
			}
		}
		h := w.Header()
		webForm := ""
		if s.Cfg.WebDomain != "" {
			webForm = " http://*." + s.Cfg.WebDomain + ":* https://*." + s.Cfg.WebDomain + ":*"
		}
		wsScheme := "ws://"
		if s.isHTTPS(r) {
			wsScheme = "wss://"
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		// 'unsafe-inline' is limited to style attributes, which xterm.js and
		// the Guacamole display layer set on their own elements.
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "+
			"img-src 'self' data: blob:; font-src 'self'; media-src 'self' blob:; worker-src 'self' blob:; "+
			"connect-src 'self' "+wsScheme+r.Host+"; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"+webForm+"; object-src 'none'")
		// Web connections open in new tabs; this severs their access to this window.
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), clipboard-read=(self), clipboard-write=(self), fullscreen=(self)")
		next.ServeHTTP(w, r)
	})
}

// guard applies origin, authentication, CSRF and role checks.
func (s *Server) guard(h http.HandlerFunc, needUser, needAdmin bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mutating := r.Method != http.MethodGet && r.Method != http.MethodHead
		if mutating && !sameOrigin(r) {
			fail(w, http.StatusForbidden, "bad_origin", "Cross-origin request rejected.")
			return
		}
		if !needUser {
			h(w, r)
			return
		}
		u, a := s.authenticate(r)
		if u == nil {
			fail(w, http.StatusUnauthorized, "unauthenticated", "Please sign in.")
			return
		}
		if mutating && subtle.ConstantTimeCompare([]byte(r.Header.Get(csrfHeader)), []byte(a.CSRF)) != 1 {
			fail(w, http.StatusForbidden, "bad_csrf", "Your session token is missing or stale. Reload the page.")
			return
		}
		if needAdmin && u.Role != "admin" {
			fail(w, http.StatusForbidden, "forbidden", "Administrator access is required.")
			return
		}
		ctx := context.WithValue(context.WithValue(r.Context(), keyUser, u), keyAuth, a)
		h(w, r.WithContext(ctx))
	})
}

// authenticate resolves the session cookie to an active user.
func (s *Server) sessionCookieName(r *http.Request) string {
	if s.isHTTPS(r) {
		return cookieNameSecure
	}
	return cookieName
}

// sessionToken returns the sign-in token from this scheme's cookie. Every
// cookie with that name is considered, so one planted by another host
// cannot hide the real one.
func (s *Server) authSessionFromCookie(r *http.Request) (*store.AuthSession, string) {
	name := s.sessionCookieName(r)
	for _, c := range r.Cookies() {
		if c.Name != name || c.Value == "" {
			continue
		}
		if a, err := s.Store.AuthSessionByHash(security.TokenHash(c.Value)); err == nil {
			return a, c.Value
		}
	}
	return nil, ""
}

func (s *Server) authenticate(r *http.Request) (*store.User, *store.AuthSession) {
	a, _ := s.authSessionFromCookie(r)
	if a == nil {
		return nil, nil
	}
	u, err := s.Store.UserByID(a.UserID)
	if err != nil || !u.IsActive {
		return nil, nil
	}
	// Sliding expiry, written at most once a minute.
	if until := time.Now().Add(sessionTTL).Unix(); until-a.ExpiresAt > 60 {
		s.Store.TouchAuthSession(a.ID, until)
	}
	return u, a
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, u *store.User) (string, error) {
	token, csrf := security.RandomToken(32), security.RandomToken(24)
	if err := s.Store.CreateAuthSession(u.ID, security.TokenHash(token), csrf, s.clientIP(r), r.UserAgent(), sessionTTL); err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{Name: s.sessionCookieName(r), Value: token, Path: "/", HttpOnly: true, Secure: s.isHTTPS(r),
		SameSite: http.SameSiteLaxMode, MaxAge: int(sessionTTL.Seconds())})
	return csrf, nil
}

func (s *Server) clearCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: s.sessionCookieName(r), Value: "", Path: "/", HttpOnly: true, Secure: s.isHTTPS(r),
		SameSite: http.SameSiteLaxMode, MaxAge: -1})
}

// ---------- rate limiting ----------

// rateLimiter is a fixed-window counter keyed by client address.
type rateLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	hits   map[string]*rateEntry
}

type rateEntry struct {
	count int
	reset time.Time
}

func newRateLimiter(limit int, window time.Duration) *rateLimiter {
	rl := &rateLimiter{limit: limit, window: window, hits: map[string]*rateEntry{}}
	go func() {
		for range time.Tick(window) {
			rl.mu.Lock()
			for k, e := range rl.hits {
				if time.Now().After(e.reset) {
					delete(rl.hits, k)
				}
			}
			rl.mu.Unlock()
		}
	}()
	return rl
}

func (rl *rateLimiter) allow(key string) (bool, int) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	e := rl.hits[key]
	if e == nil || now.After(e.reset) {
		e = &rateEntry{reset: now.Add(rl.window)}
		rl.hits[key] = e
	}
	e.count++
	if e.count > rl.limit {
		return false, int(time.Until(e.reset).Seconds()) + 1
	}
	return true, 0
}

func (s *Server) limitAuth(w http.ResponseWriter, r *http.Request) bool {
	ok, retry := s.authLimiter.allow(s.clientIP(r))
	if !ok {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		fail(w, http.StatusTooManyRequests, "rate_limited", "Too many attempts. Wait a minute and try again.")
	}
	return ok
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if err := s.Store.DB.PingContext(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "unhealthy"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

// handleGatewayStatus gives every signed-in user the gateway's reachability
// for the diagnostics panel, without the admin-only operational detail.
func (s *Server) handleGatewayStatus(w http.ResponseWriter, r *http.Request) {
	ok, ms, detail := s.Gateway.GatewayHealth()
	writeJSON(w, http.StatusOK, map[string]any{"ok": ok, "latency_ms": ms, "detail": detail})
}
