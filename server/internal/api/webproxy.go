package api

// Web pass-through. Each web connection has its own hostname
// (<slug>.<RD_WEB_DOMAIN>), so the device's pages run in their own browser
// origin and can never read or drive RemoteDesk itself. Access works like
// this:
//
//  1. In RemoteDesk, the user clicks Open. POST /api/connections/{id}/web/launch
//     checks ownership and the destination policy, pins the resolved IP, and
//     returns a one-time ticket (60 s).
//  2. The page POSTs that ticket to https://<slug>.<domain>/__rd/launch in a new
//     tab. The ticket becomes a web session cookie that is valid only on that
//     hostname and only while the user's RemoteDesk sign-in lives.
//  3. Every request on that hostname is reverse-proxied to the pinned
//     address. The RemoteDesk cookie never reaches the device; redirects and
//     cookies from the device are adjusted to the proxy hostname.

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/hex"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"remotedesk/internal/gateway"
	np "remotedesk/internal/netpolicy"
	"remotedesk/internal/security"
	"remotedesk/internal/store"
)

const (
	webCookieSecure = "__Host-rdw" // HTTPS: cannot be set by sibling hosts
	webCookiePlain  = "rdw"
	webTicketTTL    = 60 * time.Second
	webMaxAge       = 12 * time.Hour
	webRecheck      = 30 * time.Second
)

var slugEnc = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// newWebSlug returns a random 13-character DNS label.
func newWebSlug() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return slugEnc.EncodeToString(b)
}

type webTicket struct {
	userID, authID, connID int64
	ip                     net.IP
	exp                    time.Time
}

type webSession struct {
	rowID                  string // sessions table id
	userID, authID, connID int64
	username, connName     string
	slug, dest             string
	ip                     net.IP
	transport              *http.Transport
	sourceIP               string
	created                time.Time

	mu       sync.Mutex
	lastSeen time.Time
	checked  time.Time
	saved    time.Time
}

type webState struct {
	mu       sync.Mutex
	tickets  map[string]*webTicket  // token hash -> ticket
	sessions map[string]*webSession // token hash -> session
}

func (s *Server) webHostFor(slug string) string { return slug + "." + s.Cfg.WebDomain }

// webSlugFromHost extracts the slug when host is <slug>.<RD_WEB_DOMAIN>.
func (s *Server) webSlugFromHost(hostport string) (string, bool) {
	if s.Cfg.WebDomain == "" {
		return "", false
	}
	host := strings.ToLower(hostport)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	label, ok := strings.CutSuffix(host, "."+s.Cfg.WebDomain)
	if !ok || label == "" || strings.Contains(label, ".") {
		return "", false
	}
	return label, true
}

func destKey(c *store.Connection) string {
	return fmt.Sprintf("%s|%d|%s", strings.ToLower(c.Hostname), c.Port, c.Options)
}

// handleWebLaunch issues the one-time ticket that opens a web connection.
func (s *Server) handleWebLaunch(w http.ResponseWriter, r *http.Request) {
	u, auth := currentUser(r), currentAuth(r)
	if s.Cfg.WebDomain == "" {
		fail(w, http.StatusConflict, "web_not_configured", "Web connections are not set up on this server yet (RD_WEB_DOMAIN is empty). See the README section \"Web connections\".")
		return
	}
	c, err := s.Store.Connection(u.ID, pathID(r))
	if err != nil || c.Protocol != "web" || c.WebSlug == "" {
		fail(w, http.StatusNotFound, "not_found", "Web connection not found.")
		return
	}
	ip, f := s.Policy.Authorize(r.Context(), c.Hostname, c.Port)
	if f != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": f.Category, "message": f.Detail})
		return
	}
	token := security.RandomToken(32)
	s.web.mu.Lock()
	s.web.tickets[security.TokenHash(token)] = &webTicket{userID: u.ID, authID: auth.ID, connID: c.ID, ip: ip, exp: time.Now().Add(webTicketTTL)}
	s.web.mu.Unlock()
	scheme := "http"
	if s.isHTTPS(r) {
		scheme = "https"
	}
	host := s.webHostFor(c.WebSlug)
	if _, port, err := net.SplitHostPort(r.Host); err == nil && port != "80" && port != "443" {
		host += ":" + port // non-standard deployments keep their port
	}
	writeJSON(w, http.StatusOK, map[string]any{"url": scheme + "://" + host + "/__rd/launch", "ticket": token})
}

// handleTLSAsk answers Caddy's on-demand TLS "ask" check: certificates are
// issued only for hostnames that belong to an existing web connection.
func (s *Server) handleTLSAsk(w http.ResponseWriter, r *http.Request) {
	slug, ok := s.webSlugFromHost(r.URL.Query().Get("domain"))
	if ok {
		if _, err := s.Store.ConnectionBySlug(slug); err == nil {
			w.WriteHeader(http.StatusOK)
			return
		}
	}
	http.NotFound(w, r)
}

// serveWeb handles every request addressed to a web pass-through hostname.
func (s *Server) serveWeb(w http.ResponseWriter, r *http.Request, slug string) {
	if r.URL.Path == "/__rd/launch" {
		s.webLanding(w, r, slug)
		return
	}
	sess := s.webSessionFor(r, slug)
	if sess == nil {
		s.webPage(w, http.StatusUnauthorized, "Open this from RemoteDesk",
			"This address belongs to a RemoteDesk web connection. Sign in to RemoteDesk and use the connection's <b>Open</b> button; your access here ends when you sign out.")
		return
	}
	s.webProxy(sess, r).ServeHTTP(w, r)
}

func (s *Server) webCookieName(r *http.Request) string {
	if s.isHTTPS(r) {
		return webCookieSecure
	}
	return webCookiePlain
}

// webLanding turns a launch ticket into a web session cookie.
func (s *Server) webLanding(w http.ResponseWriter, r *http.Request, slug string) {
	if r.Method != http.MethodPost {
		s.webPage(w, http.StatusMethodNotAllowed, "Open this from RemoteDesk", "Use the connection's <b>Open</b> button in RemoteDesk.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	ticket := r.PostFormValue("ticket")
	s.web.mu.Lock()
	t := s.web.tickets[security.TokenHash(ticket)]
	delete(s.web.tickets, security.TokenHash(ticket)) // single use
	s.web.mu.Unlock()
	if ticket == "" || t == nil || time.Now().After(t.exp) {
		s.webPage(w, http.StatusUnauthorized, "This link has expired", "Go back to RemoteDesk and use <b>Open</b> again.")
		return
	}
	c, err := s.Store.ConnectionBySlug(slug)
	if err != nil || c.ID != t.connID || c.UserID != t.userID {
		s.webPage(w, http.StatusForbidden, "Wrong address", "This launch link is for a different connection.")
		return
	}
	u, err := s.Store.UserByID(t.userID)
	if err != nil || !u.IsActive || !s.Store.AuthSessionAlive(t.authID) {
		s.webPage(w, http.StatusUnauthorized, "Sign in again", "Your RemoteDesk session has ended.")
		return
	}
	token := security.RandomToken(32)
	idb := make([]byte, 16)
	_, _ = rand.Read(idb)
	now := time.Now()
	sess := &webSession{rowID: hex.EncodeToString(idb), userID: u.ID, authID: t.authID, connID: c.ID, username: u.Username,
		connName: c.Name, slug: slug, dest: destKey(c), ip: t.ip, sourceIP: s.clientIP(r), created: now, lastSeen: now, checked: now,
		transport: gateway.WebTransport(t.ip, c, time.Duration(s.Policy.Get().ConnectTimeoutSec)*time.Second)}
	s.web.mu.Lock()
	s.web.sessions[security.TokenHash(token)] = sess
	s.web.mu.Unlock()

	cid := c.ID
	_ = s.Store.InsertSession(&store.SessionRow{ID: sess.rowID, UserID: u.ID, ConnectionID: &cid, ConnectionName: c.Name,
		Protocol: "web", Status: "connecting", StartedAt: now.Unix(), SourceIP: sess.sourceIP})
	s.Store.SessionActive(sess.rowID, slug, 0)
	s.Store.TouchConnection(c.ID)
	s.Store.Audit(u.ID, "session.start", c.ID, sess.sourceIP, "web "+c.Name+" ("+c.Hostname+")")

	http.SetCookie(w, &http.Cookie{Name: s.webCookieName(r), Value: token, Path: "/", HttpOnly: true,
		Secure: s.isHTTPS(r), SameSite: http.SameSiteLaxMode})
	_, _, path := gateway.WebTarget(c)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, path, http.StatusSeeOther)
}

// webSessionFor validates the web session cookie for this hostname.
func (s *Server) webSessionFor(r *http.Request, slug string) *webSession {
	var sess *webSession
	var key string
	for _, name := range []string{webCookieSecure, webCookiePlain} {
		if ck, err := r.Cookie(name); err == nil && ck.Value != "" {
			key = security.TokenHash(ck.Value)
			s.web.mu.Lock()
			sess = s.web.sessions[key]
			s.web.mu.Unlock()
			if sess != nil {
				break
			}
		}
	}
	if sess == nil || sess.slug != slug {
		return nil
	}
	now := time.Now()
	sess.mu.Lock()
	idle := time.Duration(s.Policy.Get().IdleTimeoutMin) * time.Minute
	expired := now.Sub(sess.created) > webMaxAge || (idle > 0 && now.Sub(sess.lastSeen) > idle)
	recheck := now.Sub(sess.checked) > webRecheck
	sess.lastSeen = now
	sess.mu.Unlock()
	if expired {
		s.endWeb(key, "idle_timeout: no activity for the configured idle timeout")
		return nil
	}
	if recheck {
		// Sign-out, a disabled account, or an edited connection end access.
		u, err := s.Store.UserByID(sess.userID)
		c, cerr := s.Store.ConnectionBySlug(slug)
		switch {
		case err != nil || !u.IsActive:
			s.endWeb(key, "terminated: the account was disabled")
			return nil
		case !s.Store.AuthSessionAlive(sess.authID):
			s.endWeb(key, "cancelled: signed out of RemoteDesk")
			return nil
		case cerr != nil || c.UserID != sess.userID || destKey(c) != sess.dest:
			s.endWeb(key, "terminated: the connection was changed or deleted")
			return nil
		}
		sess.mu.Lock()
		sess.checked = now
		sess.mu.Unlock()
	}
	return sess
}

// webProxy builds the reverse proxy for one request (cheap; the transport
// with its connection pool lives in the session).
func (s *Server) webProxy(sess *webSession, in *http.Request) *httputil.ReverseProxy {
	c, err := s.Store.ConnectionBySlug(sess.slug)
	if err != nil {
		c = &store.Connection{}
	}
	scheme, targetHost, _ := gateway.WebTarget(c)
	targetOrigin := scheme + "://" + targetHost
	proxyScheme := "http"
	if s.isHTTPS(in) {
		proxyScheme = "https"
	}
	proxyOrigin := proxyScheme + "://" + in.Host

	return &httputil.ReverseProxy{
		Transport:     sess.transport,
		FlushInterval: -1, // stream (SSE, long polls, consoles)
		Rewrite: func(pr *httputil.ProxyRequest) {
			out := pr.Out
			out.URL.Scheme, out.URL.Host, out.Host = scheme, targetHost, targetHost
			stripCookies(out, webCookieSecure, webCookiePlain)
			for _, h := range []string{"Forwarded", "X-Real-Ip", "Cdn-Loop", "Via"} {
				out.Header.Del(h)
			}
			// Many panels reject requests whose Origin/Referer is not their
			// own address (CSRF checks); present the device's own origin.
			if o := out.Header.Get("Origin"); strings.EqualFold(o, proxyOrigin) {
				out.Header.Set("Origin", targetOrigin)
			}
			if ref := out.Header.Get("Referer"); strings.HasPrefix(ref, proxyOrigin+"/") || ref == proxyOrigin {
				out.Header.Set("Referer", targetOrigin+strings.TrimPrefix(ref, proxyOrigin))
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if loc := resp.Header.Get("Location"); loc != "" {
				resp.Header.Set("Location", rewriteLocation(loc, scheme, c, proxyOrigin))
			}
			if cookies := resp.Header.Values("Set-Cookie"); len(cookies) > 0 {
				resp.Header.Del("Set-Cookie")
				for _, sc := range cookies {
					if v, ok := rewriteSetCookie(sc, proxyScheme == "https"); ok {
						resp.Header.Add("Set-Cookie", v)
					}
				}
			}
			if proxyScheme == "http" {
				resp.Header.Del("Strict-Transport-Security")
			}
			resp.Header.Del("Alt-Svc")
			resp.Header.Set("X-Robots-Tag", "noindex, nofollow")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() == context.Canceled {
				return // the browser went away
			}
			f := gateway.ClassifyWeb(err)
			// 424, not 5xx: the front proxy replaces 5xx bodies, and this
			// page explains what went wrong.
			s.webPage(w, http.StatusFailedDependency, "Could not reach "+html.EscapeString(c.Hostname),
				html.EscapeString(f.Detail))
		},
	}
}

// stripCookies removes RemoteDesk's own cookies before a request leaves for the device.
func stripCookies(r *http.Request, names ...string) {
	all := r.Cookies()
	r.Header.Del("Cookie")
	for _, ck := range all {
		drop := false
		for _, n := range names {
			drop = drop || ck.Name == n
		}
		if !drop {
			r.AddCookie(ck)
		}
	}
}

// rewriteLocation maps absolute redirects to the device's own address back
// onto the proxy hostname.
func rewriteLocation(loc, scheme string, c *store.Connection, proxyOrigin string) string {
	u, err := url.Parse(loc)
	if err != nil || u.Host == "" {
		return loc
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[strings.ToLower(u.Scheme)]
	}
	if !strings.EqualFold(u.Scheme, scheme) || port != fmt.Sprint(c.Port) || !strings.EqualFold(u.Hostname(), strings.Trim(c.Hostname, "[]")) {
		return loc
	}
	p, _ := url.Parse(proxyOrigin)
	u.Scheme, u.Host = p.Scheme, p.Host
	return u.String()
}

// rewriteSetCookie scopes a device cookie to the proxy hostname: the Domain
// attribute is dropped (host-only), Secure is dropped on plain-HTTP proxies
// (or the browser would discard it), and RemoteDesk's cookie names are refused.
func rewriteSetCookie(line string, https bool) (string, bool) {
	parts := strings.Split(line, ";")
	name, _, _ := strings.Cut(strings.TrimSpace(parts[0]), "=")
	if name == webCookieSecure || name == webCookiePlain || name == cookieName || name == cookieNameSecure {
		return "", false
	}
	out := []string{strings.TrimSpace(parts[0])}
	for _, a := range parts[1:] {
		a = strings.TrimSpace(a)
		key := strings.ToLower(strings.SplitN(a, "=", 2)[0])
		switch {
		case key == "domain":
			continue
		case key == "secure" && !https:
			continue
		case key == "samesite" && !https && strings.EqualFold(a, "samesite=none"):
			a = "SameSite=Lax" // None requires Secure
		}
		if a != "" {
			out = append(out, a)
		}
	}
	return strings.Join(out, "; "), true
}

// endWeb closes one web session.
func (s *Server) endWeb(key, reason string) {
	s.web.mu.Lock()
	sess := s.web.sessions[key]
	delete(s.web.sessions, key)
	s.web.mu.Unlock()
	if sess == nil {
		return
	}
	sess.transport.CloseIdleConnections()
	cat, detail, _ := strings.Cut(reason, ": ")
	s.Store.SessionEnded(sess.rowID, "ended", reason)
	s.Store.Audit(sess.userID, "session.ended", sess.connID, sess.sourceIP, "web "+sess.connName+" - "+cat+": "+detail)
}

// endWebWhere closes every web session matching pred.
func (s *Server) endWebWhere(pred func(*webSession) bool, reason string) int {
	s.web.mu.Lock()
	var keys []string
	for k, ws := range s.web.sessions {
		if pred(ws) {
			keys = append(keys, k)
		}
	}
	s.web.mu.Unlock()
	for _, k := range keys {
		s.endWeb(k, reason)
	}
	return len(keys)
}

// webActive lists live web sessions in the same shape as gateway sessions.
func (s *Server) webActive(userID int64) []gateway.SessionInfo {
	s.web.mu.Lock()
	defer s.web.mu.Unlock()
	out := []gateway.SessionInfo{}
	for _, ws := range s.web.sessions {
		if userID > 0 && ws.userID != userID {
			continue
		}
		ws.mu.Lock()
		out = append(out, gateway.SessionInfo{ID: ws.rowID, UserID: ws.userID, Username: ws.username, ConnectionID: ws.connID,
			ConnectionName: ws.connName, Protocol: "web", Host: ws.ip.String(), Stage: "browsing", Attached: time.Since(ws.lastSeen) < 2*time.Minute,
			StartedAt: ws.created.Unix(), LastActivityAt: ws.lastSeen.Unix(), SourceIP: ws.sourceIP})
		ws.mu.Unlock()
	}
	return out
}

// webJanitor expires tickets and idle sessions and records activity.
func (s *Server) webJanitor() {
	for range time.Tick(time.Minute) {
		now := time.Now()
		idle := time.Duration(s.Policy.Get().IdleTimeoutMin) * time.Minute
		s.web.mu.Lock()
		for k, t := range s.web.tickets {
			if now.After(t.exp) {
				delete(s.web.tickets, k)
			}
		}
		s.web.mu.Unlock()
		s.endWebWhere(func(ws *webSession) bool {
			ws.mu.Lock()
			defer ws.mu.Unlock()
			return now.Sub(ws.created) > webMaxAge || (idle > 0 && now.Sub(ws.lastSeen) > idle)
		}, "idle_timeout: no activity for the configured idle timeout")
		s.web.mu.Lock()
		list := make([]*webSession, 0, len(s.web.sessions))
		for _, ws := range s.web.sessions {
			list = append(list, ws)
		}
		s.web.mu.Unlock()
		for _, ws := range list {
			ws.mu.Lock()
			seen, saved := ws.lastSeen, ws.saved
			ws.saved = seen
			ws.mu.Unlock()
			if seen != saved {
				s.Store.SessionActivity(ws.rowID, seen.Unix())
			}
		}
	}
}

// webPage renders a small self-contained notice on a web hostname.
func (s *Server) webPage(w http.ResponseWriter, status int, title, bodyHTML string) {
	back := ""
	if s.Cfg.PublicURL != "" {
		back = `<p><a href="` + html.EscapeString(s.Cfg.PublicURL) + `">Go to RemoteDesk</a></p>`
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>%s · RemoteDesk</title>
<style>body{font:15px/1.55 system-ui,-apple-system,Segoe UI,sans-serif;background:#0c0d10;color:#e6e7eb;display:grid;place-items:center;min-height:100vh;margin:0}
main{max-width:440px;padding:28px;border:1px solid #2a2c33;border-radius:16px;background:#14151a}h1{font-size:17px;margin:0 0 8px}p{color:#a0a4b1;margin:8px 0 0}a{color:#8178ff}</style></head>
<body><main><h1>%s</h1><p>%s</p>%s</main></body></html>`, title, title, bodyHTML, back)
}

var _ = np.CatConfig
