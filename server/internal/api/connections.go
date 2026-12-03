package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"remotedesk/internal/gateway"
	np "remotedesk/internal/netpolicy"
	"remotedesk/internal/store"
)

// connInput is the create/update payload. Secret fields are write-only: an
// absent or empty value keeps what is stored, and the clear_* flags remove it.
type connInput struct {
	Name            string         `json:"name"`
	Description     string         `json:"description"`
	Protocol        string         `json:"protocol"`
	Hostname        string         `json:"hostname"`
	Port            int            `json:"port"`
	Username        string         `json:"username"`
	Password        string         `json:"password"`
	PrivateKey      string         `json:"private_key"`
	Passphrase      string         `json:"passphrase"`
	ClearPassword   bool           `json:"clear_password"`
	ClearPrivateKey bool           `json:"clear_private_key"`
	Options         map[string]any `json:"options"`
	IsFavorite      bool           `json:"is_favorite"`
}

// connView is what the API returns: never any credential material, only
// whether some is stored.
type connView struct {
	*store.Connection
	Options       gateway.Options `json:"options"`
	HasPassword   bool            `json:"has_password"`
	HasPrivateKey bool            `json:"has_private_key"`
	PreviewAt     int64           `json:"preview_at"`
	WebHost       string          `json:"web_host,omitempty"`
}

func view(c *store.Connection) connView {
	return connView{Connection: c, Options: gateway.ParseOptions(c.Options),
		HasPassword: c.EncCredentials != "", HasPrivateKey: c.EncPrivateKey != ""}
}

func (s *Server) withWebHost(v connView) connView {
	if v.Protocol == "web" && v.WebSlug != "" && s.Cfg.WebDomain != "" {
		v.WebHost = s.webHostFor(v.WebSlug)
	}
	return v
}

func (s *Server) viewWithPreview(c *store.Connection) connView {
	v := view(c)
	if times, err := s.Store.PreviewTimes(c.UserID); err == nil {
		v.PreviewAt = times[c.ID]
	}
	return s.withWebHost(v)
}

var defaultPorts = map[string]int{"ssh": 22, "rdp": 3389, "vnc": 5900, "web": 443}

// apply validates in and merges it into c (which is the stored row on
// update, or a blank row on create). It returns field errors, if any.
func (s *Server) apply(c *store.Connection, in *connInput) (map[string]string, error) {
	fields := map[string]string{}
	in.Name, in.Hostname, in.Username = strings.TrimSpace(in.Name), strings.TrimSpace(in.Hostname), strings.TrimSpace(in.Username)
	if in.Name == "" || len(in.Name) > 80 {
		fields["name"] = "Enter a name (up to 80 characters)."
	}
	if _, ok := defaultPorts[in.Protocol]; !ok {
		fields["protocol"] = "Choose SSH, RDP, VNC or Web."
	}
	if in.Protocol == "web" {
		// Web connections carry no credentials: the device's own login page is used.
		in.Username, in.Password, in.PrivateKey, in.Passphrase = "", "", "", ""
		in.ClearPassword, in.ClearPrivateKey = true, true
		if in.Options == nil {
			in.Options = map[string]any{}
		}
		scheme, _ := in.Options["scheme"].(string)
		if scheme != "http" {
			scheme = "https"
		}
		in.Options["scheme"] = scheme
		if in.Port == 0 && scheme == "http" {
			in.Port = 80
		}
		path, _ := in.Options["path"].(string)
		if path == "" {
			path = "/"
		}
		if !strings.HasPrefix(path, "/") || len(path) > 500 || strings.ContainsAny(path, " \t\r\n#") {
			fields["hostname"] = "The path after the address must start with / and contain no spaces."
		}
		in.Options["path"] = path
	}
	if !np.ValidHostname(in.Hostname) {
		fields["hostname"] = "Enter a valid hostname or IP address."
	}
	if in.Port == 0 {
		in.Port = defaultPorts[in.Protocol]
	}
	if in.Port < 1 || in.Port > 65535 {
		fields["port"] = "Port must be between 1 and 65535."
	}
	if len(in.Username) > 128 {
		fields["username"] = "Username is too long."
	}
	if in.Protocol == "ssh" && in.Username == "" {
		fields["username"] = "A username is required for SSH."
	}
	if len(in.Description) > 500 {
		fields["description"] = "Description is limited to 500 characters."
	}
	if len(in.Password) > 1024 || len(in.Passphrase) > 1024 {
		fields["password"] = "Value is too long."
	}

	secrets, err := gateway.OpenSecrets(s.Sealer, c)
	if err != nil {
		// Undecryptable stored secrets (e.g. a rotated master key) are
		// replaced by whatever the user submits now.
		secrets = gateway.Secrets{}
	}
	if in.ClearPassword {
		secrets.Password = ""
	}
	if in.ClearPrivateKey || in.Protocol != "ssh" {
		secrets.PrivateKey, secrets.Passphrase = "", ""
	}
	if in.Password != "" {
		secrets.Password = in.Password
	}
	if in.Protocol == "ssh" {
		if in.Passphrase != "" {
			secrets.Passphrase = in.Passphrase
		}
		if key := strings.TrimSpace(in.PrivateKey); key != "" {
			if len(key) > 32*1024 {
				fields["private_key"] = "Private key is too large."
			} else if _, err := ssh.ParseRawPrivateKey([]byte(key)); err != nil {
				var missing *ssh.PassphraseMissingError
				if !errors.As(err, &missing) {
					fields["private_key"] = "This does not look like a supported private key (OpenSSH or PEM format)."
				} else if secrets.Passphrase == "" {
					fields["passphrase"] = "This key is encrypted. Enter its passphrase."
				} else if _, err := ssh.ParseRawPrivateKeyWithPassphrase([]byte(key), []byte(secrets.Passphrase)); err != nil {
					fields["passphrase"] = "The passphrase does not unlock this key."
				}
			}
			secrets.PrivateKey = key + "\n"
		}
		if method, _ := in.Options["auth_method"].(string); method == "key" && secrets.PrivateKey == "" {
			fields["private_key"] = "Paste a private key, or choose a different authentication method."
		}
	}
	if len(fields) > 0 {
		return fields, nil
	}
	c.Name, c.Description, c.Protocol, c.Hostname, c.Port = in.Name, in.Description, in.Protocol, in.Hostname, in.Port
	c.Username, c.IsFavorite = in.Username, in.IsFavorite
	c.Options = gateway.SanitizeOptions(in.Protocol, in.Options)
	if c.Protocol == "web" && c.WebSlug == "" {
		c.WebSlug = newWebSlug()
	}
	c.EncCredentials, c.EncPrivateKey, err = gateway.SealSecrets(s.Sealer, c.UserID, secrets)
	return nil, err
}

func (s *Server) handleListConnections(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListConnections(currentUser(r).ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	times, _ := s.Store.PreviewTimes(currentUser(r).ID)
	out := make([]connView, len(list))
	for i, c := range list {
		out[i] = s.withWebHost(view(c))
		out[i].PreviewAt = times[c.ID]
	}
	writeJSON(w, http.StatusOK, map[string]any{"connections": out})
}

func (s *Server) handleGetConnection(w http.ResponseWriter, r *http.Request) {
	c, err := s.Store.Connection(currentUser(r).ID, pathID(r))
	if err != nil {
		fail(w, http.StatusNotFound, "not_found", "Connection not found.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"connection": s.viewWithPreview(c)})
}

func (s *Server) handleCreateConnection(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	var in connInput
	if !readJSON(w, r, &in) {
		return
	}
	c := &store.Connection{UserID: u.ID}
	fields, err := s.apply(c, &in)
	if fields != nil {
		failFields(w, fields)
		return
	}
	if err == nil {
		err = s.Store.CreateConnection(c)
	}
	if err != nil {
		serverError(w, r, err)
		return
	}
	s.invalidateStatus(u.ID)
	s.Store.Audit(u.ID, "connection.created", c.ID, s.clientIP(r), c.Protocol+" "+c.Name)
	writeJSON(w, http.StatusCreated, map[string]any{"connection": s.withWebHost(view(c))})
}

func (s *Server) handleUpdateConnection(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	c, err := s.Store.Connection(u.ID, pathID(r))
	if err != nil {
		fail(w, http.StatusNotFound, "not_found", "Connection not found.")
		return
	}
	var in connInput
	if !readJSON(w, r, &in) {
		return
	}
	oldDest := fmt.Sprintf("%s|%s|%d", c.Protocol, c.Hostname, c.Port)
	fields, err := s.apply(c, &in)
	if fields != nil {
		failFields(w, fields)
		return
	}
	if err == nil {
		err = s.Store.UpdateConnection(c)
	}
	if err != nil {
		serverError(w, r, err)
		return
	}
	if oldDest != fmt.Sprintf("%s|%s|%d", c.Protocol, c.Hostname, c.Port) {
		_ = s.Store.DeletePreview(u.ID, c.ID) // the old screen belongs to a different computer
	}
	s.invalidateStatus(u.ID)
	s.Store.Audit(u.ID, "connection.updated", c.ID, s.clientIP(r), c.Protocol+" "+c.Name)
	writeJSON(w, http.StatusOK, map[string]any{"connection": s.viewWithPreview(c)})
}

func (s *Server) handleDeleteConnection(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	c, err := s.Store.Connection(u.ID, pathID(r))
	if err != nil {
		fail(w, http.StatusNotFound, "not_found", "Connection not found.")
		return
	}
	if err := s.Store.DeleteConnection(u.ID, c.ID); err != nil {
		serverError(w, r, err)
		return
	}
	s.endWebWhere(func(ws *webSession) bool { return ws.connID == c.ID }, "terminated: the connection was deleted")
	s.invalidateStatus(u.ID)
	s.Store.Audit(u.ID, "connection.deleted", c.ID, s.clientIP(r), c.Protocol+" "+c.Name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleFavorite(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Favorite bool `json:"favorite"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if err := s.Store.SetFavorite(currentUser(r).ID, pathID(r), in.Favorite); err != nil {
		fail(w, http.StatusNotFound, "not_found", "Connection not found.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleTestConnection checks either a saved connection, an unsaved draft,
// or a saved connection with unsaved edits layered on top.
func (s *Server) handleTestConnection(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	var in struct {
		ID    int64      `json:"id"`
		Draft *connInput `json:"draft"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	c := &store.Connection{UserID: u.ID}
	if in.ID > 0 {
		stored, err := s.Store.Connection(u.ID, in.ID)
		if err != nil {
			fail(w, http.StatusNotFound, "not_found", "Connection not found.")
			return
		}
		c = stored
	}
	if in.Draft != nil {
		fields, err := s.apply(c, in.Draft)
		if fields != nil {
			failFields(w, fields)
			return
		}
		if err != nil {
			serverError(w, r, err)
			return
		}
	} else if in.ID == 0 {
		fail(w, http.StatusBadRequest, "bad_request", "Nothing to test.")
		return
	}
	secrets, err := gateway.OpenSecrets(s.Sealer, c)
	if err != nil {
		fail(w, http.StatusConflict, "conflict", "Stored credentials could not be decrypted. Re-enter them and save.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res := s.Gateway.Test(ctx, u.ID, c, secrets)
	outcome := "ok"
	if !res.OK && res.Failure != nil {
		outcome = res.Failure.Category
	}
	s.Store.Audit(u.ID, "connection.test", c.ID, s.clientIP(r), c.Protocol+" "+c.Hostname+" - "+outcome)
	writeJSON(w, http.StatusOK, res)
}

// ---------- availability ----------

type connStatus struct {
	State     string `json:"state"` // online, offline, blocked
	LatencyMS int64  `json:"latency_ms,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

type statusEntry struct {
	at     time.Time
	result map[int64]connStatus
}

func (s *Server) invalidateStatus(userID int64) {
	s.statusMu.Lock()
	delete(s.statusCache, userID)
	s.statusMu.Unlock()
}

// handleConnectionStatus probes the caller's connections. "online" means the
// service port accepted a TCP connection from the gateway's network, which
// is the only thing that can be determined reliably without logging in.
// Results are cached briefly so page reloads do not become port scans.
func (s *Server) handleConnectionStatus(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	s.statusMu.Lock()
	cached, ok := s.statusCache[u.ID]
	s.statusMu.Unlock()
	if ok && time.Since(cached.at) < 20*time.Second {
		writeJSON(w, http.StatusOK, map[string]any{"statuses": cached.result, "checked_at": cached.at.Unix()})
		return
	}
	list, err := s.Store.ListConnections(u.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	result := make(map[int64]connStatus, len(list))
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, 16)
	for _, c := range list {
		wg.Add(1)
		go func(c *store.Connection) {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			st := connStatus{State: "offline"}
			ip, f := s.Policy.Authorize(ctx, c.Hostname, c.Port)
			if f != nil {
				st.State, st.Detail = "offline", f.Detail
				if f.Category == np.CatForbidden {
					st.State = "blocked"
				}
			} else {
				start := time.Now()
				conn, f := np.Dial(ctx, ip, c.Port, 2500*time.Millisecond)
				if f != nil {
					st.Detail = f.Detail
				} else {
					conn.Close()
					st.State, st.LatencyMS = "online", time.Since(start).Milliseconds()
				}
			}
			mu.Lock()
			result[c.ID] = st
			mu.Unlock()
		}(c)
	}
	wg.Wait()
	now := time.Now()
	s.statusMu.Lock()
	s.statusCache[u.ID] = statusEntry{at: now, result: result}
	s.statusMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"statuses": result, "checked_at": now.Unix()})
}

// ---------- sessions & activity ----------

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListSessions(currentUser(r).ID, queryInt(r, "limit", 50, 200))
	if err != nil {
		serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": list})
}

func (s *Server) handleActiveSessions(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	writeJSON(w, http.StatusOK, map[string]any{"sessions": append(s.Gateway.Active(u.ID), s.webActive(u.ID)...)})
}

func (s *Server) handleEndOwnSession(w http.ResponseWriter, r *http.Request) {
	u, id := currentUser(r), r.PathValue("id")
	if !s.Gateway.Terminate(id, u.ID, "ended by the user from another window") &&
		s.endWebWhere(func(ws *webSession) bool { return ws.rowID == id && ws.userID == u.ID }, "cancelled: ended by the user") == 0 {
		fail(w, http.StatusNotFound, "not_found", "Session not found.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleActivity(w http.ResponseWriter, r *http.Request) {
	before := int64(queryInt(r, "before", 0, 1<<31-1))
	list, err := s.Store.ListAudit(currentUser(r).ID, queryInt(r, "limit", 50, 200), before)
	if err != nil {
		serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": list})
}
