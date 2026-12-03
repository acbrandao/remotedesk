package api

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	np "remotedesk/internal/netpolicy"
	"remotedesk/internal/security"
	"remotedesk/internal/store"
)

type adminUser struct {
	*store.User
	ActiveSessions int `json:"active_sessions"`
	Connections    int `json:"connections"`
}

func (s *Server) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.Store.ListUsers()
	if err != nil {
		serverError(w, r, err)
		return
	}
	active := map[int64]int{}
	for _, a := range append(s.Gateway.Active(0), s.webActive(0)...) {
		active[a.UserID]++
	}
	conns := map[int64]int{}
	if rows, err := s.Store.DB.Query(`SELECT user_id, COUNT(*) FROM connections GROUP BY user_id`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var id int64
			var n int
			if rows.Scan(&id, &n) == nil {
				conns[id] = n
			}
		}
	}
	out := make([]adminUser, len(users))
	for i, u := range users {
		out[i] = adminUser{User: u, ActiveSessions: active[u.ID], Connections: conns[u.ID]}
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

func (s *Server) handleAdminCreateUser(w http.ResponseWriter, r *http.Request) {
	var in struct{ Email, Username, Password, Role string }
	if !readJSON(w, r, &in) {
		return
	}
	in.Email, in.Username = strings.TrimSpace(in.Email), strings.TrimSpace(in.Username)
	fields := validateIdentity(in.Email, in.Username)
	if err := security.ValidatePassword(in.Password); err != nil {
		fields["password"] = err.Error()
	}
	if in.Role != "admin" {
		in.Role = "user"
	}
	if len(fields) > 0 {
		failFields(w, fields)
		return
	}
	hash, err := security.HashPassword(in.Password)
	if err != nil {
		serverError(w, r, err)
		return
	}
	u, err := s.Store.CreateUser(in.Email, in.Username, hash, in.Role)
	if errors.Is(err, store.ErrConflict) {
		fail(w, http.StatusConflict, "conflict", "That email or username is already in use.")
		return
	}
	if err != nil {
		serverError(w, r, err)
		return
	}
	s.Store.Audit(currentUser(r).ID, "admin.user_created", 0, s.clientIP(r), u.Username+" ("+u.Role+")")
	writeJSON(w, http.StatusCreated, map[string]any{"user": u})
}

func (s *Server) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request) {
	me := currentUser(r)
	target, err := s.Store.UserByID(pathID(r))
	if err != nil {
		fail(w, http.StatusNotFound, "not_found", "User not found.")
		return
	}
	var in struct {
		Role        *string `json:"role"`
		IsActive    *bool   `json:"is_active"`
		MaxSessions *int    `json:"max_sessions"`
		ClearMax    bool    `json:"clear_max_sessions"`
		ResetMFA    bool    `json:"reset_mfa"`
		Unlock      bool    `json:"unlock"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	role, active, max := target.Role, target.IsActive, target.MaxSessions
	if in.Role != nil && (*in.Role == "admin" || *in.Role == "user") {
		role = *in.Role
	}
	if in.IsActive != nil {
		active = *in.IsActive
	}
	if in.ClearMax {
		max = nil
	} else if in.MaxSessions != nil {
		if *in.MaxSessions < 0 || *in.MaxSessions > 100 {
			failFields(w, map[string]string{"max_sessions": "Must be between 0 and 100."})
			return
		}
		max = in.MaxSessions
	}
	losingAdmin := target.Role == "admin" && target.IsActive && (role != "admin" || !active)
	if losingAdmin {
		if target.ID == me.ID {
			fail(w, http.StatusConflict, "conflict", "You cannot remove your own administrator access.")
			return
		}
		if n, _ := s.Store.CountAdmins(); n <= 1 {
			fail(w, http.StatusConflict, "conflict", "At least one active administrator is required.")
			return
		}
	}
	if err := s.Store.AdminUpdateUser(target.ID, role, active, max); err != nil {
		serverError(w, r, err)
		return
	}
	var changes []string
	if role != target.Role {
		changes = append(changes, "role="+role)
	}
	if active != target.IsActive {
		changes = append(changes, map[bool]string{true: "enabled", false: "disabled"}[active])
		if !active {
			_ = s.Store.DeleteUserAuthSessions(target.ID, 0)
			s.Gateway.TerminateUser(target.ID, "the account was disabled by an administrator")
			s.endWebWhere(func(ws *webSession) bool { return ws.userID == target.ID }, "terminated: the account was disabled")
		}
	}
	if in.ResetMFA {
		_ = s.Store.SetMFA(target.ID, false, "")
		changes = append(changes, "two-factor reset")
	}
	if in.Unlock {
		_ = s.Store.RecordLoginSuccess(target.ID)
		changes = append(changes, "unlocked")
	}
	if in.MaxSessions != nil || in.ClearMax {
		changes = append(changes, "session limit changed")
	}
	s.Store.Audit(me.ID, "admin.user_updated", 0, s.clientIP(r), target.Username+": "+strings.Join(changes, ", "))
	fresh, _ := s.Store.UserByID(target.ID)
	writeJSON(w, http.StatusOK, map[string]any{"user": fresh})
}

func (s *Server) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request) {
	me := currentUser(r)
	target, err := s.Store.UserByID(pathID(r))
	if err != nil {
		fail(w, http.StatusNotFound, "not_found", "User not found.")
		return
	}
	if target.ID == me.ID {
		fail(w, http.StatusConflict, "conflict", "You cannot delete your own account.")
		return
	}
	s.Gateway.TerminateUser(target.ID, "the account was deleted by an administrator")
	s.endWebWhere(func(ws *webSession) bool { return ws.userID == target.ID }, "terminated: the account was deleted")
	if err := s.Store.DeleteUser(target.ID); err != nil {
		serverError(w, r, err)
		return
	}
	s.Store.Audit(me.ID, "admin.user_deleted", 0, s.clientIP(r), target.Username)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleAdminResetLink issues a one-time password reset link for the
// administrator to pass on. The administrator never sees or sets the
// user's password.
func (s *Server) handleAdminResetLink(w http.ResponseWriter, r *http.Request) {
	target, err := s.Store.UserByID(pathID(r))
	if err != nil {
		fail(w, http.StatusNotFound, "not_found", "User not found.")
		return
	}
	link, err := s.createResetLink(r, target.ID, 24*time.Hour)
	if err != nil {
		serverError(w, r, err)
		return
	}
	s.Store.Audit(currentUser(r).ID, "admin.reset_link_issued", 0, s.clientIP(r), target.Username)
	writeJSON(w, http.StatusOK, map[string]any{"url": link, "expires_in_hours": 24})
}

func (s *Server) handleAdminSessions(w http.ResponseWriter, r *http.Request) {
	history, err := s.Store.ListSessions(0, queryInt(r, "limit", 50, 200))
	if err != nil {
		serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"active": append(s.Gateway.Active(0), s.webActive(0)...), "history": history})
}

func (s *Server) handleAdminTerminate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.Gateway.Terminate(id, 0, "terminated by an administrator") &&
		s.endWebWhere(func(ws *webSession) bool { return ws.rowID == id }, "terminated: by an administrator") == 0 {
		fail(w, http.StatusNotFound, "not_found", "That session is no longer active.")
		return
	}
	s.Store.Audit(currentUser(r).ID, "admin.session_terminated", 0, s.clientIP(r), r.PathValue("id")[:8])
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdminAudit(w http.ResponseWriter, r *http.Request) {
	before := int64(queryInt(r, "before", 0, 1<<31-1))
	list, err := s.Store.ListAudit(0, queryInt(r, "limit", 100, 500), before)
	if err != nil {
		serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": list})
}

func (s *Server) handleAdminGetSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"settings": s.Policy.Get()})
}

func (s *Server) handleAdminPutSettings(w http.ResponseWriter, r *http.Request) {
	in := s.Policy.Get()
	if !readJSON(w, r, &in) {
		return
	}
	if in.AllowedDestinations == nil {
		in.AllowedDestinations = []string{}
	}
	if in.AllowedPorts == nil {
		in.AllowedPorts = []string{}
	}
	if err := s.Policy.Set(in); err != nil {
		fail(w, http.StatusBadRequest, "validation", strings.ReplaceAll(err.Error(), "\n", "; "))
		return
	}
	s.statusMu.Lock()
	s.statusCache = map[int64]statusEntry{}
	s.statusMu.Unlock()
	s.Store.Audit(currentUser(r).ID, "admin.settings_updated", 0, s.clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]any{"settings": s.Policy.Get()})
}

func (s *Server) handleAdminHealth(w http.ResponseWriter, r *http.Request) {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	cpu := float64(ru.Utime.Sec+ru.Stime.Sec) + float64(ru.Utime.Usec+ru.Stime.Usec)/1e6

	dbStart := time.Now()
	dbErr := s.Store.DB.PingContext(r.Context())
	var one int
	if dbErr == nil {
		dbErr = s.Store.DB.QueryRowContext(r.Context(), `SELECT 1`).Scan(&one)
	}
	dbMS := time.Since(dbStart).Milliseconds()
	var dbSize int64
	for _, name := range []string{"remotedesk.db", "remotedesk.db-wal"} {
		if fi, err := os.Stat(filepath.Join(s.Cfg.DataDir, name)); err == nil {
			dbSize += fi.Size()
		}
	}
	gwOK, gwMS, gwDetail := s.Gateway.GatewayHealth()

	m := &s.Gateway.Metrics
	byProto := map[string]int{}
	active := append(s.Gateway.Active(0), s.webActive(0)...)
	for _, a := range active {
		byProto[a.Protocol]++
	}
	avgInit := int64(0)
	if n := m.Established.Load(); n > 0 {
		avgInit = m.InitTotalMS.Load() / n
	}
	resumeRate := -1.0
	if n := m.ResumeAttempts.Load(); n > 0 {
		resumeRate = float64(m.ResumeSuccesses.Load()) / float64(n)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"app": map[string]any{"version": Version, "uptime_sec": int64(time.Since(s.Started).Seconds()), "goroutines": runtime.NumGoroutine(),
			"memory_bytes": mem.Sys, "heap_bytes": mem.HeapAlloc, "cpu_seconds": cpu, "cpus": runtime.NumCPU(), "go": runtime.Version()},
		"database": map[string]any{"ok": dbErr == nil, "latency_ms": dbMS, "size_bytes": dbSize},
		"gateway":  map[string]any{"ok": gwOK, "latency_ms": gwMS, "detail": gwDetail, "address": s.Cfg.GuacdAddr},
		"sessions": map[string]any{"active": len(active), "by_protocol": byProto},
		"metrics": map[string]any{
			"sessions_started": m.Started.Load(), "sessions_established": m.Established.Load(), "sessions_failed": m.Failed.Load(),
			"gateway_failures": m.GatewayFailures.Load(), "transport_interruptions": m.TransportDrops.Load(),
			"resume_attempts": m.ResumeAttempts.Load(), "resume_successes": m.ResumeSuccesses.Load(), "resume_success_rate": resumeRate,
			"avg_init_ms": avgInit, "failures_by_category": m.FailuresByCategory(),
		},
		"email_reset_enabled": s.Cfg.SMTPEnabled(),
	})
}

var _ = np.CatInternal
