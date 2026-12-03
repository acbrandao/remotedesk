package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/smtp"
	"regexp"
	"strings"
	"time"

	"remotedesk/internal/security"
	"remotedesk/internal/store"
)

var (
	usernameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{3,32}$`)
	emailRe    = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
)

func validateIdentity(email, username string) map[string]string {
	fields := map[string]string{}
	if len(email) > 254 || !emailRe.MatchString(email) {
		fields["email"] = "Enter a valid email address."
	}
	if !usernameRe.MatchString(username) {
		fields["username"] = "3-32 characters: letters, numbers, dot, dash or underscore."
	}
	return fields
}

func (s *Server) mfaAAD(userID int64) string { return fmt.Sprintf("u%d:mfa", userID) }

func (s *Server) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"version":              Version,
		"registration_enabled": s.Policy.Get().RegistrationEnabled,
		"email_reset_enabled":  s.Cfg.SMTPEnabled(),
	})
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if !s.limitAuth(w, r) {
		return
	}
	if !s.Policy.Get().RegistrationEnabled {
		fail(w, http.StatusForbidden, "registration_disabled", "Registration is disabled. Ask an administrator for an account.")
		return
	}
	var in struct{ Email, Username, Password string }
	if !readJSON(w, r, &in) {
		return
	}
	in.Email, in.Username = strings.TrimSpace(in.Email), strings.TrimSpace(in.Username)
	fields := validateIdentity(in.Email, in.Username)
	if err := security.ValidatePassword(in.Password); err != nil {
		fields["password"] = err.Error()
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
	u, err := s.Store.CreateUser(in.Email, in.Username, hash, "user")
	if errors.Is(err, store.ErrConflict) {
		fail(w, http.StatusConflict, "conflict", "That email or username is already registered.")
		return
	}
	if err != nil {
		serverError(w, r, err)
		return
	}
	s.Store.Audit(u.ID, "auth.register", 0, s.clientIP(r), u.Username)
	csrf, err := s.startSession(w, r, u)
	if err != nil {
		serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"user": u, "csrf": csrf})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.limitAuth(w, r) {
		return
	}
	var in struct{ Login, Password, TOTP string }
	if !readJSON(w, r, &in) {
		return
	}
	ip := s.clientIP(r)
	invalid := func() {
		fail(w, http.StatusUnauthorized, "invalid_credentials", "Incorrect username or password.")
	}
	u, err := s.Store.UserByLogin(strings.TrimSpace(in.Login))
	if err != nil {
		security.DummyVerify(in.Password)
		s.Store.Audit(0, "auth.login_failed", 0, ip, "unknown account")
		invalid()
		return
	}
	if u.LockedUntil > time.Now().Unix() {
		w.Header().Set("Retry-After", fmt.Sprint(u.LockedUntil-time.Now().Unix()))
		fail(w, http.StatusTooManyRequests, "account_locked", "Too many failed sign-in attempts. This account is temporarily locked; try again shortly.")
		return
	}
	if !security.VerifyPassword(in.Password, u.PasswordHash) {
		_ = s.Store.RecordLoginFailure(u.ID)
		s.Store.Audit(u.ID, "auth.login_failed", 0, ip, "wrong password")
		invalid()
		return
	}
	if !u.IsActive {
		fail(w, http.StatusForbidden, "account_disabled", "This account has been disabled. Contact an administrator.")
		return
	}
	if u.MFAEnabled {
		if strings.TrimSpace(in.TOTP) == "" {
			fail(w, http.StatusUnauthorized, "mfa_required", "Enter the 6-digit code from your authenticator app.")
			return
		}
		secret, err := s.Sealer.Open(u.MFASecret, s.mfaAAD(u.ID))
		if err != nil || !security.VerifyTOTP(secret, in.TOTP) {
			_ = s.Store.RecordLoginFailure(u.ID)
			s.Store.Audit(u.ID, "auth.login_failed", 0, ip, "wrong verification code")
			fail(w, http.StatusUnauthorized, "mfa_invalid", "That verification code is not valid.")
			return
		}
	}
	_ = s.Store.RecordLoginSuccess(u.ID)
	csrf, err := s.startSession(w, r, u)
	if err != nil {
		serverError(w, r, err)
		return
	}
	s.Store.Audit(u.ID, "auth.login", 0, ip, "")
	writeJSON(w, http.StatusOK, map[string]any{"user": u, "csrf": csrf})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if a, token := s.authSessionFromCookie(r); a != nil {
		s.Store.Audit(a.UserID, "auth.logout", 0, s.clientIP(r), "")
		_ = s.Store.DeleteAuthSession(security.TokenHash(token))
		s.endWebWhere(func(ws *webSession) bool { return ws.authID == a.ID }, "cancelled: signed out of RemoteDesk")
	}
	s.clearCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// createResetLink issues a single-use reset token. The token travels in the
// URL fragment, which browsers never send to servers or proxies, so it does
// not appear in access logs.
func (s *Server) createResetLink(r *http.Request, userID int64, ttl time.Duration) (string, error) {
	token := security.RandomToken(32)
	if err := s.Store.CreatePasswordReset(userID, security.TokenHash(token), ttl); err != nil {
		return "", err
	}
	return s.baseURL(r) + "/reset#token=" + token, nil
}

func (s *Server) handleForgot(w http.ResponseWriter, r *http.Request) {
	if !s.limitAuth(w, r) {
		return
	}
	var in struct{ Email string }
	if !readJSON(w, r, &in) {
		return
	}
	// The response is identical whether or not the account exists.
	if s.Cfg.SMTPEnabled() {
		if u, err := s.Store.UserByLogin(strings.TrimSpace(in.Email)); err == nil && u.IsActive {
			if link, err := s.createResetLink(r, u.ID, time.Hour); err == nil {
				go s.sendMail(u.Email, "Reset your RemoteDesk password",
					"A password reset was requested for your RemoteDesk account.\r\n\r\nOpen this link within one hour to choose a new password:\r\n"+link+
						"\r\n\r\nIf you did not request this, you can ignore this message.\r\n")
				s.Store.Audit(u.ID, "auth.reset_requested", 0, s.clientIP(r), "email")
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "email_enabled": s.Cfg.SMTPEnabled()})
}

func (s *Server) handleReset(w http.ResponseWriter, r *http.Request) {
	if !s.limitAuth(w, r) {
		return
	}
	var in struct{ Token, Password string }
	if !readJSON(w, r, &in) {
		return
	}
	if err := security.ValidatePassword(in.Password); err != nil {
		failFields(w, map[string]string{"password": err.Error()})
		return
	}
	userID, err := s.Store.ConsumePasswordReset(security.TokenHash(in.Token))
	if err != nil {
		fail(w, http.StatusBadRequest, "invalid_token", "This reset link is invalid or has expired. Request a new one.")
		return
	}
	hash, err := security.HashPassword(in.Password)
	if err != nil {
		serverError(w, r, err)
		return
	}
	if err := s.Store.SetPassword(userID, hash); err != nil {
		serverError(w, r, err)
		return
	}
	_ = s.Store.DeleteUserAuthSessions(userID, 0)
	s.Store.Audit(userID, "auth.password_reset", 0, s.clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) sendMail(to, subject, body string) {
	addr := fmt.Sprintf("%s:%d", s.Cfg.SMTPHost, s.Cfg.SMTPPort)
	var auth smtp.Auth
	if s.Cfg.SMTPUser != "" {
		auth = smtp.PlainAuth("", s.Cfg.SMTPUser, s.Cfg.SMTPPass, s.Cfg.SMTPHost)
	}
	msg := "From: " + s.Cfg.SMTPFrom + "\r\nTo: " + to + "\r\nSubject: " + subject +
		"\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + body
	if err := smtp.SendMail(addr, auth, s.Cfg.SMTPFrom, []string{to}, []byte(msg)); err != nil {
		// Log the failure, never the message body (it contains the reset link).
		fmt.Println(`{"level":"ERROR","msg":"smtp send failed","err":` + fmt.Sprintf("%q", err.Error()) + `}`)
	}
}

// ---------- account ----------

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"user": currentUser(r), "csrf": currentAuth(r).CSRF, "version": Version})
}

func (s *Server) handleUpdateMe(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	var in struct{ Email, Username string }
	if !readJSON(w, r, &in) {
		return
	}
	in.Email, in.Username = strings.TrimSpace(in.Email), strings.TrimSpace(in.Username)
	if fields := validateIdentity(in.Email, in.Username); len(fields) > 0 {
		failFields(w, fields)
		return
	}
	if err := s.Store.UpdateProfile(u.ID, in.Email, in.Username); errors.Is(err, store.ErrConflict) {
		fail(w, http.StatusConflict, "conflict", "That email or username is already in use.")
		return
	} else if err != nil {
		serverError(w, r, err)
		return
	}
	s.Store.Audit(u.ID, "account.profile_updated", 0, s.clientIP(r), "")
	fresh, _ := s.Store.UserByID(u.ID)
	writeJSON(w, http.StatusOK, map[string]any{"user": fresh})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if !s.limitAuth(w, r) {
		return
	}
	var in struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !security.VerifyPassword(in.Current, u.PasswordHash) {
		failFields(w, map[string]string{"current": "Your current password is incorrect."})
		return
	}
	if err := security.ValidatePassword(in.New); err != nil {
		failFields(w, map[string]string{"new": err.Error()})
		return
	}
	hash, err := security.HashPassword(in.New)
	if err != nil {
		serverError(w, r, err)
		return
	}
	if err := s.Store.SetPassword(u.ID, hash); err != nil {
		serverError(w, r, err)
		return
	}
	_ = s.Store.DeleteUserAuthSessions(u.ID, currentAuth(r).ID) // sign out other devices
	s.Store.Audit(u.ID, "account.password_changed", 0, s.clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMFASetup(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if u.MFAEnabled {
		fail(w, http.StatusConflict, "conflict", "Two-factor authentication is already enabled.")
		return
	}
	secret := security.NewTOTPSecret()
	sealed, err := s.Sealer.Seal(secret, s.mfaAAD(u.ID))
	if err == nil {
		err = s.Store.SetMFA(u.ID, false, sealed)
	}
	if err != nil {
		serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"secret": secret, "otpauth_url": security.TOTPURL(secret, u.Username)})
}

func (s *Server) handleMFAEnable(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	var in struct{ Code string }
	if !readJSON(w, r, &in) {
		return
	}
	secret, err := s.Sealer.Open(u.MFASecret, s.mfaAAD(u.ID))
	if err != nil || secret == "" {
		fail(w, http.StatusBadRequest, "bad_request", "Start two-factor setup first.")
		return
	}
	if !security.VerifyTOTP(secret, in.Code) {
		failFields(w, map[string]string{"code": "That code is not valid. Check your device clock and try again."})
		return
	}
	if err := s.Store.SetMFA(u.ID, true, u.MFASecret); err != nil {
		serverError(w, r, err)
		return
	}
	s.Store.Audit(u.ID, "account.mfa_enabled", 0, s.clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMFADisable(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	var in struct{ Password string }
	if !readJSON(w, r, &in) {
		return
	}
	if !security.VerifyPassword(in.Password, u.PasswordHash) {
		failFields(w, map[string]string{"password": "Your password is incorrect."})
		return
	}
	if err := s.Store.SetMFA(u.ID, false, ""); err != nil {
		serverError(w, r, err)
		return
	}
	s.Store.Audit(u.ID, "account.mfa_disabled", 0, s.clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleKnownHosts(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListKnownHosts(currentUser(r).ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"known_hosts": list})
}

func (s *Server) handleDeleteKnownHost(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if err := s.Store.DeleteKnownHost(u.ID, pathID(r)); err != nil {
		fail(w, http.StatusNotFound, "not_found", "Trusted host key not found.")
		return
	}
	s.Store.Audit(u.ID, "hostkey.removed", 0, s.clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
