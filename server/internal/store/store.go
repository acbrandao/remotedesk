// Package store is the SQLite persistence layer. Every query that touches
// user-owned rows takes the owner's user id, so isolation is enforced in
// one place rather than left to individual HTTP handlers.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var ErrNotFound = errors.New("not found")
var ErrConflict = errors.New("conflict")

type Store struct{ DB *sql.DB }

const schema = `
CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  email         TEXT NOT NULL UNIQUE COLLATE NOCASE,
  username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')),
  is_active     INTEGER NOT NULL DEFAULT 1,
  max_sessions  INTEGER,
  mfa_enabled   INTEGER NOT NULL DEFAULT 0,
  mfa_secret    TEXT NOT NULL DEFAULT '',
  failed_logins INTEGER NOT NULL DEFAULT 0,
  locked_until  INTEGER NOT NULL DEFAULT 0,
  last_login_at INTEGER NOT NULL DEFAULT 0,
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_sessions (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash   TEXT NOT NULL UNIQUE,
  csrf_token   TEXT NOT NULL,
  created_at   INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  source_ip    TEXT NOT NULL DEFAULT '',
  user_agent   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_expiry ON auth_sessions(expires_at);
CREATE TABLE IF NOT EXISTS password_resets (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at INTEGER NOT NULL,
  used_at    INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS connections (
  id                    INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id               INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name                  TEXT NOT NULL,
  description           TEXT NOT NULL DEFAULT '',
  protocol              TEXT NOT NULL CHECK (protocol IN ('ssh','rdp','vnc','web')),
  hostname              TEXT NOT NULL,
  port                  INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
  username              TEXT NOT NULL DEFAULT '',
  encrypted_credentials TEXT NOT NULL DEFAULT '',
  encrypted_private_key TEXT NOT NULL DEFAULT '',
  protocol_options      TEXT NOT NULL DEFAULT '{}',
  is_favorite           INTEGER NOT NULL DEFAULT 0,
  last_connected_at     INTEGER NOT NULL DEFAULT 0,
  created_at            INTEGER NOT NULL,
  updated_at            INTEGER NOT NULL,
  web_slug              TEXT
);
CREATE INDEX IF NOT EXISTS idx_connections_user ON connections(user_id, name);
CREATE TABLE IF NOT EXISTS sessions (
  id                 TEXT PRIMARY KEY,
  user_id            INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  connection_id      INTEGER REFERENCES connections(id) ON DELETE SET NULL,
  connection_name    TEXT NOT NULL DEFAULT '',
  protocol           TEXT NOT NULL DEFAULT '',
  gateway_session_id TEXT NOT NULL DEFAULT '',
  status             TEXT NOT NULL,
  started_at         INTEGER NOT NULL,
  ended_at           INTEGER NOT NULL DEFAULT 0,
  last_activity_at   INTEGER NOT NULL,
  disconnect_reason  TEXT NOT NULL DEFAULT '',
  source_ip          TEXT NOT NULL DEFAULT '',
  init_ms            INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions(status);
CREATE TABLE IF NOT EXISTS audit_logs (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id           INTEGER REFERENCES users(id) ON DELETE SET NULL,
  event_type        TEXT NOT NULL,
  connection_id     INTEGER,
  timestamp         INTEGER NOT NULL,
  source_ip         TEXT NOT NULL DEFAULT '',
  sanitized_details TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_logs(user_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_logs(timestamp);
CREATE TABLE IF NOT EXISTS settings (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  setting_key   TEXT NOT NULL UNIQUE,
  setting_value TEXT NOT NULL,
  updated_at    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS connection_previews (
  connection_id INTEGER PRIMARY KEY REFERENCES connections(id) ON DELETE CASCADE,
  user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  image         BLOB NOT NULL,
  mime          TEXT NOT NULL,
  updated_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_previews_user ON connection_previews(user_id);
CREATE TABLE IF NOT EXISTS known_hosts (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  host        TEXT NOT NULL,
  port        INTEGER NOT NULL,
  key_type    TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  public_key  TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  UNIQUE (user_id, host, port)
);
`

func Open(dataDir string) (*Store, error) {
	path := filepath.Join(dataDir, "remotedesk.db")
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("schema: %w", err)
	}
	s := &Store{DB: db}
	if err := s.migrate(); err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	// Sessions left "active" by a crash or restart no longer exist on the gateway.
	_, _ = db.Exec(`UPDATE sessions SET status='ended', ended_at=?, disconnect_reason='server_restart' WHERE ended_at=0`, now())
	return s, nil
}

func now() int64 { return time.Now().Unix() }

const connectionsTableV2 = `CREATE TABLE connections_v2 (
  id                    INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id               INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name                  TEXT NOT NULL,
  description           TEXT NOT NULL DEFAULT '',
  protocol              TEXT NOT NULL CHECK (protocol IN ('ssh','rdp','vnc','web')),
  hostname              TEXT NOT NULL,
  port                  INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
  username              TEXT NOT NULL DEFAULT '',
  encrypted_credentials TEXT NOT NULL DEFAULT '',
  encrypted_private_key TEXT NOT NULL DEFAULT '',
  protocol_options      TEXT NOT NULL DEFAULT '{}',
  is_favorite           INTEGER NOT NULL DEFAULT 0,
  last_connected_at     INTEGER NOT NULL DEFAULT 0,
  created_at            INTEGER NOT NULL,
  updated_at            INTEGER NOT NULL,
  web_slug              TEXT
)`

// rebuildConnections widens the protocol CHECK constraint (SQLite cannot
// alter one in place) using SQLite's documented table-rebuild procedure.
// Foreign keys are disabled on the migrating connection only, so dropping
// the old table does not cascade into previews or session history.
func (s *Store) rebuildConnections() error {
	ctx := context.Background()
	conn, err := s.DB.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys=OFF`); err != nil {
		return err
	}
	defer conn.ExecContext(ctx, `PRAGMA foreign_keys=ON`)
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	cols := `id,user_id,name,description,protocol,hostname,port,username,encrypted_credentials,encrypted_private_key,protocol_options,is_favorite,last_connected_at,created_at,updated_at`
	for _, q := range []string{
		connectionsTableV2,
		`INSERT INTO connections_v2 (` + cols + `) SELECT ` + cols + ` FROM connections`,
		`DROP TABLE connections`,
		`ALTER TABLE connections_v2 RENAME TO connections`,
		`CREATE INDEX IF NOT EXISTS idx_connections_user ON connections(user_id, name)`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("%w (in %.40s)", err, q)
		}
	}
	rows, err := tx.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return err
	}
	bad := rows.Next()
	rows.Close()
	if bad {
		return errors.New("foreign key check failed after rebuilding connections")
	}
	return tx.Commit()
}

// migrate applies schema changes to databases created by older versions.
func (s *Store) migrate() error {
	var connSQL string
	if err := s.DB.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name='connections'`).Scan(&connSQL); err != nil {
		return err
	}
	if !strings.Contains(connSQL, "'web'") {
		if err := s.rebuildConnections(); err != nil {
			return fmt.Errorf("adding web connections: %w", err)
		}
	}
	if _, err := s.DB.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_connections_slug ON connections(web_slug) WHERE web_slug IS NOT NULL`); err != nil {
		return err
	}
	has := func(table, column string) bool {
		rows, err := s.DB.Query(`SELECT name FROM pragma_table_info(?)`, table)
		if err != nil {
			return false
		}
		defer rows.Close()
		for rows.Next() {
			var n string
			if rows.Scan(&n) == nil && n == column {
				return true
			}
		}
		return false
	}
	if !has("users", "previews_enabled") {
		if _, err := s.DB.Exec(`ALTER TABLE users ADD COLUMN previews_enabled INTEGER NOT NULL DEFAULT 1`); err != nil {
			return err
		}
	}
	return nil
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// ---------- users ----------

type User struct {
	ID           int64  `json:"id"`
	Email        string `json:"email"`
	Username     string `json:"username"`
	PasswordHash string `json:"-"`
	Role         string `json:"role"`
	IsActive     bool   `json:"is_active"`
	MaxSessions  *int   `json:"max_sessions"`
	MFAEnabled   bool   `json:"mfa_enabled"`
	MFASecret    string `json:"-"`
	Previews     bool   `json:"previews_enabled"`
	FailedLogins int    `json:"-"`
	LockedUntil  int64  `json:"locked_until"`
	LastLoginAt  int64  `json:"last_login_at"`
	CreatedAt    int64  `json:"created_at"`
	UpdatedAt    int64  `json:"updated_at"`
}

const userCols = `id,email,username,password_hash,role,is_active,max_sessions,mfa_enabled,mfa_secret,previews_enabled,failed_logins,locked_until,last_login_at,created_at,updated_at`

type scanner interface{ Scan(...any) error }

func scanUser(r scanner) (*User, error) {
	var u User
	var max sql.NullInt64
	err := r.Scan(&u.ID, &u.Email, &u.Username, &u.PasswordHash, &u.Role, &u.IsActive, &max, &u.MFAEnabled, &u.MFASecret, &u.Previews,
		&u.FailedLogins, &u.LockedUntil, &u.LastLoginAt, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if max.Valid {
		v := int(max.Int64)
		u.MaxSessions = &v
	}
	return &u, nil
}

func (s *Store) CountUsers() (n int, err error) {
	err = s.DB.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	return
}

func (s *Store) CreateUser(email, username, hash, role string) (*User, error) {
	t := now()
	res, err := s.DB.Exec(`INSERT INTO users(email,username,password_hash,role,created_at,updated_at) VALUES(?,?,?,?,?,?)`,
		email, username, hash, role, t, t)
	if isUnique(err) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return s.UserByID(id)
}

func (s *Store) UserByID(id int64) (*User, error) {
	return scanUser(s.DB.QueryRow(`SELECT `+userCols+` FROM users WHERE id=?`, id))
}

// UserByLogin finds a user by email or username.
func (s *Store) UserByLogin(login string) (*User, error) {
	return scanUser(s.DB.QueryRow(`SELECT `+userCols+` FROM users WHERE email=? OR username=? LIMIT 1`, login, login))
}

func (s *Store) ListUsers() ([]*User, error) {
	rows, err := s.DB.Query(`SELECT ` + userCols + ` FROM users ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) UpdateProfile(id int64, email, username string) error {
	_, err := s.DB.Exec(`UPDATE users SET email=?, username=?, updated_at=? WHERE id=?`, email, username, now(), id)
	if isUnique(err) {
		return ErrConflict
	}
	return err
}

func (s *Store) SetPassword(id int64, hash string) error {
	_, err := s.DB.Exec(`UPDATE users SET password_hash=?, failed_logins=0, locked_until=0, updated_at=? WHERE id=?`, hash, now(), id)
	return err
}

func (s *Store) SetMFA(id int64, enabled bool, sealedSecret string) error {
	_, err := s.DB.Exec(`UPDATE users SET mfa_enabled=?, mfa_secret=?, updated_at=? WHERE id=?`, enabled, sealedSecret, now(), id)
	return err
}

func (s *Store) AdminUpdateUser(id int64, role string, active bool, maxSessions *int) error {
	var max any
	if maxSessions != nil {
		max = *maxSessions
	}
	_, err := s.DB.Exec(`UPDATE users SET role=?, is_active=?, max_sessions=?, updated_at=? WHERE id=?`, role, active, max, now(), id)
	return err
}

func (s *Store) DeleteUser(id int64) error {
	_, err := s.DB.Exec(`DELETE FROM users WHERE id=?`, id)
	return err
}

func (s *Store) CountAdmins() (n int, err error) {
	err = s.DB.QueryRow(`SELECT COUNT(*) FROM users WHERE role='admin' AND is_active=1`).Scan(&n)
	return
}

// RecordLoginFailure increments the failure counter and applies an
// exponential lockout once the threshold is crossed.
func (s *Store) RecordLoginFailure(id int64) error {
	var fails int
	if err := s.DB.QueryRow(`SELECT failed_logins FROM users WHERE id=?`, id).Scan(&fails); err != nil {
		return err
	}
	fails++
	var locked int64
	if fails >= 5 {
		shift := fails - 5
		if shift > 6 {
			shift = 6
		}
		locked = now() + int64(30<<shift) // 30s, 60s ... capped at 32 min
	}
	_, err := s.DB.Exec(`UPDATE users SET failed_logins=?, locked_until=? WHERE id=?`, fails, locked, id)
	return err
}

func (s *Store) RecordLoginSuccess(id int64) error {
	_, err := s.DB.Exec(`UPDATE users SET failed_logins=0, locked_until=0, last_login_at=? WHERE id=?`, now(), id)
	return err
}

// ---------- auth sessions ----------

type AuthSession struct {
	ID        int64
	UserID    int64
	CSRF      string
	ExpiresAt int64
}

func (s *Store) CreateAuthSession(userID int64, tokenHash, csrf, ip, ua string, ttl time.Duration) error {
	t := now()
	_, err := s.DB.Exec(`INSERT INTO auth_sessions(user_id,token_hash,csrf_token,created_at,expires_at,last_seen_at,source_ip,user_agent) VALUES(?,?,?,?,?,?,?,?)`,
		userID, tokenHash, csrf, t, t+int64(ttl.Seconds()), t, ip, truncate(ua, 200))
	return err
}

func (s *Store) AuthSessionByHash(tokenHash string) (*AuthSession, error) {
	var a AuthSession
	err := s.DB.QueryRow(`SELECT id,user_id,csrf_token,expires_at FROM auth_sessions WHERE token_hash=? AND expires_at>?`, tokenHash, now()).
		Scan(&a.ID, &a.UserID, &a.CSRF, &a.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &a, err
}

func (s *Store) TouchAuthSession(id int64, extendTo int64) {
	_, _ = s.DB.Exec(`UPDATE auth_sessions SET last_seen_at=?, expires_at=MAX(expires_at,?) WHERE id=?`, now(), extendTo, id)
}

func (s *Store) DeleteAuthSession(tokenHash string) error {
	_, err := s.DB.Exec(`DELETE FROM auth_sessions WHERE token_hash=?`, tokenHash)
	return err
}

// DeleteUserAuthSessions signs a user out everywhere, optionally keeping one session.
func (s *Store) DeleteUserAuthSessions(userID, exceptID int64) error {
	_, err := s.DB.Exec(`DELETE FROM auth_sessions WHERE user_id=? AND id<>?`, userID, exceptID)
	return err
}

// ---------- password resets ----------

func (s *Store) CreatePasswordReset(userID int64, tokenHash string, ttl time.Duration) error {
	t := now()
	_, _ = s.DB.Exec(`DELETE FROM password_resets WHERE user_id=? OR expires_at<?`, userID, t)
	_, err := s.DB.Exec(`INSERT INTO password_resets(user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?)`, userID, tokenHash, t+int64(ttl.Seconds()), t)
	return err
}

// ConsumePasswordReset atomically marks a valid token used and returns its user.
func (s *Store) ConsumePasswordReset(tokenHash string) (int64, error) {
	tx, err := s.DB.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var id, userID int64
	err = tx.QueryRow(`SELECT id,user_id FROM password_resets WHERE token_hash=? AND used_at=0 AND expires_at>?`, tokenHash, now()).Scan(&id, &userID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`UPDATE password_resets SET used_at=? WHERE id=?`, now(), id); err != nil {
		return 0, err
	}
	return userID, tx.Commit()
}

// ---------- connections ----------

type Connection struct {
	ID              int64  `json:"id"`
	UserID          int64  `json:"-"`
	Name            string `json:"name"`
	Description     string `json:"description"`
	Protocol        string `json:"protocol"`
	Hostname        string `json:"hostname"`
	Port            int    `json:"port"`
	Username        string `json:"username"`
	EncCredentials  string `json:"-"`
	EncPrivateKey   string `json:"-"`
	Options         string `json:"-"`
	IsFavorite      bool   `json:"is_favorite"`
	LastConnectedAt int64  `json:"last_connected_at"`
	CreatedAt       int64  `json:"created_at"`
	UpdatedAt       int64  `json:"updated_at"`
	WebSlug         string `json:"-"`
}

const connCols = `id,user_id,name,description,protocol,hostname,port,username,encrypted_credentials,encrypted_private_key,protocol_options,is_favorite,last_connected_at,created_at,updated_at,COALESCE(web_slug,'')`

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func scanConn(r scanner) (*Connection, error) {
	var c Connection
	err := r.Scan(&c.ID, &c.UserID, &c.Name, &c.Description, &c.Protocol, &c.Hostname, &c.Port, &c.Username,
		&c.EncCredentials, &c.EncPrivateKey, &c.Options, &c.IsFavorite, &c.LastConnectedAt, &c.CreatedAt, &c.UpdatedAt, &c.WebSlug)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &c, err
}

func (s *Store) ListConnections(userID int64) ([]*Connection, error) {
	rows, err := s.DB.Query(`SELECT `+connCols+` FROM connections WHERE user_id=? ORDER BY name COLLATE NOCASE`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Connection{}
	for rows.Next() {
		c, err := scanConn(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Connection returns a connection only if it belongs to userID. A row owned
// by someone else is indistinguishable from a missing one.
func (s *Store) Connection(userID, id int64) (*Connection, error) {
	return scanConn(s.DB.QueryRow(`SELECT `+connCols+` FROM connections WHERE id=? AND user_id=?`, id, userID))
}

// ConnectionBySlug finds a web connection by its address label (any owner;
// callers must check ownership).
func (s *Store) ConnectionBySlug(slug string) (*Connection, error) {
	return scanConn(s.DB.QueryRow(`SELECT `+connCols+` FROM connections WHERE web_slug=? AND protocol='web'`, slug))
}

// AuthSessionAlive reports whether a sign-in session still exists and is unexpired.
func (s *Store) AuthSessionAlive(id int64) bool {
	var n int
	_ = s.DB.QueryRow(`SELECT COUNT(*) FROM auth_sessions WHERE id=? AND expires_at>?`, id, now()).Scan(&n)
	return n > 0
}

func (s *Store) CreateConnection(c *Connection) error {
	t := now()
	res, err := s.DB.Exec(`INSERT INTO connections(user_id,name,description,protocol,hostname,port,username,encrypted_credentials,encrypted_private_key,protocol_options,is_favorite,created_at,updated_at,web_slug)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.UserID, c.Name, c.Description, c.Protocol, c.Hostname, c.Port, c.Username, c.EncCredentials, c.EncPrivateKey, c.Options, c.IsFavorite, t, t, nullable(c.WebSlug))
	if err != nil {
		return err
	}
	c.ID, _ = res.LastInsertId()
	c.CreatedAt, c.UpdatedAt = t, t
	return nil
}

func (s *Store) UpdateConnection(c *Connection) error {
	res, err := s.DB.Exec(`UPDATE connections SET name=?,description=?,protocol=?,hostname=?,port=?,username=?,encrypted_credentials=?,encrypted_private_key=?,protocol_options=?,is_favorite=?,updated_at=?,web_slug=?
		WHERE id=? AND user_id=?`,
		c.Name, c.Description, c.Protocol, c.Hostname, c.Port, c.Username, c.EncCredentials, c.EncPrivateKey, c.Options, c.IsFavorite, now(), nullable(c.WebSlug), c.ID, c.UserID)
	return affected(res, err)
}

func (s *Store) SetFavorite(userID, id int64, fav bool) error {
	res, err := s.DB.Exec(`UPDATE connections SET is_favorite=? WHERE id=? AND user_id=?`, fav, id, userID)
	return affected(res, err)
}

func (s *Store) DeleteConnection(userID, id int64) error {
	res, err := s.DB.Exec(`DELETE FROM connections WHERE id=? AND user_id=?`, id, userID)
	return affected(res, err)
}

func (s *Store) TouchConnection(id int64) {
	_, _ = s.DB.Exec(`UPDATE connections SET last_connected_at=? WHERE id=?`, now(), id)
}

func affected(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------- remote sessions ----------

type SessionRow struct {
	ID               string `json:"id"`
	UserID           int64  `json:"user_id"`
	Username         string `json:"username,omitempty"`
	ConnectionID     *int64 `json:"connection_id"`
	ConnectionName   string `json:"connection_name"`
	Protocol         string `json:"protocol"`
	Status           string `json:"status"`
	StartedAt        int64  `json:"started_at"`
	EndedAt          int64  `json:"ended_at"`
	LastActivityAt   int64  `json:"last_activity_at"`
	DisconnectReason string `json:"disconnect_reason"`
	SourceIP         string `json:"source_ip"`
	InitMS           int64  `json:"init_ms"`
}

func (s *Store) InsertSession(r *SessionRow) error {
	_, err := s.DB.Exec(`INSERT INTO sessions(id,user_id,connection_id,connection_name,protocol,status,started_at,last_activity_at,source_ip) VALUES(?,?,?,?,?,?,?,?,?)`,
		r.ID, r.UserID, r.ConnectionID, r.ConnectionName, r.Protocol, r.Status, r.StartedAt, r.StartedAt, r.SourceIP)
	return err
}

func (s *Store) SessionActive(id, gatewayID string, initMS int64) {
	_, _ = s.DB.Exec(`UPDATE sessions SET status='active', gateway_session_id=?, init_ms=?, last_activity_at=? WHERE id=?`, gatewayID, initMS, now(), id)
}

func (s *Store) SessionActivity(id string, at int64) {
	_, _ = s.DB.Exec(`UPDATE sessions SET last_activity_at=? WHERE id=?`, at, id)
}

func (s *Store) SessionEnded(id, status, reason string) {
	_, _ = s.DB.Exec(`UPDATE sessions SET status=?, ended_at=?, disconnect_reason=? WHERE id=? AND ended_at=0`, status, now(), truncate(reason, 300), id)
}

func (s *Store) ListSessions(userID int64, limit int) ([]*SessionRow, error) {
	q := `SELECT s.id,s.user_id,u.username,s.connection_id,s.connection_name,s.protocol,s.status,s.started_at,s.ended_at,s.last_activity_at,s.disconnect_reason,s.source_ip,s.init_ms
		FROM sessions s JOIN users u ON u.id=s.user_id`
	args := []any{}
	if userID > 0 {
		q += ` WHERE s.user_id=?`
		args = append(args, userID)
	}
	q += ` ORDER BY s.started_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SessionRow{}
	for rows.Next() {
		var r SessionRow
		var cid sql.NullInt64
		if err := rows.Scan(&r.ID, &r.UserID, &r.Username, &cid, &r.ConnectionName, &r.Protocol, &r.Status, &r.StartedAt, &r.EndedAt,
			&r.LastActivityAt, &r.DisconnectReason, &r.SourceIP, &r.InitMS); err != nil {
			return nil, err
		}
		if cid.Valid {
			r.ConnectionID = &cid.Int64
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}

// ---------- audit ----------

type AuditRow struct {
	ID           int64  `json:"id"`
	UserID       *int64 `json:"user_id"`
	Username     string `json:"username"`
	EventType    string `json:"event_type"`
	ConnectionID *int64 `json:"connection_id"`
	Timestamp    int64  `json:"timestamp"`
	SourceIP     string `json:"source_ip"`
	Details      string `json:"details"`
}

// Audit writes an audit record. Callers pass only sanitized details: no
// passwords, keys or tokens ever reach this function.
func (s *Store) Audit(userID int64, event string, connID int64, ip, details string) {
	var uid, cid any
	if userID > 0 {
		uid = userID
	}
	if connID > 0 {
		cid = connID
	}
	_, _ = s.DB.Exec(`INSERT INTO audit_logs(user_id,event_type,connection_id,timestamp,source_ip,sanitized_details) VALUES(?,?,?,?,?,?)`,
		uid, event, cid, now(), ip, truncate(details, 500))
}

func (s *Store) ListAudit(userID int64, limit int, beforeID int64) ([]*AuditRow, error) {
	q := `SELECT a.id,a.user_id,COALESCE(u.username,''),a.event_type,a.connection_id,a.timestamp,a.source_ip,a.sanitized_details
		FROM audit_logs a LEFT JOIN users u ON u.id=a.user_id WHERE 1=1`
	args := []any{}
	if userID > 0 {
		q += ` AND a.user_id=?`
		args = append(args, userID)
	}
	if beforeID > 0 {
		q += ` AND a.id<?`
		args = append(args, beforeID)
	}
	q += ` ORDER BY a.id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*AuditRow{}
	for rows.Next() {
		var r AuditRow
		var uid, cid sql.NullInt64
		if err := rows.Scan(&r.ID, &uid, &r.Username, &r.EventType, &cid, &r.Timestamp, &r.SourceIP, &r.Details); err != nil {
			return nil, err
		}
		if uid.Valid {
			r.UserID = &uid.Int64
		}
		if cid.Valid {
			r.ConnectionID = &cid.Int64
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}

// Prune removes expired auth sessions and old audit/session history.
func (s *Store) Prune(auditDays int) {
	t := now()
	_, _ = s.DB.Exec(`DELETE FROM auth_sessions WHERE expires_at<?`, t)
	_, _ = s.DB.Exec(`DELETE FROM password_resets WHERE expires_at<?`, t)
	cutoff := t - int64(auditDays)*86400
	_, _ = s.DB.Exec(`DELETE FROM audit_logs WHERE timestamp<?`, cutoff)
	_, _ = s.DB.Exec(`DELETE FROM sessions WHERE ended_at>0 AND ended_at<?`, cutoff)
}

// ---------- settings ----------

func (s *Store) AllSettings() (map[string]string, error) {
	rows, err := s.DB.Query(`SELECT setting_key, setting_value FROM settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.DB.Exec(`INSERT INTO settings(setting_key,setting_value,updated_at) VALUES(?,?,?)
		ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value, updated_at=excluded.updated_at`, key, value, now())
	return err
}

// ---------- connection previews ----------

func (s *Store) SetPreviewsEnabled(userID int64, on bool) error {
	_, err := s.DB.Exec(`UPDATE users SET previews_enabled=?, updated_at=? WHERE id=?`, on, now(), userID)
	return err
}

// SetPreview stores an (already encrypted) preview for a connection the user owns.
func (s *Store) SetPreview(userID, connID int64, sealed []byte, mime string) (int64, error) {
	t := now()
	res, err := s.DB.Exec(`INSERT INTO connection_previews(connection_id,user_id,image,mime,updated_at)
		SELECT id, user_id, ?, ?, ? FROM connections WHERE id=? AND user_id=?
		ON CONFLICT(connection_id) DO UPDATE SET image=excluded.image, mime=excluded.mime, updated_at=excluded.updated_at`,
		sealed, mime, t, connID, userID)
	if err := affected(res, err); err != nil {
		return 0, err
	}
	return t, nil
}

func (s *Store) Preview(userID, connID int64) (sealed []byte, mime string, at int64, err error) {
	err = s.DB.QueryRow(`SELECT image, mime, updated_at FROM connection_previews WHERE connection_id=? AND user_id=?`, connID, userID).Scan(&sealed, &mime, &at)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return
}

func (s *Store) DeletePreview(userID, connID int64) error {
	res, err := s.DB.Exec(`DELETE FROM connection_previews WHERE connection_id=? AND user_id=?`, connID, userID)
	return affected(res, err)
}

func (s *Store) DeleteUserPreviews(userID int64) error {
	_, err := s.DB.Exec(`DELETE FROM connection_previews WHERE user_id=?`, userID)
	return err
}

// PreviewTimes maps connection id to preview timestamp for a user's connections.
func (s *Store) PreviewTimes(userID int64) (map[int64]int64, error) {
	rows, err := s.DB.Query(`SELECT connection_id, updated_at FROM connection_previews WHERE user_id=?`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int64{}
	for rows.Next() {
		var id, at int64
		if err := rows.Scan(&id, &at); err != nil {
			return nil, err
		}
		out[id] = at
	}
	return out, rows.Err()
}

// ---------- known hosts ----------

type KnownHost struct {
	ID          int64  `json:"id"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	KeyType     string `json:"key_type"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"-"`
	CreatedAt   int64  `json:"created_at"`
}

func (s *Store) KnownHost(userID int64, host string, port int) (*KnownHost, error) {
	var k KnownHost
	err := s.DB.QueryRow(`SELECT id,host,port,key_type,fingerprint,public_key,created_at FROM known_hosts WHERE user_id=? AND host=? AND port=?`,
		userID, strings.ToLower(host), port).Scan(&k.ID, &k.Host, &k.Port, &k.KeyType, &k.Fingerprint, &k.PublicKey, &k.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &k, err
}

func (s *Store) TrustHost(userID int64, host string, port int, keyType, fingerprint, publicKey string) error {
	_, err := s.DB.Exec(`INSERT INTO known_hosts(user_id,host,port,key_type,fingerprint,public_key,created_at) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(user_id,host,port) DO UPDATE SET key_type=excluded.key_type, fingerprint=excluded.fingerprint, public_key=excluded.public_key, created_at=excluded.created_at`,
		userID, strings.ToLower(host), port, keyType, fingerprint, publicKey, now())
	return err
}

func (s *Store) ListKnownHosts(userID int64) ([]*KnownHost, error) {
	rows, err := s.DB.Query(`SELECT id,host,port,key_type,fingerprint,public_key,created_at FROM known_hosts WHERE user_id=? ORDER BY host,port`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*KnownHost{}
	for rows.Next() {
		var k KnownHost
		if err := rows.Scan(&k.ID, &k.Host, &k.Port, &k.KeyType, &k.Fingerprint, &k.PublicKey, &k.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &k)
	}
	return out, rows.Err()
}

func (s *Store) DeleteKnownHost(userID, id int64) error {
	res, err := s.DB.Exec(`DELETE FROM known_hosts WHERE id=? AND user_id=?`, id, userID)
	return affected(res, err)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
