package store

import (
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

// A database created by the previous version (protocol CHECK without 'web',
// no web_slug column) must upgrade with every row and reference intact.
func TestMigrateAddsWebKeepsData(t *testing.T) {
	dir := t.TempDir()
	old, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "remotedesk.db")+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE COLLATE NOCASE, username TEXT NOT NULL UNIQUE COLLATE NOCASE,
		  password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user', is_active INTEGER NOT NULL DEFAULT 1, max_sessions INTEGER,
		  mfa_enabled INTEGER NOT NULL DEFAULT 0, mfa_secret TEXT NOT NULL DEFAULT '', failed_logins INTEGER NOT NULL DEFAULT 0,
		  locked_until INTEGER NOT NULL DEFAULT 0, last_login_at INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`,
		`CREATE TABLE connections (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		  name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', protocol TEXT NOT NULL CHECK (protocol IN ('ssh','rdp','vnc')),
		  hostname TEXT NOT NULL, port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535), username TEXT NOT NULL DEFAULT '',
		  encrypted_credentials TEXT NOT NULL DEFAULT '', encrypted_private_key TEXT NOT NULL DEFAULT '', protocol_options TEXT NOT NULL DEFAULT '{}',
		  is_favorite INTEGER NOT NULL DEFAULT 0, last_connected_at INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`,
		`CREATE INDEX idx_connections_user ON connections(user_id, name)`,
		`CREATE TABLE sessions (id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		  connection_id INTEGER REFERENCES connections(id) ON DELETE SET NULL, connection_name TEXT NOT NULL DEFAULT '', protocol TEXT NOT NULL DEFAULT '',
		  gateway_session_id TEXT NOT NULL DEFAULT '', status TEXT NOT NULL, started_at INTEGER NOT NULL, ended_at INTEGER NOT NULL DEFAULT 0,
		  last_activity_at INTEGER NOT NULL, disconnect_reason TEXT NOT NULL DEFAULT '', source_ip TEXT NOT NULL DEFAULT '', init_ms INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE connection_previews (connection_id INTEGER PRIMARY KEY REFERENCES connections(id) ON DELETE CASCADE,
		  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, image BLOB NOT NULL, mime TEXT NOT NULL, updated_at INTEGER NOT NULL)`,
		`INSERT INTO users(id,email,username,password_hash,created_at,updated_at) VALUES(1,'a@x','a','h',1,1)`,
		`INSERT INTO connections(id,user_id,name,protocol,hostname,port,encrypted_credentials,created_at,updated_at) VALUES(7,1,'Box','ssh','10.0.0.5',22,'v1:secret',1,1)`,
		`INSERT INTO connections(id,user_id,name,protocol,hostname,port,created_at,updated_at) VALUES(9,1,'PC','rdp','10.0.0.6',3389,1,1)`,
		`INSERT INTO sessions(id,user_id,connection_id,status,started_at,ended_at,last_activity_at) VALUES('s1',1,7,'ended',1,2,1)`,
		`INSERT INTO connection_previews(connection_id,user_id,image,mime,updated_at) VALUES(7,1,x'0102','image/webp',5)`,
	} {
		if _, err := old.Exec(q); err != nil {
			t.Fatalf("%v: %s", err, q)
		}
	}
	old.Close()

	st, err := Open(dir)
	if err != nil {
		t.Fatalf("open/migrate: %v", err)
	}
	defer st.DB.Close()

	var n int
	st.DB.QueryRow(`SELECT COUNT(*) FROM connections`).Scan(&n)
	if n != 2 {
		t.Fatalf("connections after migration = %d, want 2", n)
	}
	c, err := st.Connection(1, 7)
	if err != nil || c.Name != "Box" || c.EncCredentials != "v1:secret" || c.WebSlug != "" {
		t.Fatalf("connection 7 changed: %+v %v", c, err)
	}
	st.DB.QueryRow(`SELECT COUNT(*) FROM connection_previews WHERE connection_id=7`).Scan(&n)
	if n != 1 {
		t.Fatal("preview was lost by the table rebuild")
	}
	var cid sql.NullInt64
	st.DB.QueryRow(`SELECT connection_id FROM sessions WHERE id='s1'`).Scan(&cid)
	if !cid.Valid || cid.Int64 != 7 {
		t.Fatalf("session history lost its connection reference: %+v", cid)
	}
	// New type is accepted, slugs are unique, and foreign keys still cascade.
	w := &Connection{UserID: 1, Name: "NAS", Protocol: "web", Hostname: "10.0.0.8", Port: 443, Options: "{}", WebSlug: "abc"}
	if err := st.CreateConnection(w); err != nil {
		t.Fatalf("web connection rejected: %v", err)
	}
	if got, err := st.ConnectionBySlug("abc"); err != nil || got.ID != w.ID {
		t.Fatalf("lookup by slug: %v", err)
	}
	if err := st.CreateConnection(&Connection{UserID: 1, Name: "dup", Protocol: "web", Hostname: "h", Port: 443, Options: "{}", WebSlug: "abc"}); err == nil {
		t.Fatal("duplicate slug accepted")
	}
	if err := st.DeleteConnection(1, 7); err != nil {
		t.Fatal(err)
	}
	st.DB.QueryRow(`SELECT COUNT(*) FROM connection_previews WHERE connection_id=7`).Scan(&n)
	if n != 0 {
		t.Fatal("foreign key cascade no longer works after migration")
	}
	// Re-opening is a no-op.
	st.DB.Close()
	if st2, err := Open(dir); err != nil {
		t.Fatalf("second open: %v", err)
	} else {
		st2.DB.Close()
	}
}
