package api

import (
	"testing"

	"remotedesk/internal/config"
	"remotedesk/internal/store"
)

func TestWebSlugFromHost(t *testing.T) {
	s := &Server{Cfg: &config.Config{WebDomain: "web.example.com"}}
	for host, want := range map[string]string{
		"abc.web.example.com": "abc", "ABC.WEB.EXAMPLE.COM:8080": "abc",
		"web.example.com": "", "a.b.web.example.com": "", "rdp.example.com": "", "evilweb.example.com": "",
	} {
		got, ok := s.webSlugFromHost(host)
		if (want == "") == ok || got != want {
			t.Errorf("%s: got %q %v, want %q", host, got, ok, want)
		}
	}
}

func TestRewriteLocation(t *testing.T) {
	c := &store.Connection{Hostname: "192.168.1.1", Port: 443}
	cases := map[string]string{
		"https://192.168.1.1/login?x=1":     "https://abc.web.example.com/login?x=1",
		"https://192.168.1.1:443/a":         "https://abc.web.example.com/a",
		"/relative":                         "/relative",
		"http://192.168.1.1/a":              "http://192.168.1.1/a", // different scheme: left alone
		"https://192.168.1.1:8443/a":        "https://192.168.1.1:8443/a",
		"https://accounts.example.org/auth": "https://accounts.example.org/auth",
	}
	for in, want := range cases {
		if got := rewriteLocation(in, "https", c, "https://abc.web.example.com"); got != want {
			t.Errorf("%s -> %s, want %s", in, got, want)
		}
	}
}

func TestRewriteSetCookie(t *testing.T) {
	type tc struct {
		in, want string
		https    bool
		keep     bool
	}
	for _, c := range []tc{
		{"sid=1; Domain=192.168.1.1; Path=/; Secure; HttpOnly; SameSite=None", "sid=1; Path=/; Secure; HttpOnly; SameSite=None", true, true},
		{"sid=1; Domain=192.168.1.1; Path=/; Secure; HttpOnly; SameSite=None", "sid=1; Path=/; HttpOnly; SameSite=Lax", false, true},
		{"rd_session=planted; Path=/", "", true, false},
		{"__Host-rdw=planted; Path=/; Secure", "", true, false},
		{"rdw=x", "", false, false},
	} {
		got, ok := rewriteSetCookie(c.in, c.https)
		if ok != c.keep || got != c.want {
			t.Errorf("%q (https=%v): got %q %v, want %q %v", c.in, c.https, got, ok, c.want, c.keep)
		}
	}
}
