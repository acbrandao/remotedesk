package api

import (
	"bytes"
	"compress/gzip"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"

	"remotedesk/internal/webui"
)

type asset struct {
	raw, gz []byte
	ctype   string
}

// newStaticHandler serves the embedded single-page app. Assets are loaded
// and gzip-compressed once at startup; hashed files under /assets are
// cached immutably, while index.html is always revalidated.
func newStaticHandler() http.Handler {
	assets := map[string]*asset{}
	dist, err := fs.Sub(webui.Dist, "dist")
	if err == nil {
		_ = fs.WalkDir(dist, ".", func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			raw, err := fs.ReadFile(dist, p)
			if err != nil {
				return nil
			}
			a := &asset{raw: raw, ctype: mime.TypeByExtension(path.Ext(p))}
			if a.ctype == "" {
				a.ctype = "application/octet-stream"
			}
			switch path.Ext(p) {
			case ".js", ".css", ".html", ".svg", ".json", ".map":
				var buf bytes.Buffer
				zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
				_, _ = zw.Write(raw)
				_ = zw.Close()
				if buf.Len() < len(raw) {
					a.gz = buf.Bytes()
				}
			}
			assets["/"+p] = a
			return nil
		})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		p := path.Clean(r.URL.Path)
		a := assets[p]
		if a == nil {
			// Unknown paths without a file extension are client-side routes.
			if path.Ext(p) != "" {
				http.NotFound(w, r)
				return
			}
			p, a = "/index.html", assets["/index.html"]
			if a == nil {
				http.Error(w, "frontend not built", http.StatusServiceUnavailable)
				return
			}
		}
		h := w.Header()
		h.Set("Content-Type", a.ctype)
		if strings.HasPrefix(p, "/assets/") {
			h.Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			h.Set("Cache-Control", "no-cache")
		}
		body := a.raw
		if a.gz != nil && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			h.Set("Content-Encoding", "gzip")
			h.Set("Vary", "Accept-Encoding")
			body = a.gz
		}
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(body)
	})
}
