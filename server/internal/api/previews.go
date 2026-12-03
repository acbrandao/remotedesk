package api

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Screen previews: a small image of each computer's screen, captured by the
// browser after connecting and shown on the connection card. A screen can
// show sensitive information, so previews are encrypted at rest, served only
// to their owner, never cached, and can be switched off per user.

const maxPreviewBytes = 300 * 1024

var (
	previewMu   sync.Mutex
	previewLast = map[int64]time.Time{} // connection id -> last accepted upload
)

func previewAAD(userID, connID int64) string { return fmt.Sprintf("u%d:preview:%d", userID, connID) }

// sniffImage accepts WebP, JPEG and PNG only, judged by content.
func sniffImage(b []byte) string {
	switch {
	case len(b) > 12 && bytes.Equal(b[:4], []byte("RIFF")) && bytes.Equal(b[8:12], []byte("WEBP")):
		return "image/webp"
	case len(b) > 3 && b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF:
		return "image/jpeg"
	case len(b) > 8 && bytes.Equal(b[:8], []byte("\x89PNG\r\n\x1a\n")):
		return "image/png"
	}
	return ""
}

func (s *Server) handlePutPreview(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	id := pathID(r)
	if !u.Previews {
		fail(w, http.StatusConflict, "previews_disabled", "Screen previews are turned off in your account settings.")
		return
	}
	if _, err := s.Store.Connection(u.ID, id); err != nil {
		fail(w, http.StatusNotFound, "not_found", "Connection not found.")
		return
	}
	previewMu.Lock()
	if time.Since(previewLast[id]) < 15*time.Second {
		previewMu.Unlock()
		fail(w, http.StatusTooManyRequests, "rate_limited", "Preview updated too recently.")
		return
	}
	previewLast[id] = time.Now()
	previewMu.Unlock()

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPreviewBytes))
	if err != nil {
		fail(w, http.StatusRequestEntityTooLarge, "too_large", "Preview image is too large.")
		return
	}
	mime := sniffImage(body)
	if mime == "" {
		fail(w, http.StatusUnsupportedMediaType, "bad_image", "Preview must be a WebP, JPEG or PNG image.")
		return
	}
	sealed, err := s.Sealer.SealBytes(body, previewAAD(u.ID, id))
	if err != nil {
		serverError(w, r, err)
		return
	}
	at, err := s.Store.SetPreview(u.ID, id, sealed, mime)
	if err != nil {
		fail(w, http.StatusNotFound, "not_found", "Connection not found.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"preview_at": at})
}

func (s *Server) handleGetPreview(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	id := pathID(r)
	sealed, mime, at, err := s.Store.Preview(u.ID, id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	img, err := s.Sealer.OpenBytes(sealed, previewAAD(u.ID, id))
	if err != nil {
		http.NotFound(w, r) // e.g. master key rotated; the next session re-captures it
		return
	}
	h := w.Header()
	h.Set("Content-Type", mime)
	h.Set("Cache-Control", "private, no-store")
	h.Set("Last-Modified", time.Unix(at, 0).UTC().Format(http.TimeFormat))
	h.Set("Content-Length", strconv.Itoa(len(img)))
	_, _ = w.Write(img)
}

func (s *Server) handleDeletePreview(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if err := s.Store.DeletePreview(u.ID, pathID(r)); err != nil {
		fail(w, http.StatusNotFound, "not_found", "No preview to remove.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handlePreviewSetting(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if err := s.Store.SetPreviewsEnabled(u.ID, in.Enabled); err != nil {
		serverError(w, r, err)
		return
	}
	if !in.Enabled {
		_ = s.Store.DeleteUserPreviews(u.ID)
	}
	s.Store.Audit(u.ID, "account.previews_"+map[bool]string{true: "enabled", false: "disabled"}[in.Enabled], 0, s.clientIP(r), "")
	fresh, _ := s.Store.UserByID(u.ID)
	writeJSON(w, http.StatusOK, map[string]any{"user": fresh})
}
