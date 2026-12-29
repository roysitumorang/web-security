package lab

import (
	"io"
	"net/http"
	"os"
	"path/filepath"

	"crypto/rand"
)

func (l *Lab) vulnFile(w http.ResponseWriter, r *http.Request) {
	// BUG: Join cleans the path, it does not confine it. "../" still climbs out.
	b, err := os.ReadFile(filepath.Join(l.dir, "public", r.FormValue("name")))
	if err != nil {
		fail(w, http.StatusNotFound, err.Error()) // BUG: leaks the server path
		return
	}
	_, _ = w.Write(b)
}

func (l *Lab) safeFile(w http.ResponseWriter, r *http.Request) {
	root, err := os.OpenRoot(filepath.Join(l.dir, "public")) // FIX: cannot escape, even by symlink
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal error")
		return
	}
	defer root.Close()
	f, err := root.Open(r.FormValue("name"))
	if err != nil {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.Copy(w, f)
}

type upload struct {
	contentType string
	body        []byte
}

func (l *Lab) vulnUpload(w http.ResponseWriter, r *http.Request) {
	f, h, err := r.FormFile("file") // BUG: no size limit
	if err != nil {
		fail(w, http.StatusBadRequest, "file required")
		return
	}
	defer f.Close()
	b, _ := io.ReadAll(f)
	// BUG: the client chooses the type, so an "avatar" can be an HTML page.
	l.storeUpload(w, upload{h.Header.Get("Content-Type"), b})
}

func (l *Lab) safeUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20) // FIX: 2 MiB limit
	f, _, err := r.FormFile("file")
	if err != nil {
		fail(w, http.StatusBadRequest, "file required (max 2 MiB)")
		return
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		fail(w, http.StatusBadRequest, "could not read file")
		return
	}
	// FIX: decide from the bytes. Stronger still: decode and re-encode the image.
	ct := http.DetectContentType(b)
	if ct != "image/png" && ct != "image/jpeg" {
		fail(w, http.StatusUnsupportedMediaType, "only PNG and JPEG")
		return
	}
	l.storeUpload(w, upload{ct, b})
}

func (l *Lab) storeUpload(w http.ResponseWriter, u upload) {
	id := rand.Text()
	l.mu.Lock()
	l.uploads[id] = u
	l.mu.Unlock()
	writeJSON(w, http.StatusCreated, map[string]string{"url": "/uploads/" + id})
}

func (l *Lab) serveUpload(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	u, ok := l.uploads[r.PathValue("id")]
	l.mu.Unlock()
	if !ok {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	w.Header().Set("Content-Type", u.contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(u.body)
}
