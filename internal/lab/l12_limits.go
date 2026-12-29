package lab

import (
	"io"
	"net/http"
)

const maxImport = 64 << 10

func vulnImport(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body) // BUG: the client decides how much memory you use
	writeJSON(w, http.StatusOK, map[string]int{"bytes": len(b)})
}

func safeImport(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxImport)) // FIX: hard limit
	if err != nil {
		fail(w, http.StatusRequestEntityTooLarge, "body too large")
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"bytes": len(b)})
}
