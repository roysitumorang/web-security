package lab

import "net/http"

// changeEmail is the same code on both routes. The fix is the middleware
// http.CrossOriginProtection wrapped around /safe/email.
func (l *Lab) changeEmail(w http.ResponseWriter, r *http.Request, u User) {
	email := r.PostFormValue("email")
	if email == "" {
		fail(w, http.StatusBadRequest, "email required")
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.users[u.Name].Email = email
	writeJSON(w, http.StatusOK, l.users[u.Name])
}

func vulnMe(w http.ResponseWriter, r *http.Request, u User) {
	// BUG: every website on the internet may read this user's data.
	w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
	w.Header().Set("Access-Control-Allow-Credentials", "true")
	writeJSON(w, http.StatusOK, u)
}

var allowedOrigins = map[string]bool{"https://app.example.test": true}

func safeMe(w http.ResponseWriter, r *http.Request, u User) {
	w.Header().Add("Vary", "Origin")
	if o := r.Header.Get("Origin"); allowedOrigins[o] { // FIX: exact-match allowlist
		w.Header().Set("Access-Control-Allow-Origin", o)
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}
	writeJSON(w, http.StatusOK, u)
}
