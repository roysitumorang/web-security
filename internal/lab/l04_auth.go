package lab

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/http"
	"sync"
	"time"
)

const (
	pbkdf2Iterations = 600_000
	sessionCookie    = "session"
	maxFailures      = 5
	failureWindow    = 15 * time.Minute
)

type passwordHash struct{ salt, key []byte }

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b) // crypto/rand.Read never returns an error since Go 1.24
	return b
}

func deriveKey(password string, salt []byte) []byte {
	key, err := pbkdf2.Key(sha256.New, password, salt, pbkdf2Iterations, 32)
	if err != nil {
		panic(err) // only possible with invalid constants
	}
	return key
}

func hashPassword(password string) passwordHash {
	salt := randomBytes(16)
	return passwordHash{salt, deriveKey(password, salt)}
}

func (h passwordHash) matches(password string) bool {
	return subtle.ConstantTimeCompare(h.key, deriveKey(password, h.salt)) == 1
}

// Lab credentials: alice/alice-pass, bob/bob-pass, admin/(random).
var seedHashes = sync.OnceValue(func() []passwordHash {
	return []passwordHash{
		hashPassword("alice-pass"),
		hashPassword("bob-pass"),
		hashPassword(rand.Text()),
	}
})

var dummyHash = sync.OnceValue(func() passwordHash { return hashPassword(rand.Text()) })

func (l *Lab) vulnLogin(w http.ResponseWriter, r *http.Request) {
	name := r.PostFormValue("user")
	l.mu.Lock()
	u := l.users[name]
	l.mu.Unlock()
	if u == nil {
		fail(w, http.StatusUnauthorized, "no such user") // BUG: reveals which accounts exist
		return
	}
	if !u.hash.matches(r.PostFormValue("password")) {
		fail(w, http.StatusUnauthorized, "wrong password") // BUG: and unlimited guesses
		return
	}
	l.mu.Lock()
	l.counter++
	token := fmt.Sprint(l.counter) // BUG: predictable session ID
	l.sessions[token] = name
	l.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: token, Path: "/"}) // BUG: no flags
	writeJSON(w, http.StatusOK, map[string]string{"user": name})
}

func (l *Lab) safeLogin(w http.ResponseWriter, r *http.Request) {
	name := r.PostFormValue("user")
	if !l.reserveAttempt(name) {
		fail(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	l.mu.Lock()
	u := l.users[name]
	l.mu.Unlock()

	// FIX: do the same expensive work whether or not the user exists.
	h := dummyHash()
	if u != nil {
		h = u.hash
	}
	ok := h.matches(r.PostFormValue("password"))
	if u == nil || !ok {
		fail(w, http.StatusUnauthorized, "invalid credentials") // FIX: one message
		return
	}
	token := base64.RawURLEncoding.EncodeToString(randomBytes(32)) // FIX: 256 random bits
	l.mu.Lock()
	delete(l.failures, name)
	l.sessions[token] = name
	l.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: token, Path: "/", MaxAge: 8 * 3600,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
	writeJSON(w, http.StatusOK, map[string]string{"user": name})
}

// reserveAttempt counts the attempt BEFORE checking the password, so parallel
// requests cannot slip past the limit. A real service also needs per-IP limits
// and a bounded, shared store.
func (l *Lab) reserveAttempt(name string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	var recent []time.Time
	for _, t := range l.failures[name] {
		if l.now().Sub(t) < failureWindow {
			recent = append(recent, t)
		}
	}
	if len(recent) >= maxFailures {
		l.failures[name] = recent
		return false
	}
	l.failures[name] = append(recent, l.now())
	return true
}

type userHandler func(http.ResponseWriter, *http.Request, User)

// auth answers "who are you?". It does NOT answer "may you do this?".
func (l *Lab) auth(next userHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			fail(w, http.StatusUnauthorized, "login required")
			return
		}
		l.mu.Lock()
		name, ok := l.sessions[c.Value]
		var u User
		if ok {
			u = *l.users[name]
		}
		l.mu.Unlock()
		if !ok {
			fail(w, http.StatusUnauthorized, "login required")
			return
		}
		next(w, r, u)
	}
}
