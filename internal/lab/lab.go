// Package lab contains a deliberately vulnerable web application and a fixed
// version of every handler. Routes under /vuln/ are broken on purpose.
//
// NEVER deploy this package or copy code from a function named vuln*.
package lab

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/roysitumorang/web-security/internal/toydb"
)

// User is the internal record. Role must never be set by a client.
type User struct {
	ID    int    `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
	Role  string `json:"role"`
	hash  passwordHash
}

// Order belongs to exactly one user.
type Order struct {
	ID      int    `json:"id"`
	OwnerID int    `json:"owner_id"`
	Item    string `json:"item"`
}

// Lab holds all state in memory; restart to reset it.
type Lab struct {
	db  *sql.DB
	dir string // holds public/ and secret.txt

	mu       sync.Mutex
	users    map[string]*User
	sessions map[string]string // token -> user name
	counter  int
	failures map[string][]time.Time
	uploads  map[string]upload
	seen     map[string]time.Time // webhook IDs already handled
	paid     map[string]int
	invoices map[int]*invoice

	vulnWallet, safeWallet *Wallet

	tokenKey, webhookKey []byte
	now                  func() time.Time
	allowIP              func(netip.Addr) bool // SSRF policy, replaceable in tests
}

// New builds a lab whose files live under dir.
func New(dir string) (*Lab, error) {
	if err := os.MkdirAll(filepath.Join(dir, "public"), 0o700); err != nil {
		return nil, err
	}
	for name, body := range map[string]string{
		"public/welcome.txt": "Welcome to the lab.\n",
		"secret.txt":         "LAB-SECRET: you should not be able to read this\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			return nil, err
		}
	}
	l := &Lab{
		dir: dir,
		db: toydb.Open(map[string][]toydb.Row{"products": {
			{"name": "coffee", "price": "25000", "released": "1"},
			{"name": "tea", "price": "15000", "released": "1"},
			{"name": "secret-blend", "price": "99000", "released": "0"},
		}}),
		users:      map[string]*User{},
		sessions:   map[string]string{},
		counter:    1000,
		failures:   map[string][]time.Time{},
		uploads:    map[string]upload{},
		seen:       map[string]time.Time{},
		paid:       map[string]int{},
		invoices:   newInvoices(),
		vulnWallet: NewWallet(100),
		safeWallet: NewWallet(100),
		tokenKey:   randomBytes(32),
		webhookKey: []byte("lab-webhook-key"), // fixed so you can sign requests by hand
		now:        time.Now,
		allowIP:    publicIP,
	}
	for i, h := range seedHashes() {
		name := []string{"alice", "bob", "admin"}[i]
		role := "user"
		if name == "admin" {
			role = "admin"
		}
		l.users[name] = &User{ID: i + 1, Name: name, Email: name + "@example.test", Role: role, hash: h}
	}
	return l, nil
}

var orders = map[int]Order{
	1: {1, 1, "alice's laptop"},
	2: {2, 2, "bob's medical book"},
}

// Handler returns every route in the lab.
func (l *Lab) Handler() http.Handler {
	m := http.NewServeMux()
	// Lesson 2: SQL injection
	m.HandleFunc("GET /vuln/search", l.vulnSearch)
	m.HandleFunc("GET /safe/search", l.safeSearch)
	// Lesson 3: XSS
	m.HandleFunc("GET /vuln/greet", vulnGreet)
	m.HandleFunc("GET /safe/greet", safeGreet)
	// Lesson 4: authentication
	m.HandleFunc("POST /vuln/login", l.vulnLogin)
	m.HandleFunc("POST /safe/login", l.safeLogin)
	// Lesson 5: access control
	m.HandleFunc("GET /vuln/orders/{id}", l.auth(vulnOrder))
	m.HandleFunc("GET /safe/orders/{id}", l.auth(safeOrder))
	m.HandleFunc("PATCH /vuln/profile", l.auth(l.vulnProfile))
	m.HandleFunc("PATCH /safe/profile", l.auth(l.safeProfile))
	// Lesson 6: CSRF and CORS
	m.HandleFunc("POST /vuln/email", l.auth(l.changeEmail))
	m.Handle("POST /safe/email", http.NewCrossOriginProtection().Handler(l.auth(l.changeEmail)))
	m.HandleFunc("GET /vuln/me", l.auth(vulnMe))
	m.HandleFunc("GET /safe/me", l.auth(safeMe))
	// Lesson 7: SSRF
	m.HandleFunc("GET /vuln/fetch", vulnFetch)
	m.HandleFunc("GET /safe/fetch", l.safeFetch)
	// Lesson 8: files
	m.HandleFunc("GET /vuln/files", l.vulnFile)
	m.HandleFunc("GET /safe/files", l.safeFile)
	m.HandleFunc("POST /vuln/upload", l.vulnUpload)
	m.HandleFunc("POST /safe/upload", l.safeUpload)
	m.HandleFunc("GET /uploads/{id}", l.serveUpload)
	// Lesson 9: command and template injection
	m.HandleFunc("GET /vuln/lookup", vulnLookup)
	m.HandleFunc("GET /safe/lookup", safeLookup)
	m.HandleFunc("GET /vuln/receipt", vulnReceipt)
	m.HandleFunc("GET /safe/receipt", safeReceipt)
	// Lesson 10: business logic and races
	m.HandleFunc("POST /vuln/withdraw", l.vulnWithdraw)
	m.HandleFunc("POST /safe/withdraw", l.safeWithdraw)
	// Lesson 11: tokens and webhooks
	m.HandleFunc("GET /token", l.auth(l.issueToken))
	m.HandleFunc("GET /vuln/whoami", l.whoami(l.vulnVerify))
	m.HandleFunc("GET /safe/whoami", l.whoami(l.safeVerify))
	m.HandleFunc("POST /vuln/webhook", l.vulnWebhook)
	m.HandleFunc("POST /safe/webhook", l.safeWebhook)
	// Lesson 12: resource exhaustion
	m.HandleFunc("POST /vuln/import", vulnImport)
	m.HandleFunc("POST /safe/import", safeImport)
	// Lesson 14: capstone, no hints here
	m.HandleFunc("GET /challenge/invoices/{id}", l.auth(l.invoice))
	m.HandleFunc("GET /challenge/invoices/{id}/print", l.auth(l.invoicePrint))
	m.HandleFunc("POST /challenge/invoices/{id}/coupon", l.auth(l.invoiceCoupon))
	m.HandleFunc("GET /challenge/continue", challengeContinue)
	return m
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
