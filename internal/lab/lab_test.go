package lab

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// Every lesson has a test proving that the bug is real on /vuln/ and gone on
// /safe/. Copy this habit: a security fix without a test tends to come back.

type client struct {
	t   *testing.T
	l   *Lab
	h   http.Handler
	jar string
}

func newClient(t *testing.T) *client {
	t.Helper()
	l, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return &client{t: t, l: l, h: l.Handler()}
}

func (c *client) do(method, target, body string, hdr ...string) *httptest.ResponseRecorder {
	c.t.Helper()
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if method == "POST" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if c.jar != "" {
		r.Header.Set("Cookie", sessionCookie+"="+c.jar)
	}
	for i := 0; i < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	return w
}

func (c *client) login(user string) {
	c.t.Helper()
	w := c.do("POST", "/safe/login", "user="+user+"&password="+user+"-pass")
	if w.Code != 200 {
		c.t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	c.jar = w.Result().Cookies()[0].Value
}

func want(t *testing.T, w *httptest.ResponseRecorder, code int, contains string) {
	t.Helper()
	if w.Code != code || !strings.Contains(w.Body.String(), contains) {
		t.Fatalf("got %d %q, want %d containing %q", w.Code, w.Body, code, contains)
	}
}

func wantAbsent(t *testing.T, w *httptest.ResponseRecorder, s string) {
	t.Helper()
	if strings.Contains(w.Body.String(), s) {
		t.Fatalf("response must not contain %q: %s", s, w.Body)
	}
}

func TestSQLInjection(t *testing.T) {
	c := newClient(t)
	q := url.QueryEscape("' OR '1'='1")
	want(t, c.do("GET", "/vuln/search?q=coffee", ""), 200, "coffee")
	want(t, c.do("GET", "/vuln/search?q="+q, ""), 200, "secret-blend")
	want(t, c.do("GET", "/vuln/search?q='", ""), 500, "syntax error")
	want(t, c.do("GET", "/safe/search?q=coffee", ""), 200, "coffee")
	w := c.do("GET", "/safe/search?q="+q, "")
	want(t, w, 200, "[]")
}

func TestXSS(t *testing.T) {
	c := newClient(t)
	q := url.QueryEscape("<script>alert(1)</script>")
	want(t, c.do("GET", "/vuln/greet?name="+q, ""), 200, "<script>")
	w := c.do("GET", "/safe/greet?name="+q, "")
	want(t, w, 200, "&lt;script&gt;")
	wantAbsent(t, w, "<script>")
}

func TestLogin(t *testing.T) {
	c := newClient(t)
	want(t, c.do("POST", "/vuln/login", "user=nobody&password=x"), 401, "no such user")
	want(t, c.do("POST", "/vuln/login", "user=alice&password=x"), 401, "wrong password")
	first := c.do("POST", "/vuln/login", "user=alice&password=alice-pass").Result().Cookies()[0].Value
	second := c.do("POST", "/vuln/login", "user=bob&password=bob-pass").Result().Cookies()[0].Value
	if first != "1001" || second != "1002" {
		t.Fatalf("expected predictable IDs, got %s %s", first, second)
	}

	want(t, c.do("POST", "/safe/login", "user=nobody&password=x"), 401, "invalid credentials")
	want(t, c.do("POST", "/safe/login", "user=alice&password=x"), 401, "invalid credentials")
	ck := c.do("POST", "/safe/login", "user=alice&password=alice-pass").Result().Cookies()[0]
	if !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteLaxMode || len(ck.Value) < 43 {
		t.Fatalf("weak cookie: %+v", ck)
	}
}

func TestLoginLimitHoldsInParallel(t *testing.T) {
	c := newClient(t)
	var wg sync.WaitGroup
	codes := make(chan int, 12)
	for range 12 {
		wg.Go(func() { codes <- c.do("POST", "/safe/login", "user=alice&password=x").Code })
	}
	wg.Wait()
	close(codes)
	checked := 0
	for code := range codes {
		if code == 401 {
			checked++
		}
	}
	if checked != maxFailures {
		t.Fatalf("%d guesses were checked, want %d", checked, maxFailures)
	}
	c.l.now = func() time.Time { return time.Now().Add(failureWindow + time.Second) }
	c.login("alice")
}

func TestObjectAccess(t *testing.T) {
	c := newClient(t)
	want(t, c.do("GET", "/safe/orders/1", ""), 401, "login required")
	c.login("alice")
	want(t, c.do("GET", "/vuln/orders/2", ""), 200, "bob's")
	want(t, c.do("GET", "/safe/orders/1", ""), 200, "alice's")
	want(t, c.do("GET", "/safe/orders/2", ""), 404, "not found")
	want(t, c.do("GET", "/safe/orders/999", ""), 404, "not found")
}

func TestMassAssignment(t *testing.T) {
	c := newClient(t)
	c.login("alice")
	body := `{"email":"a@example.test","role":"admin"}`
	want(t, c.do("PATCH", "/safe/profile", body), 400, "bad request")
	want(t, c.do("PATCH", "/safe/profile", `{"email":"new@example.test"}`), 200, `"role":"user"`)
	want(t, c.do("PATCH", "/vuln/profile", body), 200, `"role":"admin"`)
}

func TestCSRFAndCORS(t *testing.T) {
	c := newClient(t)
	c.login("alice")
	evil := []string{"Sec-Fetch-Site", "cross-site", "Origin", "https://evil.example"}
	want(t, c.do("POST", "/vuln/email", "email=evil@example.test", evil...), 200, "evil@")
	if w := c.do("POST", "/safe/email", "email=evil@example.test", evil...); w.Code != 403 {
		t.Fatalf("CSRF not blocked: %d", w.Code)
	}
	want(t, c.do("POST", "/safe/email", "email=ok@example.test", "Sec-Fetch-Site", "same-origin"), 200, "ok@")

	const h = "Access-Control-Allow-Origin"
	if got := c.do("GET", "/vuln/me", "", evil...).Header().Get(h); got != "https://evil.example" {
		t.Fatalf("got %q", got)
	}
	if got := c.do("GET", "/safe/me", "", evil...).Header().Get(h); got != "" {
		t.Fatalf("got %q", got)
	}
	if got := c.do("GET", "/safe/me", "", "Origin", "https://app.example.test").Header().Get(h); got == "" {
		t.Fatal("trusted origin rejected")
	}
}

func TestSSRF(t *testing.T) {
	c := newClient(t)
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "INTERNAL-ONLY")
	}))
	defer internal.Close()
	q := url.QueryEscape(internal.URL)
	want(t, c.do("GET", "/vuln/fetch?url="+q, ""), 200, "INTERNAL-ONLY")
	want(t, c.do("GET", "/safe/fetch?url="+q, ""), 502, "could not fetch")
	want(t, c.do("GET", "/safe/fetch?url="+url.QueryEscape("file:///etc/hostname"), ""), 400, "invalid URL")

	// The policy must also apply to redirect targets: allow only the first hop.
	hops := 0
	redirect := httptest.NewServer(http.RedirectHandler(internal.URL, http.StatusFound))
	defer redirect.Close()
	c.l.allowIP = func(netip.Addr) bool { hops++; return hops == 1 }
	want(t, c.do("GET", "/safe/fetch?url="+url.QueryEscape(redirect.URL), ""), 502, "could not fetch")
	if hops != 2 {
		t.Fatalf("policy ran %d times, want 2", hops)
	}
	c.l.allowIP = func(netip.Addr) bool { return true }
	want(t, c.do("GET", "/safe/fetch?url="+q, ""), 200, "INTERNAL-ONLY")
}

func TestPublicIP(t *testing.T) {
	for ip, ok := range map[string]bool{
		"8.8.8.8": true, "2606:4700:4700::1111": true,
		"127.0.0.1": false, "::1": false, "10.0.0.1": false, "192.168.1.1": false,
		"172.16.0.1": false, "169.254.169.254": false, "100.64.0.1": false, "0.0.0.0": false,
		"::ffff:127.0.0.1": false, "fd00::1": false, "fe80::1": false, "64:ff9b::7f00:1": false,
	} {
		if publicIP(netip.MustParseAddr(ip)) != ok {
			t.Errorf("publicIP(%s) != %v", ip, ok)
		}
	}
}

func TestPathTraversal(t *testing.T) {
	c := newClient(t)
	want(t, c.do("GET", "/vuln/files?name=../secret.txt", ""), 200, "LAB-SECRET")
	want(t, c.do("GET", "/safe/files?name=welcome.txt", ""), 200, "Welcome")
	for _, n := range []string{"../secret.txt", "/etc/hostname", ".", ""} {
		want(t, c.do("GET", "/safe/files?name="+url.QueryEscape(n), ""), 404, "not found")
	}
}

func (c *client) upload(path, contentType, body string) *httptest.ResponseRecorder {
	var b bytes.Buffer
	m := multipart.NewWriter(&b)
	p, _ := m.CreatePart(textproto.MIMEHeader{
		"Content-Disposition": {`form-data; name="file"; filename="avatar.png"`},
		"Content-Type":        {contentType},
	})
	fmt.Fprint(p, body)
	m.Close()
	return c.do("POST", path, b.String(), "Content-Type", m.FormDataContentType())
}

func TestUpload(t *testing.T) {
	c := newClient(t)
	const page = "<html><script>alert(1)</script></html>"
	w := c.upload("/vuln/upload", "text/html", page)
	want(t, w, 201, "/uploads/")
	link := strings.Split(w.Body.String(), `"`)[3]
	if ct := c.do("GET", link, "").Header().Get("Content-Type"); ct != "text/html" {
		t.Fatalf("got %q", ct)
	}
	want(t, c.upload("/safe/upload", "image/png", page), 415, "only PNG")
	want(t, c.upload("/safe/upload", "text/html", "\x89PNG\r\n\x1a\nrest"), 201, "/uploads/")
	want(t, c.upload("/safe/upload", "image/png", strings.Repeat("a", 3<<20)), 400, "max 2 MiB")
}

func TestCommandAndTemplateInjection(t *testing.T) {
	c := newClient(t)
	q := url.QueryEscape("example.com; echo INJECTED")
	want(t, c.do("GET", "/vuln/lookup?host="+q, ""), 200, "\nINJECTED")
	want(t, c.do("GET", "/safe/lookup?host="+q, ""), 400, "invalid host")
	want(t, c.do("GET", "/safe/lookup?host=-n", ""), 400, "invalid host")
	want(t, c.do("GET", "/safe/lookup?host=example.com", ""), 200, "lookup example.com")

	q = url.QueryEscape("{{.APIKey}}")
	want(t, c.do("GET", "/vuln/receipt?name="+q, ""), 200, "LAB-API-KEY")
	want(t, c.do("GET", "/safe/receipt?name="+q, ""), 200, "{{.APIKey}}")
}

func TestWithdrawRace(t *testing.T) {
	v, s := NewWallet(100), NewWallet(100)
	var wg sync.WaitGroup
	for i := range 10 {
		wg.Go(func() { _ = v.VulnWithdraw(100) })
		wg.Go(func() { _ = s.SafeWithdraw(fmt.Sprint(i), 100) })
	}
	wg.Wait()
	if v.Balance() >= 0 {
		t.Fatalf("race not reproduced: %d", v.Balance())
	}
	if s.Balance() != 0 {
		t.Fatalf("safe balance = %d, want 0", s.Balance())
	}
}

func TestWithdrawRules(t *testing.T) {
	v, s := NewWallet(100), NewWallet(100)
	if _ = v.VulnWithdraw(-50); v.Balance() != 150 {
		t.Fatal("negative withdrawal should create money in the vulnerable version")
	}
	if s.SafeWithdraw("a", -50) != errAmount || s.SafeWithdraw("a", 40) != nil || s.SafeWithdraw("a", 40) != nil {
		t.Fatal("unexpected result")
	}
	if s.SafeWithdraw("a", 10) != errKeyUsed || s.SafeWithdraw("b", 61) != errFunds || s.Balance() != 60 {
		t.Fatalf("balance %d, want 60", s.Balance())
	}
}

func TestTokens(t *testing.T) {
	c := newClient(t)
	exp := time.Now().Add(time.Hour).Unix()
	unsigned := b64([]byte(`{"alg":"none"}`)) + "." + b64(fmt.Appendf(nil, `{"sub":"admin","exp":%d}`, exp)) + "."
	expired := signToken(c.l.tokenKey, claims{"alice", 1})
	good := signToken(c.l.tokenKey, claims{"alice", exp})
	who := func(kind, tok string) *httptest.ResponseRecorder {
		return c.do("GET", "/"+kind+"/whoami", "", "Authorization", "Bearer "+tok)
	}
	want(t, who("vuln", unsigned), 200, "admin")
	want(t, who("vuln", expired), 200, "alice")
	want(t, who("safe", good), 200, "alice")
	for _, bad := range []string{unsigned, expired, good + "A", "", "a.b.c"} {
		want(t, who("safe", bad), 401, "invalid token")
	}
}

func TestWebhook(t *testing.T) {
	c := newClient(t)
	const body = `{"id":"p1","user":"alice","amount":100}`
	c.do("POST", "/vuln/webhook", body)
	want(t, c.do("POST", "/vuln/webhook", body), 200, "200") // forged and replayed

	c = newClient(t)
	send := func(ts int64, body, signed string) *httptest.ResponseRecorder {
		s := fmt.Sprint(ts)
		sig := hex.EncodeToString(mac(c.l.webhookKey, s+"."+signed))
		return c.do("POST", "/safe/webhook", body, "X-Timestamp", s, "X-Signature", sig)
	}
	now := time.Now().Unix()
	want(t, c.do("POST", "/safe/webhook", body), 401, "bad signature")
	want(t, send(now, strings.Replace(body, "100", "999", 1), body), 401, "bad signature")
	want(t, send(now-3600, body, body), 401, "stale")
	want(t, send(now, body, body), 200, `:100}`)
	want(t, send(now, body, body), 200, `:100}`) // replay is harmless
}

func TestBodyLimit(t *testing.T) {
	c := newClient(t)
	big := strings.Repeat("a", maxImport+1)
	want(t, c.do("POST", "/vuln/import", big), 200, fmt.Sprint(len(big)))
	want(t, c.do("POST", "/safe/import", big), 413, "too large")
	want(t, c.do("POST", "/safe/import", big[1:]), 200, fmt.Sprint(maxImport))
}

func TestGuard(t *testing.T) {
	c := newClient(t)
	c.h = Guard(c.h)
	const u = "http://127.0.0.1:8080"
	want(t, c.do("GET", u+"/safe/receipt?name=x", ""), 200, "Receipt")
	want(t, c.do("GET", u+"/vuln/lookup?host=x", "", "Sec-Fetch-Site", "cross-site"), 403, "lab guard")
	want(t, c.do("GET", u+"/vuln/lookup?host=x", "", "Origin", "https://evil.example"), 403, "lab guard")
	want(t, c.do("GET", "http://evil.example/vuln/lookup?host=x", ""), 403, "lab guard")
	want(t, c.do("GET", u+"/vuln/me", "", "Sec-Fetch-Site", "cross-site"), 401, "login")
}

// Lesson 13. Run: go test ./internal/lab -fuzz FuzzSafeVerify -fuzztime 30s
func FuzzSafeVerify(f *testing.F) {
	key := []byte("fuzz-key")
	l := &Lab{tokenKey: key, now: func() time.Time { return time.Unix(1000, 0) }}
	valid := signToken(key, claims{"alice", 2000})
	for _, s := range []string{valid, "", "..", "a.b.c", valid[:len(valid)-1]} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, tok string) {
		c, err := l.safeVerify(tok)
		if err == nil && (c.Sub != "alice" || c.Exp != 2000) {
			t.Fatalf("accepted forged claims %+v from %q", c, tok)
		}
	})
}
