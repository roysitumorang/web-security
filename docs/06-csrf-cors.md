# 6. CSRF and CORS

Code: [`l06_browser.go`](../internal/lab/l06_browser.go) · Test: `TestCSRFAndCORS`

## Idea

Browsers attach cookies automatically. So another website can make a logged-in user's browser **send** a request to you (CSRF). By default it cannot **read** your answer, unless your CORS headers allow it.

## Attack: CSRF

We imitate what a browser sends when `evil.example` submits a hidden form:

```sh
curl -s -c /tmp/alice.txt -d "user=alice&password=alice-pass" localhost:8080/safe/login
curl -b /tmp/alice.txt -H "Sec-Fetch-Site: cross-site" -H "Origin: https://evil.example" -d "email=evil@example.test" localhost:8080/vuln/email
curl -b /tmp/alice.txt -H "Sec-Fetch-Site: cross-site" -H "Origin: https://evil.example" -d "email=evil@example.test" localhost:8080/safe/email
```

Changing the email is often enough to take an account over through password reset.

## Fix

Go 1.25 added [`http.CrossOriginProtection`](https://pkg.go.dev/net/http#CrossOriginProtection). It rejects unsafe cross-origin browser requests using `Sec-Fetch-Site` and `Origin`:

```go
handler := http.NewCrossOriginProtection().Handler(mux)
```

Also set `SameSite=Lax` or `Strict` on session cookies, and never change state on `GET`, because both protections let normal navigation through.

APIs that use only an `Authorization` header are not open to classic CSRF, since browsers do not add that header by themselves.

## Attack: CORS

```sh
curl -si -b /tmp/alice.txt -H "Origin: https://evil.example" localhost:8080/vuln/me | grep -i access-control
```

The server repeats any origin and allows credentials, so any website can read the user's data wherever the cookie is sent.

**Fix:** compare against an exact allowlist. Avoid `strings.HasSuffix(origin, "example.com")`, because `evilexample.com` passes. Send `Vary: Origin`.

CORS is **not** access control. `curl` ignores it.

## In code review

Search for `Access-Control-Allow-Origin` set from the request, wildcard settings, and `GET` handlers that write.

## Exercise

Why does `safeMe` still return the full JSON to a request from `evil.example`? Is that a bug?

Next: [SSRF](07-ssrf.md)
