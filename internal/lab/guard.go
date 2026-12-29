package lab

import (
	"net"
	"net/http"
)

// Guard protects YOU while the lab is running. Without it, any website open in
// your browser could send requests to 127.0.0.1 and trigger the vulnerable
// routes, including command injection. It is not part of the exercises.
//
// Two lesson 6 routes accept cross-site requests so that CSRF and CORS can be
// practised in a real browser.
func Guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host != "127.0.0.1" && host != "localhost" { // stops DNS rebinding
			fail(w, http.StatusForbidden, "lab guard: unexpected Host")
			return
		}
		lesson6 := r.URL.Path == "/vuln/email" || r.URL.Path == "/vuln/me" ||
			r.URL.Path == "/safe/email" || r.URL.Path == "/safe/me"
		site := r.Header.Get("Sec-Fetch-Site")
		foreign := site != "" && site != "same-origin" && site != "none"
		if o := r.Header.Get("Origin"); o != "" && o != "http://"+r.Host {
			foreign = true
		}
		if foreign && !lesson6 {
			fail(w, http.StatusForbidden, "lab guard: cross-site request blocked")
			return
		}
		next.ServeHTTP(w, r)
	})
}
