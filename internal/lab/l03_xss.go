package lab

import (
	"fmt"
	"html/template"
	"net/http"
)

func vulnGreet(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, "<h1>Hello, %s</h1>", r.FormValue("name")) // BUG: raw input in HTML
}

var greetPage = template.Must(template.New("greet").Parse(`<h1>Hello, {{.}}</h1>`))

func safeGreet(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// Defence in depth: even if escaping is missed somewhere, no script may run.
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'none'; object-src 'none'; base-uri 'none'")
	_ = greetPage.Execute(w, r.FormValue("name")) // FIX: html/template escapes by context
}
