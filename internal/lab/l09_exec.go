package lab

import (
	"net/http"
	"os/exec"
	"regexp"
	"text/template"
)

func vulnLookup(w http.ResponseWriter, r *http.Request) {
	// BUG: a shell parses the input. (echo stands in for a tool such as dig.)
	out, _ := exec.CommandContext(r.Context(), "sh", "-c", "echo lookup "+r.FormValue("host")).CombinedOutput()
	_, _ = w.Write(out)
}

// Starts with a letter or digit, so it can never be read as a "-flag".
var hostname = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$`)

func safeLookup(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	if !hostname.MatchString(host) {
		fail(w, http.StatusBadRequest, "invalid host")
		return
	}
	// FIX: no shell; the input is exactly one argument.
	out, err := exec.CommandContext(r.Context(), "echo", "lookup", host).Output()
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal error")
		return
	}
	_, _ = w.Write(out)
}

type receipt struct{ Name, APIKey string }

func vulnReceipt(w http.ResponseWriter, r *http.Request) {
	// BUG: input is compiled as template source, so it can read any field.
	t, err := template.New("r").Parse("Receipt for " + r.FormValue("name") + "\n")
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = t.Execute(w, receipt{"customer", "LAB-API-KEY"})
}

var receiptTemplate = template.Must(template.New("r").Parse("Receipt for {{.Name}}\n"))

func safeReceipt(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// FIX: constant template, input is data, and no secret in the data at all.
	_ = receiptTemplate.Execute(w, struct{ Name string }{r.FormValue("name")})
}
