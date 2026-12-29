package lab

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// Capstone code. It contains planted bugs. Try finding them over HTTP before
// reading this file; answers are in docs/solutions.md.

type invoice struct {
	ID      int    `json:"id"`
	OwnerID int    `json:"owner_id"`
	Note    string `json:"note"`
	Total   int    `json:"total"`
}

func newInvoices() map[int]*invoice {
	return map[int]*invoice{
		101: {101, 1, "alice: annual plan", 100_000},
		102: {102, 2, "bob: confidential project", 250_000},
	}
}

func (l *Lab) findInvoice(r *http.Request) (invoice, bool) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	l.mu.Lock()
	defer l.mu.Unlock()
	inv, ok := l.invoices[id]
	if !ok {
		return invoice{}, false
	}
	return *inv, true
}

func (l *Lab) invoice(w http.ResponseWriter, r *http.Request, u User) {
	inv, ok := l.findInvoice(r)
	if !ok || inv.OwnerID != u.ID {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	writeJSON(w, http.StatusOK, inv)
}

func (l *Lab) invoicePrint(w http.ResponseWriter, r *http.Request, _ User) {
	inv, ok := l.findInvoice(r)
	if !ok {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintf(w, "INVOICE %d\n%s\nTotal: %d\n", inv.ID, inv.Note, inv.Total)
}

func (l *Lab) invoiceCoupon(w http.ResponseWriter, r *http.Request, u User) {
	inv, ok := l.findInvoice(r)
	if !ok || inv.OwnerID != u.ID {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	if r.PostFormValue("code") != "WELCOME" {
		fail(w, http.StatusUnprocessableEntity, "unknown coupon")
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.invoices[inv.ID].Total -= 30_000
	writeJSON(w, http.StatusOK, l.invoices[inv.ID])
}

func challengeContinue(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	if !strings.HasPrefix(next, "/") {
		next = "/"
	}
	w.Header().Set("Location", next)
	w.WriteHeader(http.StatusSeeOther)
}
