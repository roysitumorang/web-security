package lab

import (
	"database/sql"
	"log"
	"net/http"
)

type product struct {
	Name  string `json:"name"`
	Price string `json:"price"`
}

func (l *Lab) vulnSearch(w http.ResponseWriter, r *http.Request) {
	// BUG: user input becomes part of the SQL text.
	q := "SELECT name, price FROM products WHERE released = '1' AND name = '" + r.FormValue("q") + "'"
	rows, err := l.db.QueryContext(r.Context(), q)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error()) // BUG: leaks database errors
		return
	}
	writeProducts(w, rows)
}

func (l *Lab) safeSearch(w http.ResponseWriter, r *http.Request) {
	// FIX: the SQL text is constant; input travels separately as a parameter.
	const q = "SELECT name, price FROM products WHERE released = '1' AND name = ?"
	rows, err := l.db.QueryContext(r.Context(), q, r.FormValue("q"))
	if err != nil {
		log.Printf("search: %v", err)
		fail(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeProducts(w, rows)
}

func writeProducts(w http.ResponseWriter, rows *sql.Rows) {
	defer rows.Close()
	out := []product{}
	for rows.Next() {
		var p product
		if err := rows.Scan(&p.Name, &p.Price); err != nil {
			fail(w, http.StatusInternalServerError, "internal error")
			return
		}
		out = append(out, p)
	}
	if rows.Err() != nil {
		fail(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, out)
}
