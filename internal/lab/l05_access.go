package lab

import (
	"encoding/json"
	"net/http"
	"strconv"
)

func vulnOrder(w http.ResponseWriter, r *http.Request, _ User) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	o, ok := orders[id]
	if !ok {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	writeJSON(w, http.StatusOK, o) // BUG: logged in is not the same as allowed
}

func safeOrder(w http.ResponseWriter, r *http.Request, u User) {
	id, err := strconv.Atoi(r.PathValue("id"))
	o, ok := orders[id]
	// FIX: ownership is part of the lookup. In SQL: WHERE id = ? AND owner_id = ?
	if err != nil || !ok || o.OwnerID != u.ID {
		fail(w, http.StatusNotFound, "not found") // same answer for missing and forbidden
		return
	}
	writeJSON(w, http.StatusOK, o)
}

func (l *Lab) vulnProfile(w http.ResponseWriter, r *http.Request, u User) {
	// BUG: decoding into the internal record lets the client set "role".
	if err := json.NewDecoder(r.Body).Decode(&u); err != nil {
		fail(w, http.StatusBadRequest, "bad JSON")
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	stored := l.userByID(u.ID)
	if stored == nil {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	stored.Email, stored.Role = u.Email, u.Role
	writeJSON(w, http.StatusOK, stored)
}

func (l *Lab) safeProfile(w http.ResponseWriter, r *http.Request, u User) {
	// FIX: a request type that lists only what a client may change.
	var in struct {
		Email string `json:"email"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || in.Email == "" {
		fail(w, http.StatusBadRequest, "bad request")
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	stored := l.users[u.Name] // identity comes from the session, never the body
	stored.Email = in.Email
	writeJSON(w, http.StatusOK, stored)
}

func (l *Lab) userByID(id int) *User {
	for _, u := range l.users {
		if u.ID == id {
			return u
		}
	}
	return nil
}
