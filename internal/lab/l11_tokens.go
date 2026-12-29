package lab

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// This minimal JWT code exists to show the checks. In production use a
// maintained library and pin the accepted algorithm.

type claims struct {
	Sub string `json:"sub"`
	Exp int64  `json:"exp"`
}

var errToken = errors.New("invalid token")

func mac(key []byte, msg string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(msg))
	return h.Sum(nil)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func signToken(key []byte, c claims) string {
	body, _ := json.Marshal(c)
	msg := b64([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + b64(body)
	return msg + "." + b64(mac(key, msg))
}

func splitToken(tok string) (alg string, c claims, msg string, sig []byte, err error) {
	p := strings.Split(tok, ".")
	if len(p) != 3 {
		return "", c, "", nil, errToken
	}
	var raw [3][]byte
	for i := range p {
		if raw[i], err = base64.RawURLEncoding.DecodeString(p[i]); err != nil {
			return "", c, "", nil, errToken
		}
	}
	var h struct {
		Alg string `json:"alg"`
	}
	if json.Unmarshal(raw[0], &h) != nil || json.Unmarshal(raw[1], &c) != nil {
		return "", c, "", nil, errToken
	}
	return h.Alg, c, p[0] + "." + p[1], raw[2], nil
}

func (l *Lab) vulnVerify(tok string) (claims, error) {
	alg, c, msg, sig, err := splitToken(tok)
	if err != nil {
		return c, err
	}
	if alg == "none" { // BUG: the attacker decides whether to check the signature
		return c, nil
	}
	if !hmac.Equal(sig, mac(l.tokenKey, msg)) {
		return claims{}, errToken
	}
	return c, nil // BUG: expiry ignored
}

func (l *Lab) safeVerify(tok string) (claims, error) {
	alg, c, msg, sig, err := splitToken(tok)
	if err != nil || alg != "HS256" || !hmac.Equal(sig, mac(l.tokenKey, msg)) {
		return claims{}, errToken
	}
	if c.Sub == "" || l.now().Unix() >= c.Exp {
		return claims{}, errToken
	}
	return c, nil
}

func (l *Lab) issueToken(w http.ResponseWriter, _ *http.Request, u User) {
	tok := signToken(l.tokenKey, claims{u.Name, l.now().Add(15 * time.Minute).Unix()})
	writeJSON(w, http.StatusOK, map[string]string{"token": tok})
}

func (l *Lab) whoami(verify func(string) (claims, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		c, err := verify(tok)
		if !ok || err != nil {
			fail(w, http.StatusUnauthorized, "invalid token")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"user": c.Sub})
	}
}

type payment struct {
	ID     string `json:"id"`
	User   string `json:"user"`
	Amount int    `json:"amount"`
}

func (l *Lab) vulnWebhook(w http.ResponseWriter, r *http.Request) {
	var p payment
	if json.NewDecoder(r.Body).Decode(&p) != nil {
		fail(w, http.StatusBadRequest, "bad JSON")
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.paid[p.User] += p.Amount // BUG: anyone can claim a payment, any number of times
	writeJSON(w, http.StatusOK, map[string]int{"credited_total": l.paid[p.User]})
}

const webhookTolerance = 5 * time.Minute

func (l *Lab) safeWebhook(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		fail(w, http.StatusBadRequest, "bad body")
		return
	}
	// FIX: verify timestamp + raw body before parsing anything.
	ts := r.Header.Get("X-Timestamp")
	sig, _ := hex.DecodeString(r.Header.Get("X-Signature"))
	if !hmac.Equal(sig, mac(l.webhookKey, ts+"."+string(body))) {
		fail(w, http.StatusUnauthorized, "bad signature")
		return
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || l.now().Sub(time.Unix(sec, 0)).Abs() > webhookTolerance {
		fail(w, http.StatusUnauthorized, "stale request")
		return
	}
	var p payment
	if json.Unmarshal(body, &p) != nil || p.ID == "" || p.Amount <= 0 {
		fail(w, http.StatusBadRequest, "bad payment")
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, dup := l.seen[p.ID]; !dup { // FIX: a unique key in your database does this job
		l.seen[p.ID] = l.now()
		l.paid[p.User] += p.Amount
	}
	writeJSON(w, http.StatusOK, map[string]int{"credited_total": l.paid[p.User]})
}
