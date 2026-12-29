package lab

import (
	"errors"
	"net/http"
	"strconv"
	"sync"
	"time"
)

var (
	errAmount  = errors.New("invalid amount")
	errFunds   = errors.New("insufficient funds")
	errKeyUsed = errors.New("idempotency key reused with a different amount")
)

// Wallet stands in for a balance row in a database.
type Wallet struct {
	mu      sync.Mutex
	balance int
	done    map[string]int // idempotency key -> amount
}

// NewWallet returns a wallet holding balance.
func NewWallet(balance int) *Wallet { return &Wallet{balance: balance, done: map[string]int{}} }

// Balance is one "SELECT balance".
func (w *Wallet) Balance() int { w.mu.Lock(); defer w.mu.Unlock(); return w.balance }

func (w *Wallet) add(n int) { w.mu.Lock(); defer w.mu.Unlock(); w.balance += n }

// VulnWithdraw checks, then acts. Each step is locked, so `go test -race` is
// silent, yet two requests can both pass the check. That is a logic race.
func (w *Wallet) VulnWithdraw(amount int) error {
	if w.Balance() < amount { // BUG: a negative amount always passes
		return errFunds
	}
	time.Sleep(20 * time.Millisecond) // a fraud check, a slow query, a network call...
	w.add(-amount)
	return nil
}

// SafeWithdraw makes check and update one atomic step.
// In SQL: UPDATE wallets SET balance = balance - $1 WHERE id = $2 AND balance >= $1
func (w *Wallet) SafeWithdraw(key string, amount int) error {
	if amount <= 0 {
		return errAmount
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if prev, ok := w.done[key]; ok { // a retry must not pay twice
		if prev != amount {
			return errKeyUsed
		}
		return nil
	}
	if w.balance < amount {
		return errFunds
	}
	w.balance -= amount
	w.done[key] = amount
	return nil
}

func (l *Lab) vulnWithdraw(w http.ResponseWriter, r *http.Request) {
	amount, _ := strconv.Atoi(r.FormValue("amount"))
	reply(w, l.vulnWallet, l.vulnWallet.VulnWithdraw(amount))
}

func (l *Lab) safeWithdraw(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Idempotency-Key")
	amount, err := strconv.Atoi(r.FormValue("amount"))
	if err != nil || key == "" || len(key) > 64 {
		fail(w, http.StatusBadRequest, "amount and Idempotency-Key required")
		return
	}
	reply(w, l.safeWallet, l.safeWallet.SafeWithdraw(key, amount))
}

func reply(w http.ResponseWriter, wallet *Wallet, err error) {
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"balance": wallet.Balance()})
}
