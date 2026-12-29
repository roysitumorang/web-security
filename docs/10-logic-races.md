# 10. Business logic and races

Code: [`l10_logic.go`](../internal/lab/l10_logic.go) · Tests: `TestWithdrawRace`, `TestWithdrawRules`

There is no strange payload here. Every request is valid; the **rules** are wrong. Tools rarely find these bugs, and they cost money directly.

## Attack: negative amount

```sh
curl -X POST "localhost:8080/vuln/withdraw?amount=-50"
```

You withdrew minus fifty and became richer.

## Attack: race

Restart the lab (balance 100), then send ten withdrawals of 100 at once:

```sh
seq 10 | xargs -P 10 -I{} curl -s -X POST "localhost:8080/vuln/withdraw?amount=100"
```

Several succeed and the balance goes below zero. All of them read "100" before any of them subtracted.

## Why `go test -race` is silent

Each read and write is locked, so there is no **data race**. The check and the update are separate steps, so there is still a **race condition**. In a real service with several instances, a `sync.Mutex` cannot help either: the database must decide.

## Fix

Make check and update one statement, then look at the affected row count:

```sql
UPDATE wallets SET balance = balance - $1 WHERE id = $2 AND balance >= $1;
```

Zero rows means insufficient funds. Use `SELECT ... FOR UPDATE` in a transaction when the rule needs more than one row. Add `CHECK (balance >= 0)` as a safety net.

**Idempotency:** networks fail after the money moved, so clients retry. Store an idempotency key under a `UNIQUE` constraint **in the same transaction** as the change:

```sh
curl -X POST -H "Idempotency-Key: k1" "localhost:8080/safe/withdraw?amount=40"
curl -X POST -H "Idempotency-Key: k1" "localhost:8080/safe/withdraw?amount=40"
```

The balance drops once. The same key with a different amount is an error.

## Questions to ask of any flow

- Zero, negative, enormous, or fractional values? Integer overflow?
- Twice? In parallel? Out of order? With a step skipped?
- Does the client send something the server should calculate, such as price, discount or status?
- What if a refund or cancellation arrives halfway?
- Are there daily limits and an emergency stop for payouts?

Store money as integers in the smallest unit, never `float64`.

## Exercise

A coupon may be used once per user. Write the table and the SQL that stay correct under parallel requests.

Next: [Tokens and webhooks](11-tokens-webhooks.md)
