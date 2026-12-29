# 14. Capstone pentest

Now work without hints. The `/challenge/` routes contain **four** planted bugs.

## Scope

- In scope: `http://localhost:8080/challenge/`
- Accounts: `alice` / `alice-pass`, `bob` / `bob-pass` (log in at `/safe/login`)
- Routes you were told about: `GET invoices/{id}`, `GET invoices/{id}/print`, `POST invoices/{id}/coupon`, `GET continue?next=/path`
- Alice owns invoice 101, Bob owns 102. The coupon code is `WELCOME`, one use per invoice.

Do not read `l14_challenge.go` until you have finished.

## Method

1. **Scope:** what is allowed, when, and whom to call if something breaks.
2. **Map:** build the lesson 1 table.
3. **Hypothesise:** for each row write "What if ...?".
4. **Test:** change one thing at a time and keep the exact request.
5. **Confirm:** repeat it from a clean start with the least harmful proof.
6. **Report:** a bug nobody can reproduce will not be fixed.
7. **Retest:** after the fix, run the same proof and its close variants.

## Report template

```markdown
## [Severity] Short title that names the impact

**Where:** method and path
**Who can do it:** anonymous / any user / admin

**Steps**
1. Exact request
2. Exact response

**Expected:** ...
**Actual:** ...
**Impact:** what an attacker gains, in business terms
**Fix:** root cause and suggested change
**Regression test:** what should fail before and pass after
```

Rate severity by impact and how easy it is, not by how clever it felt. "Any logged-in customer can read every other customer's invoices" beats a missing header every time.

## Finish

1. Write one report per bug.
2. Fix all four in Go, each with a test that failed first.
3. Compare with the [solutions](solutions.md).

## Where next

- [PortSwigger Web Security Academy](https://portswigger.net/web-security): free, large and hands-on
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/): a complete checklist
- [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/): a bigger vulnerable app
- [Go security best practices](https://go.dev/doc/security/best-practices)
- Bug bounty programmes, after reading their scope carefully

Best of all: use the [checklist](checklist.md) on your own backend.
