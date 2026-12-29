# 4. Login and sessions

Code: [`l04_auth.go`](../internal/lab/l04_auth.go) · Tests: `TestLogin`, `TestLoginLimitHoldsInParallel`

## Attack

**Enumeration.** Different answers reveal which accounts exist:

```sh
curl -d "user=nobody&password=x" localhost:8080/vuln/login
curl -d "user=alice&password=x" localhost:8080/vuln/login
```

**Predictable sessions.** Log in twice and compare the cookies:

```sh
curl -si -d "user=alice&password=alice-pass" localhost:8080/vuln/login | grep -i set-cookie
curl -si -d "user=bob&password=bob-pass" localhost:8080/vuln/login | grep -i set-cookie
```

You can now guess other people's sessions by counting.

**No limit.** Nothing stops an attacker from trying leaked passwords all day.

## Fix

| Problem | Fix in `safeLogin` |
|---|---|
| Different messages | One message for every failure |
| Different timing | Unknown users are checked against a dummy hash |
| Weak storage | Slow, salted hash (PBKDF2 here) |
| Guessable ID | 32 bytes from `crypto/rand` |
| Cookie theft | `HttpOnly`, `Secure`, `SameSite=Lax` |
| Unlimited guesses | 5 attempts per account per 15 minutes |

Two details that are easy to miss:

- The attempt is counted **before** the password check. Otherwise 100 parallel requests all see "zero failures".
- Per-account limits let an attacker lock out a victim. Combine them with per-IP limits and MFA.

**Password hashing:** the lab uses PBKDF2 because it is in the standard library. For new systems prefer Argon2id from `golang.org/x/crypto/argon2`; see the [OWASP cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) for current settings. Never use plain SHA-256 or MD5.

**Session life cycle:** create a new ID at login, delete it on the server at logout, and end other sessions after a password change. The lab keeps sessions until restart; a real app must expire them on the server too.

## In code review

Search for `math/rand` near tokens, `==` between secrets (use `hmac.Equal` or `subtle.ConstantTimeCompare`), and `http.Cookie{` without flags. Test password reset as carefully as login: it is a second login page.

## Exercise

`safeLogin` still gives something away: a locked account answers 429. Does that reveal whether the account exists? Check the code, then test it.

Next: [Access control](05-access-control.md)
