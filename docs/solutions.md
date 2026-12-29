# Solutions

Try first. Struggling for twenty minutes teaches more than reading this page.

**1. Mapping.** No single answer. The row you could not fill in is where to test first.

**2. SQL injection.** Send `' OR released = '1' -- `. The comment removes the leftover quote:

```sh
curl -G localhost:8080/vuln/search --data-urlencode "q=' OR released = '1' -- "
```

**3. XSS.** The right escaping depends on where the value is printed: HTML, JavaScript, CSV, email. Escaping on input breaks the data for the other uses, and misses anything that entered another way.

**4. Login.** No. `reserveAttempt` counts by the submitted name whether or not the account exists, so both lock after five attempts. The cost: an attacker can fill the map with invented names, which is why a real service needs a bounded, expiring store.

**5. Access control.** Match on ID **and** owner before deleting, and return 404 otherwise. The test: Alice deletes 2 → 404 and the order still exists; logged out → 401; Alice deletes 1 → success. You will also need a lock, since `orders` is a shared map that was read-only until now.

**6. CORS.** Not a bug. CORS controls whether the *browser* lets the other site's script read the response. The server answers anyway, and without the header the browser withholds it. State-changing requests need the CSRF protection.

**7. SSRF.** The check that `hops` is 2 fails, and the response becomes 200 with `INTERNAL-ONLY`: the redirect was followed without a check.

**8. Uploads.** Eight PNG signature bytes followed by anything will pass. Call `image.DecodeConfig`, reject large dimensions, then `image.Decode` and encode a new file. Import `image/png` and `image/jpeg` for their decoders.

**9. Templates.** Send `{{.Delete}}` and the method runs. Both "templates are constants" and "pass a small struct" prevent it.

**10. Coupon.**

```sql
CREATE TABLE coupon_uses (
  coupon_id bigint NOT NULL,
  user_id   bigint NOT NULL,
  used_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (coupon_id, user_id)
);
-- In the same transaction as the discount:
INSERT INTO coupon_uses (coupon_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING;
```

Zero affected rows means it was already used. The primary key decides, not a `SELECT` beforehand.

**11. Webhooks.** An ID can be forgotten once its signed timestamp is outside the tolerance, because a replay is then rejected as stale. But a provider that retries later sends a **new** timestamp with the same ID, so for payments keep the ID permanently as a unique key.

**12. Limits.** Depends on your code.

**13. Fuzzing.**

```go
func FuzzPublicIP(f *testing.F) {
	f.Add(byte(0), byte(0), byte(1))
	f.Fuzz(func(t *testing.T, b, c, d byte) {
		ip := netip.AddrFrom4([4]byte{10, b, c, d})
		if publicIP(ip) || publicIP(netip.AddrFrom16(ip.As16())) {
			t.Fatalf("%s allowed", ip)
		}
	})
}
```

## 14. Capstone

<details>
<summary>Show the four bugs</summary>

1. **Missing owner check on a sibling route (high).** As Alice, `GET /challenge/invoices/102` gives 404, but `/challenge/invoices/102/print` shows Bob's invoice. Fix: one lookup function that requires the user, used by every route.
2. **Coupon can be reused (high).** Each `POST` takes another 30,000. Fix: record the use under a unique key, in the same transaction.
3. **Total can go negative (high).** After four uses invoice 101 is at -20,000. Even with bug 2 fixed, a coupon larger than the invoice would do this. Fix: never discount below zero, and add a database `CHECK`.
4. **Open redirect (low to medium).** `next=//evil.example` begins with `/`, but browsers read it as another host, which helps phishing. Fix: accept only known paths. If you must parse, require a single leading `/`, reject backslashes and control characters, and check that `url.Parse` gives an empty host.

</details>
