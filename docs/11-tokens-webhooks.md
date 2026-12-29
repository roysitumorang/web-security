# 11. Tokens and webhooks

Code: [`l11_tokens.go`](../internal/lab/l11_tokens.go) · Tests: `TestTokens`, `TestWebhook`

## Idea

A JWT is **signed, not encrypted**. Anyone can read it, so put no secrets in it. Until the signature is verified, every part, including the header, is attacker input.

## Attack: the token chooses its own check

```sh
b64() { base64 -w0 | tr '+/' '-_' | tr -d '='; }
TOKEN="$(printf '{"alg":"none"}' | b64).$(printf '{"sub":"admin","exp":9999999999}' | b64)."
curl -H "Authorization: Bearer $TOKEN" localhost:8080/vuln/whoami
curl -H "Authorization: Bearer $TOKEN" localhost:8080/safe/whoami
```

(On macOS, use `base64` without `-w0`.)

## Fix

- Pin the algorithm in **your** code. With `golang-jwt/jwt/v5`, pass `jwt.WithValidMethods([]string{"HS256"})`.
- Check `exp`, and `iss` and `aud` when several services share an issuer.
- Use a random key of at least 32 bytes. A short HS256 secret can be guessed offline from a single token.
- Keep access tokens short-lived. Plan how to revoke them; if you need instant logout, a server-side session is simpler.
- Read the current role from the database for sensitive actions, not from an old token.

## Attack: forged webhook

```sh
curl localhost:8080/vuln/webhook -d '{"id":"p1","user":"alice","amount":1000}'
curl localhost:8080/vuln/webhook -d '{"id":"p1","user":"alice","amount":1000}'
```

You told the shop that you paid, twice.

## Fix

Sign it properly and send it to the safe endpoint:

```sh
BODY='{"id":"p1","user":"alice","amount":1000}'
TS=$(date +%s)
SIG=$(printf '%s.%s' "$TS" "$BODY" | openssl dgst -sha256 -hmac lab-webhook-key -r | cut -d' ' -f1)
curl localhost:8080/safe/webhook -H "X-Timestamp: $TS" -H "X-Signature: $SIG" -d "$BODY"
curl localhost:8080/safe/webhook -H "X-Timestamp: $TS" -H "X-Signature: $SIG" -d "$BODY"
```

The receiver must:

1. Verify an HMAC over the **raw bytes** before parsing. Re-encoded JSON can differ.
2. Compare with `hmac.Equal`, not `==`.
3. Reject old timestamps, and sign the timestamp too.
4. Record the event ID under a unique key, so a replay does nothing.
5. For payments, confirm amount and status with the provider's API. Always follow your provider's documented scheme.

## In code review

Look for `ParseUnverified`, a key function that ignores the algorithm, webhook handlers without a signature check, and secrets in the repository.

## Exercise

`safeWebhook` keeps every event ID forever. When could it forget one safely, and why does the timestamp check matter there?

Next: [Resource exhaustion](12-resource-limits.md)
