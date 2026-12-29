# 7. Server-side request forgery (SSRF)

Code: [`l07_ssrf.go`](../internal/lab/l07_ssrf.go) · Tests: `TestSSRF`, `TestPublicIP`

## Idea

Webhook testers, link previews, image importers and PDF renderers all fetch URLs for users. The request comes from **your** server, which can reach places the user cannot: localhost, private networks and cloud metadata services.

## Attack

The lab runs a fake internal service on port 8081:

```sh
curl -G localhost:8080/vuln/fetch --data-urlencode "url=http://127.0.0.1:8081/"
curl -G localhost:8080/safe/fetch --data-urlencode "url=http://127.0.0.1:8081/"
```

## Why string checks fail

Blocking `localhost` and `127.0.0.1` in the URL is not enough. A public DNS name can point to a private IP, a harmless URL can redirect inside, the same address has several spellings, and DNS can change between your check and the connection.

## Fix

1. **Best:** do not accept URLs. Let users choose from hosts you configured.
2. Otherwise, check the **actual IP at connect time**, in `net.Dialer.Control`. It runs after DNS and again for each redirect, so the address you check is the one you use.
3. Allow only `http` and `https`; set a timeout, a redirect limit and a response size limit; return no internal errors.
4. Add an outgoing firewall rule. Code and network should each be enough on their own.

One trap: if the client uses an HTTP proxy, `Control` sees the proxy's IP, not the target's. That is why the lab sets no proxy.

On AWS, also require IMDSv2.

## In code review

Search for `http.Get(` with a variable. `http.DefaultClient` has no timeout, which is a problem even without SSRF.

## Exercise

`TestSSRF` allows the first hop and blocks the second. Remove `Control` from the dialer and check only the first URL instead. Which assertion fails?

Next: [Files and uploads](08-files.md)
