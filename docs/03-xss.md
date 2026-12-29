# 3. Cross-site scripting (XSS)

Code: [`l03_xss.go`](../internal/lab/l03_xss.go) · Test: `TestXSS`

## Idea

If your page prints user input as HTML, an attacker's script runs **as your site** in the victim's browser. It can act as that user, even when it cannot read an `HttpOnly` cookie.

- **Reflected:** comes from the request (a crafted link)
- **Stored:** saved first, shown to others later (usually worse)
- **DOM:** frontend code puts data into something like `innerHTML`

## Attack

```sh
curl -G localhost:8080/vuln/greet --data-urlencode "name=<script>alert(1)</script>"
curl -G localhost:8080/safe/greet --data-urlencode "name=<script>alert(1)</script>"
```

Type the same `/vuln/greet?name=...` address into your browser and watch it run.

## Fix

Use `html/template`. It escapes for the exact context: HTML text, attribute, URL or JavaScript. `text/template` and `fmt.Fprintf` do not escape at all.

| Dangerous | Why |
|---|---|
| `template.HTML(input)` | Tells Go to trust it |
| `text/template` for HTML | No escaping |
| JSON served as `text/html` | The browser may render it |

Then add a Content Security Policy as a second layer. It limits the damage when escaping is missed; it does not replace escaping.

If users may write rich text, sanitise it with a maintained allowlist library such as [bluemonday](https://github.com/microcosm-cc/bluemonday), not a regular expression.

## In code review

Search for `template.HTML`, `template.JS`, `template.URL`, `text/template`, and `innerHTML` or `v-html` in the frontend.

## Exercise

Why is escaping done on **output**, not when saving to the database?

Next: [Login and sessions](04-auth-sessions.md)
