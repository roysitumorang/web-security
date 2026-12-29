# 1. HTTP and mapping an app

## Idea

Your frontend is a suggestion. The attacker talks to your API directly, so **everything in a request is attacker-controlled**: path, query, body, cookies, and headers such as `X-Forwarded-For`, `Origin` and `Content-Type`. Hidden fields and disabled buttons protect nothing.

## Try it

```sh
curl -i "localhost:8080/safe/search?q=tea"
curl -i -X DELETE "localhost:8080/safe/search?q=tea"
curl -i "localhost:8080/safe/orders/1"
```

Read the status, the headers and the error text. The second shows which methods exist (`Allow`). The third shows where login starts.

## Map the attack surface

Before attacking anything, build this table. For your own app, build it from the router, then compare it with what is reachable.

| Method + path | Who may call it? | Input | Touches | Worry |
|---|---|---|---|---|
| `GET /orders/{id}` | owner | `id` | orders | someone else's id |
| `POST /withdraw` | owner | `amount`, key | money | negative, twice, parallel |
| `GET /fetch` | anyone | `url` | network | internal hosts |

What people forget:

- Old versions (`/v1` still running beside `/v2`), staging hosts, `/debug/pprof`, `/metrics`, API documentation
- Sibling routes: `/orders/{id}` is protected, but `/orders/{id}/export` is not
- Machine entrances: webhooks, queues, cron endpoints, file imports

**Go note:** importing `net/http/pprof` registers handlers on `http.DefaultServeMux`. If your public server uses that mux, profiling data is public.

## Exercise

Read `Handler()` in `internal/lab/lab.go` and fill in the table for five routes. Then do it for one of your own services. Which row could you not answer?

Next: [SQL injection](02-sql-injection.md)
