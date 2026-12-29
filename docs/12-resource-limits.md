# 12. Resource exhaustion

Code: [`l12_limits.go`](../internal/lab/l12_limits.go), [`cmd/lab/main.go`](../cmd/lab/main.go) · Test: `TestBodyLimit`

## Idea

Any place where a client chooses **how much** or **how long** can be used to take you down. You do not need a flood of traffic to test for it, and you should never flood a system you do not own. One slightly oversized request shows whether a limit exists.

## Try it

```sh
head -c 70000 /dev/zero | curl -s --data-binary @- localhost:8080/vuln/import
head -c 70000 /dev/zero | curl -s --data-binary @- localhost:8080/safe/import
```

## Fix

`http.ListenAndServe` uses **no timeouts**, so slow clients can hold connections open. Always build the server yourself:

```go
srv := &http.Server{
	Addr: ":8080", Handler: h,
	ReadHeaderTimeout: 5 * time.Second,
	ReadTimeout:       15 * time.Second,
	WriteTimeout:      30 * time.Second,
	IdleTimeout:       60 * time.Second,
}
```

| Input | Limit |
|---|---|
| Body | `http.MaxBytesReader` |
| Page size | Clamp `limit` to a maximum |
| Outgoing calls | Client timeout and `context` deadline |
| Goroutines | A semaphore or worker pool |
| Decompression | Limit the **output** bytes |
| Expensive routes (login, search, export) | Rate limit per user and per IP |
| Database | `SetMaxOpenConns` and a statement timeout |

Go's `regexp` runs in linear time, so the well-known catastrophic backtracking problem does not apply to it. It does apply to JavaScript in your frontend.

**Client IP trap:** `X-Forwarded-For` can be forged by anyone. Trust it only when the request arrived from your own proxy, or your rate limiter can be bypassed with a header.

## Exercise

Search one of your services for `io.ReadAll`, `http.Get` and `ListenAndServe`. Which of them have no limit?

Next: [Go security toolchain](13-go-toolchain.md)
