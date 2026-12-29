# Using this with Fiber v3

The lab uses `net/http`, but the bugs are about logic, so they move to Fiber unchanged. This page lists what differs.

> These snippets are not compiled by this repository's CI. Check them against the [Fiber documentation](https://docs.gofiber.io/) for your version.

## Request values are reused

Fiber is built on fasthttp. By default, strings from `c.Params`, `c.Query`, `c.Get` and the body are valid **only inside the handler**, because the memory is reused. Keeping one in a goroutine, cache or map can mix one user's data into another's request.

```go
id := strings.Clone(c.Params("id")) // copy before it outlives the handler
```

Alternatively set `Immutable: true` in `fiber.Config`, at some cost in allocations.

## Mapping

| Lesson | `net/http` | Fiber v3 |
|---|---|---|
| 3 XSS | `html/template` | Choose an engine that escapes; `c.SendString` with an HTML type does not |
| 5 Mass assignment | `json.Decoder` into a request struct | `c.Bind().Body(&in)` into a request struct; unknown fields are ignored, not rejected |
| 6 CSRF | `http.CrossOriginProtection` | `middleware/csrf` |
| 6 CORS | allowlist | `middleware/cors` with explicit `AllowOrigins` |
| 8 Uploads | `MaxBytesReader` | `BodyLimit` for the whole app |
| 12 Timeouts | `http.Server` fields | `ReadTimeout`, `WriteTimeout`, `IdleTimeout` in `fiber.Config` (unset by default) |
| 12 Rate limit | your own | `middleware/limiter`; use shared storage when you run several instances |

## Ownership check

```go
app.Get("/orders/:id", func(c fiber.Ctx) error {
	id, err := strconv.ParseInt(c.Params("id"), 10, 64)
	if err != nil {
		return fiber.ErrNotFound
	}
	userID := fiber.Locals[int64](c, "userID") // set by your auth middleware
	order, err := repo.FindOrder(c.Context(), id, userID) // WHERE id = $1 AND owner_id = $2
	if errors.Is(err, sql.ErrNoRows) {
		return fiber.ErrNotFound
	}
	if err != nil {
		return err
	}
	return c.JSON(order)
})
```

`fiber.Locals` returns the zero value when the key is missing, so make sure that the auth middleware rejects the request and that no real user has ID 0.

## Client IP

`c.IP()` can come from a header only if you configure it. Behind a proxy, set `ProxyHeader` **together with** `TrustProxy` and `TrustProxyConfig` listing your proxy's addresses. Otherwise anyone can forge the IP your limiter uses.

## Errors

The default error handler sends `err.Error()` to the client, which can expose SQL and paths. Set your own `ErrorHandler` that logs the detail and returns a general message for anything that is not a `*fiber.Error`.

## Testing

`app.Test(httptest.NewRequest(...))` lets you port the tests in `lab_test.go` almost line by line. Start with the lesson 5 matrix.
