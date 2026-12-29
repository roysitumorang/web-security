# 5. Access control

Code: [`l05_access.go`](../internal/lab/l05_access.go) · Tests: `TestObjectAccess`, `TestMassAssignment`

If you master one lesson, make it this one. Broken object-level authorization is first in the [OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0x11-t10/), and scanners often miss it because they do not know who should own what.

## Idea

- **Authentication:** who are you?
- **Authorization:** may *you* do *this* to *that object*?

Middleware usually answers only the first.

## Attack: IDOR

Log in as Alice, then ask for Bob's order:

```sh
curl -s -c /tmp/alice.txt -d "user=alice&password=alice-pass" localhost:8080/safe/login
curl -b /tmp/alice.txt localhost:8080/vuln/orders/2
curl -b /tmp/alice.txt localhost:8080/safe/orders/2
```

Random UUIDs make guessing harder, but IDs leak through links, logs and other endpoints. They are not permission.

## Attack: mass assignment

```sh
curl -b /tmp/alice.txt -X PATCH localhost:8080/vuln/profile -d '{"email":"a@example.test","role":"admin"}'
```

Alice is now an admin, because the handler decoded JSON straight into the internal `User`.

## Fix

Put ownership in the query, so forgetting it is hard:

```go
db.QueryRowContext(ctx, "SELECT ... FROM orders WHERE id = $1 AND owner_id = $2", id, session.UserID)
```

Give each request its own struct containing only what a client may change:

```go
var in struct {
	Email string `json:"email"`
}
```

Return 404 for both "missing" and "not yours", so nobody can probe which IDs exist. Check the same on **every** verb and sibling: read, update, delete, export, attachments, bulk and list endpoints.

## Test it as a matrix

| | own object | other's object | logged out |
|---|---|---|---|
| user | 200 | 404 | 401 |
| admin | by policy | by policy | 401 |

This turns into a Go table test that runs in CI for every endpoint. It is the most valuable security test most backends can have.

## In code review

Look for `WHERE id =` with no owner or tenant condition, a `user_id` read from the body, and `Decode(&model)` on a database model.

## Exercise

Write a safe `DELETE /safe/orders/{id}` and its matrix test. Make the test fail first.

Next: [CSRF and CORS](06-csrf-cors.md)
