# 2. SQL injection

Code: [`l02_sqli.go`](../internal/lab/l02_sqli.go) · Test: `TestSQLInjection`

## Idea

Injection happens when **data is pasted into code** and the parser cannot tell them apart. SQL is the classic case; HTML, shell and templates follow in later lessons.

## Attack

A lone quote breaks the query. The error shows that your input reached the SQL parser:

```sh
curl -G localhost:8080/vuln/search --data-urlencode "q='"
```

Now make the condition always true:

```sh
curl -G localhost:8080/vuln/search --data-urlencode "q=' OR '1'='1"
```

You get `secret-blend`, which has `released = 0`. The database saw:

```sql
... WHERE released = '1' AND name = '' OR '1'='1'
```

`AND` binds tighter than `OR`, so the filter no longer matters.

## Fix

```go
db.QueryContext(ctx, "SELECT name, price FROM products WHERE name = ?", input)
```

The SQL is a constant and the value travels separately. (PostgreSQL drivers use `$1`.) Do **not** escape quotes by hand.

Parameters work for values only, not for identifiers or keywords. For sorting, map input to constants:

```go
columns := map[string]string{"name": "name", "price": "price"}
col, ok := columns[input]
if !ok {
	col = "name"
}
query := "SELECT name, price FROM products ORDER BY " + col
```

Also: give the app's database user the fewest rights it needs, and log errors on the server instead of returning them.

## In code review

Search for `fmt.Sprintf(` or `+` near `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `WHERE` and `ORDER BY`. ORMs are not immune: look for raw-query helpers that receive a built string. The same applies to search engines, where query JSON built with `Sprintf` can be injected too.

> The lab uses a tiny teaching driver that understands only simple `SELECT`s. To practise more techniques, use PortSwigger's free [SQL injection labs](https://portswigger.net/web-security/sql-injection).

## Exercise

Use a SQL comment (`-- `) to make `/vuln/search` list **only** released products, without knowing their names.

Next: [Cross-site scripting](03-xss.md)
