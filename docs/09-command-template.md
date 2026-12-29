# 9. Command and template injection

Code: [`l09_exec.go`](../internal/lab/l09_exec.go) · Test: `TestCommandAndTemplateInjection`

These are SQL injection again with a different parser, and usually a worse result: running code on your server.

## Attack: shell

```sh
curl -G localhost:8080/vuln/lookup --data-urlencode "host=example.com; echo INJECTED"
curl -G localhost:8080/safe/lookup --data-urlencode "host=example.com; echo INJECTED"
```

The input went through `sh -c`, so `;` started a second command. This really runs on your computer, so keep to harmless commands.

## Fix

```go
exec.CommandContext(ctx, "dig", "+short", host) // no shell, one argument
```

`os/exec` does not start a shell unless you ask for one. That removes command injection but leaves **argument injection**: input beginning with `-` may be read as an option. Validate the format, and put `--` before the value if the program supports it.

Best of all, use a Go package instead of a program, such as `net.Resolver` rather than `dig`.

## Attack: templates

```sh
curl -G localhost:8080/vuln/receipt --data-urlencode "name={{.APIKey}}"
curl -G localhost:8080/safe/receipt --data-urlencode "name={{.APIKey}}"
```

The input was compiled as template **source**. In Go it can read any exported field and call any exported method or function given to the template. In engines that compile templates to real code, this can mean full control of the server.

**Fix:** templates are constants, input is data. Pass a small struct with only the needed fields, never your whole config or user model.

This also applies to internal services. A PDF renderer that accepts templates "only from our own backend" still needs authentication.

## In code review

Search for `"sh", "-c"`, `"bash"`, and `.Parse(` with anything that is not a constant or an embedded file.

## Exercise

Suppose the template data had a method `func (u *User) Delete() error`. What could an attacker do? Which rule above prevents it?

Next: [Business logic and races](10-logic-races.md)
