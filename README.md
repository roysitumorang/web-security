# Web Security for Go Programmers

Learn pentesting from the basics to advanced topics by attacking a small Go app, then reading and testing the fix.

Every bug comes in two versions:

- `/vuln/...` is broken on purpose.
- `/safe/...` is the same feature, fixed.

A Go test proves that the attack works on the first and fails on the second. The lab uses only the standard library, so there is nothing to install besides Go 1.25 or newer.

> [!WARNING]
> This app contains real vulnerabilities, including command execution. It listens on `127.0.0.1` only. Do not deploy it, port-forward it, or copy code from functions named `vuln*`.
>
> Test only systems you own or have written permission to test. See [lesson 0](docs/00-start.md).

## Quick start

```bash
git clone https://github.com/roysitumorang/web-security
cd web-security
go test ./...        # prove every bug and every fix
go run ./cmd/lab     # http://127.0.0.1:8080
```

In a second terminal:

```bash
curl -G localhost:8080/vuln/search --data-urlencode "q=' OR '1'='1"
curl -G localhost:8080/safe/search --data-urlencode "q=' OR '1'='1"
```

The first returns a hidden product. The second returns nothing.

## Lessons

| # | Lesson | You will learn |
|---|---|---|
| **Basic** | | |
| 0 | [Start here](docs/00-start.md) | Rules, tools, how to study |
| 1 | [HTTP and mapping an app](docs/01-http-recon.md) | Think in requests, list the attack surface |
| 2 | [SQL injection](docs/02-sql-injection.md) | Data becoming code; `database/sql` parameters |
| 3 | [Cross-site scripting](docs/03-xss.md) | `html/template`, contexts, CSP |
| 4 | [Login and sessions](docs/04-auth-sessions.md) | Password hashing, enumeration, cookies, rate limits |
| **Intermediate** | | |
| 5 | [Access control](docs/05-access-control.md) | IDOR and mass assignment |
| 6 | [CSRF and CORS](docs/06-csrf-cors.md) | What browsers do on a user's behalf |
| 7 | [SSRF](docs/07-ssrf.md) | Making the server fetch internal URLs |
| 8 | [Files and uploads](docs/08-files.md) | Path traversal, `os.Root`, content types |
| 9 | [Command and template injection](docs/09-command-template.md) | `os/exec`, `text/template` |
| **Advanced** | | |
| 10 | [Business logic and races](docs/10-logic-races.md) | Double spending that `-race` cannot see |
| 11 | [Tokens and webhooks](docs/11-tokens-webhooks.md) | JWT mistakes, signatures, replay |
| 12 | [Resource exhaustion](docs/12-resource-limits.md) | Timeouts and limits |
| 13 | [Go security toolchain](docs/13-go-toolchain.md) | `govulncheck`, `gosec`, fuzzing, CI |
| 14 | [Capstone pentest](docs/14-capstone.md) | Method, report, four unmarked bugs |

Extras: [using this with Fiber v3](docs/fiber-v3.md) · [solutions](docs/solutions.md) · [review checklist](docs/checklist.md)

## How to study

For each lesson: read the idea, attack `/vuln/`, explain the bug in one sentence, then open the source. Try the exercise before looking at the solution. One lesson per sitting is a good pace; lessons 5 and 10 deserve more time because scanners rarely find those bugs.

## Layout

```text
cmd/lab/            runs the app on 127.0.0.1
internal/lab/       lNN_*.go matches lesson NN; lab_test.go has the proofs
internal/toydb/     a tiny teaching SQL driver used by lesson 2
docs/               the lessons
```

## Licence

See [LICENSE](LICENSE).
