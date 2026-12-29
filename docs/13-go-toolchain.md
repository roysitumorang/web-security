# 13. Go security toolchain

## Tools

```bash
go vet ./...
go test -race ./...

go install golang.org/x/vuln/cmd/govulncheck@latest
govulncheck ./...            # known vulnerabilities your code can actually reach

go install github.com/securego/gosec/v2/cmd/gosec@latest
gosec ./...                  # risky patterns
```

Use [gitleaks](https://github.com/gitleaks/gitleaks) to search the whole Git history for secrets. If you find a real one, **rotate it first**; deleting the commit is not enough.

Run `gosec` on this repository. It should flag several `vuln*` functions, but it will not notice the missing owner check in lesson 5 or the race in lesson 10. That gap is why you are learning this by hand.

## Fuzzing

Fuzzing generates inputs you did not think of. It suits parsers, decoders and validators. State a rule that must **always** hold:

```bash
go test ./internal/lab -fuzz FuzzSafeVerify -fuzztime 30s
```

The rule in `FuzzSafeVerify`: whatever bytes arrive, the verifier never accepts claims we did not sign, and never panics.

## Dependencies

- Commit `go.sum`; it detects changed module contents.
- Check the exact import path before adding a module. Look-alike names are a real attack, and AI assistants sometimes invent package names.
- Fewer dependencies mean fewer urgent updates.
- Keep Go itself updated: `govulncheck` reports standard library problems too.

## CI

[`.github/workflows/ci.yml`](../.github/workflows/ci.yml) runs vet, tests with the race detector, and `govulncheck`, with read-only permissions. For your own repositories, also protect the main branch and pin third-party actions to a commit hash.

## Containers

Use a small image, run as a non-root user, pass secrets at runtime rather than in image layers, and restrict outgoing traffic.

## Exercise

Write a fuzz test for the lab's `publicIP`: no address inside `10.0.0.0/8`, in either its IPv4 or IPv4-mapped IPv6 form, may ever be allowed.

Next: [Capstone pentest](14-capstone.md)
