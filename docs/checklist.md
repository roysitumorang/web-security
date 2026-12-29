# Review checklist for a Go backend

**Access**
- [ ] Every route has a known caller; public routes are public on purpose
- [ ] Queries for user data include owner or tenant
- [ ] Tests cover own object, other's object and logged out, including export and list routes
- [ ] Request structs are separate from database models

**Input**
- [ ] No SQL, shell, template or search query built from strings
- [ ] Files are opened through `os.Root` or stored under generated names
- [ ] User-supplied URLs are allowlisted, or checked at connect time
- [ ] Bodies, page sizes, uploads and decompression have limits

**Identity**
- [ ] Passwords use Argon2id, bcrypt, scrypt or PBKDF2 with current settings
- [ ] Session tokens come from `crypto/rand`; cookies have all three flags
- [ ] Login, reset and OTP are rate limited, also in parallel
- [ ] JWT algorithm is pinned; expiry, issuer and audience are checked

**Money**
- [ ] Server calculates prices; amounts are positive integers in the smallest unit
- [ ] Check and update are one atomic database step
- [ ] Idempotency keys and webhook IDs have unique constraints
- [ ] Webhooks are verified over the raw body
- [ ] Payouts have limits, reconciliation and an emergency stop

**Operations**
- [ ] Server and client timeouts are set
- [ ] `pprof`, metrics, admin panels, databases and staging are not public
- [ ] No secrets in Git, logs or error messages
- [ ] `govulncheck` runs in CI; someone owns patching
- [ ] Logs answer "who did what to which object, when, from where"
- [ ] Backups were restored in a test this quarter
