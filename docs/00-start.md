# 0. Start here

## Rules

1. Test only what you own, or what you have **written** permission to test. In Indonesia, accessing someone else's system without right is covered by Article 30 of the ITE Law (UU ITE). Most countries have a similar law. Good intentions are not a defence.
2. A bug bounty programme is permission **only** for the scope and methods it lists.
3. Prove a bug with the least harm: read one record of your own second test account, not a thousand real ones.
4. If you meet real personal data, stop, do not keep a copy, and report it.

This lab, on your own computer, is always in scope.

## Tools

| Tool | Use |
|---|---|
| `curl` | Send exact requests; every lesson uses it |
| Browser developer tools | Watch cookies, headers and requests |
| [Burp Suite Community](https://portswigger.net/burp/communitydownload) or [ZAP](https://www.zaproxy.org/) | Intercept, change and replay requests |
| Go | Read the fix, write the proof as a test |

Learn to do each attack by hand first. A scanner's output is only useful when you can tell whether it is right.

## Run the lab

```bash
go run ./cmd/lab
```

State is in memory. Restart to reset it. Accounts: `alice` / `alice-pass` and `bob` / `bob-pass`.

`Guard` in `internal/lab/guard.go` stops other websites in your browser from reaching the lab. Leave it in place. If you want more isolation, run the lab inside a virtual machine or container.

## The one question

Nearly every lesson is a version of this:

> **What did the programmer assume about input, identity, order or quantity, and what happens when it is false?**

Next: [HTTP and mapping an app](01-http-recon.md)
