# 8. Files and uploads

Code: [`l08_files.go`](../internal/lab/l08_files.go) · Tests: `TestPathTraversal`, `TestUpload`

## Attack: path traversal

```sh
curl -G localhost:8080/vuln/files --data-urlencode "name=../secret.txt"
curl -G localhost:8080/safe/files --data-urlencode "name=../secret.txt"
```

`filepath.Join` **cleans** a path; it does not **confine** it. `Join("public", "../secret.txt")` is `secret.txt`.

## Fix

Since Go 1.24, use `os.Root`:

```go
root, err := os.OpenRoot("public")
f, err := root.Open(name) // refuses to leave, including through symlinks
```

`strings.HasPrefix(path, dir)` is a common wrong fix: `/data/public-old` begins with `/data/public`, and symlinks are ignored. Better still, avoid names from users: store files under a random ID and keep the original name in the database.

## Attack: uploads

An "avatar" that is really a web page:

```sh
echo "<script>alert(document.domain)</script>" > /tmp/avatar.png
curl -F "file=@/tmp/avatar.png;type=text/html" localhost:8080/vuln/upload
curl -F "file=@/tmp/avatar.png;type=text/html" localhost:8080/safe/upload
```

Open the returned `/uploads/...` address in a browser. This is stored XSS through a file.

## Fix for uploads

- Limit the size **before** reading (`http.MaxBytesReader`)
- Decide the type from the bytes, against an allowlist; ignore the client's name and `Content-Type`
- Generate the stored name
- Send `X-Content-Type-Options: nosniff`
- Serve user files from a separate domain when you can
- For images, decode and re-encode, but check the dimensions with `image.DecodeConfig` first: a tiny file can declare a gigantic image

Archives need extra care: each entry name can contain `../` (extract through `os.Root`), and small archives can expand enormously (limit the total bytes written, not the declared size).

## Exercise

`safeUpload` checks only the first bytes. Build a file that passes but is not a valid image, then fix the handler by decoding it.

Next: [Command and template injection](09-command-template.md)
