# pqfix

Your config is turning off post-quantum. pqfix turns it back on.

```
brew install sadiash/tap/pqfix
```

Or with Go 1.25 or later: `go install github.com/sadiash/pqfix/cmd/pqfix@latest`. Binaries for macOS, Linux and Windows are on the [releases page](https://github.com/sadiash/pqfix/releases).

OpenSSL 3.5 and later, Go 1.24 and later, and Caddy 2.10 and later offer the post-quantum group X25519MLKEM768 by default. An old curve list in a config file overrides that default, and so does an old AWS load balancer policy. pqfix finds those lines, rewrites them, and checks the result with a real TLS handshake.

**Warning:** nginx and HAProxy refuse to start if a curve list names X25519MLKEM768 and OpenSSL is older than 3.5. pqfix writes that name only when you pass `--openssl 3.5`. See [Will the fix break an older server?](#will-the-fix-break-an-older-server)

## What does it look like?

```
$ pqfix --openssl 3.5
deploy/nginx.conf:9  nginx/ssl-ecdh-curve  fixable
  ssl_ecdh_curve sets X25519:prime256v1:secp384r1, which leaves out X25519MLKEM768.
  - ssl_ecdh_curve      X25519:prime256v1:secp384r1;
  + ssl_ecdh_curve      X25519MLKEM768:X25519:prime256v1:secp384r1;
  Needs OpenSSL 3.5 or later.

1 finding: 1 fixable. Run pqfix --write to apply the fixable ones.

$ pqfix --write --openssl 3.5
--- a/deploy/nginx.conf
+++ b/deploy/nginx.conf
@@ -6,7 +6,7 @@
     ssl_certificate_key /etc/ssl/example.com.key;
     ssl_protocols       TLSv1.2 TLSv1.3;
     # Pinned curve list: this overrides OpenSSL's default groups.
-    ssl_ecdh_curve      X25519:prime256v1:secp384r1;
+    ssl_ecdh_curve      X25519MLKEM768:X25519:prime256v1:secp384r1;
 
     location / {
         proxy_pass http://app:8080;
pqfix: fixed 1 line in 1 file.
pqfix: some fixes need OpenSSL 3.5 or later.

$ pqfix verify example.com
pass         example.com:443  X25519MLKEM768
1 passed, 0 failed, 0 unreachable.
```

## What does it find?

| File | Setting | Fix |
| --- | --- | --- |
| Terraform | `ssl_policy` on an `aws_lb_listener` or `aws_alb_listener`, a policy default inside an expression, or an `ssl_policy` variable default, that is not a post-quantum policy | The policy's post-quantum twin, with the same protocols and ciphers. A policy without a twin gets `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`, or its FIPS version, and a warning naming what old clients lose |
| nginx | `ssl_ecdh_curve` without `X25519MLKEM768` | Puts `X25519MLKEM768` first on OpenSSL 3.5 or later; otherwise sets `auto` (see below) |
| nginx | `ssl_protocols` without `TLSv1.3` | Adds `TLSv1.3` |
| HAProxy | `curves` on `bind` or `server` lines, or `ssl-default-bind-curves` and `ssl-default-server-curves`, without `X25519MLKEM768` | Puts `X25519MLKEM768` first on OpenSSL 3.5 or later; otherwise removes the curve list (see below) |
| HAProxy | `ssl-max-ver`, `no-tlsv13` or `force-tlsv12` options that rule out TLS 1.3 | Allows TLS 1.3 |
| Caddy | `curves` in a `tls` block without `x25519mlkem768` | Puts `x25519mlkem768` first |
| Caddy | `protocols` with a maximum below `tls1.3` | Sets the maximum to `tls1.3` |
| Go | `CurvePreferences` without `tls.X25519MLKEM768` | Puts `tls.X25519MLKEM768` first |
| Go | `MaxVersion` below `tls.VersionTLS13` | Sets it to `tls.VersionTLS13` |
| Go | `go.mod` below Go 1.24 in a module that uses TLS | Reports it; you upgrade Go |

Post-quantum key exchange exists only in TLS 1.3. A server limited to TLS 1.2 gets nothing from a post-quantum curve, so pqfix checks the protocol settings too.

Each fix changes one line and keeps the rest of the line as it was.

pqfix never guesses. A value from a variable, a template or an environment variable is reported as `unresolved` and left alone.

## Will the fix break an older server?

**Not unless you tell pqfix your OpenSSL is 3.5 or later.** OpenSSL before 3.5 does not know the name X25519MLKEM768. If an nginx or HAProxy curve list names it, OpenSSL rejects the list, and the server refuses to start. Ubuntu 22.04 and 24.04 and Debian 12 ship OpenSSL 3.0.

So pqfix names X25519MLKEM768 only when you tell it the OpenSSL version is 3.5 or later, with `--openssl 3.5`. On the server itself, `--openssl local` reads the version from `nginx -V` and `haproxy -vv`. pqfix never reads the local version unasked, because the machine that runs pqfix, such as a CI runner, is often not the server. Otherwise it writes the safe fix:

- nginx: `ssl_ecdh_curve auto;`
- HAProxy: removes the `curves` option, or comments out the `ssl-default-*-curves` line.

The safe fix lets OpenSSL choose its own default groups. Those include X25519MLKEM768 from OpenSSL 3.5, so post-quantum turns on when the server's OpenSSL is upgraded. On older OpenSSL the server keeps working with classical groups.

Caddy before 2.10 also rejects the name `x25519mlkem768`. pqfix does not check the Caddy version.

## How do I use it?

```
pqfix [path]                  scan and print proposed fixes
pqfix --write [path]          apply the fixes and print a unified diff
pqfix --json [path]           print findings as JSON
pqfix --sarif [path]          print findings as SARIF for GitHub code scanning
pqfix --openssl 3.5 [path]    name X25519MLKEM768 in nginx and HAProxy fixes
pqfix verify host[:port] ...  check that servers pick X25519MLKEM768
```

`--write` refuses to run on a git tree with uncommitted changes, or outside git, unless you add `--force`. That way `git diff` shows every change and `git checkout` undoes it.

Exit codes for a scan: 0 for no findings, 1 for findings, 2 for an error. `verify` exits 1 if any host fails.

## How does verify work?

`pqfix verify` opens a TLS 1.3 connection that offers only X25519MLKEM768. A server without post-quantum support fails the handshake. A server with it completes the handshake, and pqfix prints the group.

```
pqfix verify --file hosts.txt     # one host per line, # starts a comment
pqfix verify --insecure localhost:8443   # skip certificate checks for test servers
```

Two AWS policies use ML-KEM-1024 alone, not X25519MLKEM768: the CNSA 2.0 FIPS policies. pqfix treats them as post-quantum and proposes them as the twins of the RFC 9151 policies. `verify` fails against them, because it offers only X25519MLKEM768.

## Can it run in GitHub Actions?

Yes. pqfix is listed in the [GitHub Marketplace](https://github.com/marketplace/actions/pqfix).

```yaml
permissions:
  contents: read
  security-events: write
  actions: read  # needed in private repos
steps:
  - uses: actions/checkout@v7
  - uses: sadiash/pqfix@v1
    with:
      fail-on-findings: "true"
```

The action builds pqfix, scans the repository and uploads the findings to code scanning.

A job that lists any permission loses all the others. Without `contents: read`, checkout fails in a private repo.

Code scanning in a private repo needs GitHub Advanced Security. Without it the upload fails. Set `upload-sarif: "false"` and use `fail-on-findings` or the `findings` output instead.

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | Folder to scan |
| `sarif-file` | `pqfix.sarif` | Where to write the SARIF report |
| `upload-sarif` | `true` | Upload the report to code scanning |
| `fail-on-findings` | `false` | Fail the job when pqfix finds anything |
| `openssl` | empty | The OpenSSL version your servers use, such as `3.5`. Empty means unknown, so findings propose the safe fix |

## What does it not cover?

GCP and Azure Terraform, Kubernetes ingress annotations, Apache, Envoy, Traefik, Java, Caddy JSON configs, nginx `ssl_conf_command Groups`, Caddy `tls_curves` on reverse proxies, and HAProxy crt-list files.

## What else exists?

- [hybridize](https://github.com/arferreira/hybridize) plans to rewrite code to hybrid post-quantum.
- [mosca](https://github.com/sultanbajamil/mosca) writes a patch file for post-quantum fixes.
- [Prowler](https://github.com/prowler-cloud/prowler) checks live AWS accounts, including load balancer TLS policies.

## Licence

Apache-2.0
