# PoC: the scanner's "Port open but no TLS detected" hides a dead TLS port

Confirmed against the real scanner, not a reimplementation:
`openshift/tls-scanner` at `df6f8d4` (main), built from its own
`Dockerfile.local` and run in a container with its bundled testssl.sh 3.2.2.

```sh
./scan-upstream.sh          # clone + docker build + scan with the real binary
./scan-upstream.sh rebuild  # force a rebuild of the scanner image
```

`tlspoc` (this directory's `main.go`) is just the five servers; everything that
produces a verdict is the upstream scanner.

## The endpoints

Five servers on 127.0.0.1 whose TLS config we control:

| Port | Config | Stands for |
|---|---|---|
| 18443 | no `CurvePreferences` | component with no curve flag rendered |
| 18444 | `[X25519MLKEM768]` | correctly plumbed `--tls-curve-preferences=4588` |
| 18445 | `[CurveID(0xfe01)]` — unimplemented | **multus webhook: flag set to a group the binary does not implement** |
| 18446 | `[P-256,P-384,P-521,X25519]` | pre-1.24 binary serving its defaults |
| 18447 | plaintext HTTP | control: genuinely not a TLS port |

18445 uses an unassigned group id rather than 4588 so the "my crypto stack has
never heard of this id" state reproduces on any Go, including the 1.26 you are
probably building with. Inside `crypto/tls` the effect is identical: the
configured list intersects the implemented list to nothing.

## What the real scanner reports

```
PORT   WHAT IT IS      STATUS    REASON                         TLS VERSION
18443  default-groups  OK        TLS scan successful            TLSv1.3
18444  pqc-only        OK        TLS scan successful            TLSv1.3
18445  unnegotiable    NO_TLS    Port open but no TLS detected  N/A
18446  classic-only    OK        TLS scan successful            TLSv1.3
18447  plaintext       NO_TLS    Port open but no TLS detected  N/A

junit: tests=10 failures=3 skipped=4
  18445 unnegotiable  pqc     SKIP  Port open but no TLS detected
  18445 unnegotiable  groups  SKIP  Port open but no TLS detected
  18447 plaintext     pqc     SKIP  Port open but no TLS detected
  18447 plaintext     groups  SKIP  Port open but no TLS detected
  18446 classic-only  pqc     FAIL  PQC: ML-KEM not supported
  18446 classic-only  groups  FAIL  observed groups [prime256v1, secp384r1, secp521r1, X25519]
```

A TLS endpoint that refuses every key exchange gets byte-identical treatment to
a plaintext port. It cannot produce a failure, by construction.

## Why, in four steps

1. testssl.sh's optimal-protocol pre-check gets a fatal alert for every
   handshake it tries and concludes
   `127.0.0.1:18445 doesn't seem to be a TLS/SSL enabled server`. The scanner
   runs it with `--warnings off` (`internal/scanner/scanner.go:405`) so this is
   silent; no protocol or cipher findings come back.
2. `internal/scanner/scanner.go:486` keys the verdict solely on that:
   ```go
   if len(portResult.TlsVersions) > 0 || len(portResult.TlsCiphers) > 0 {
       portResult.Status = StatusOK
   } else {
       portResult.Status = StatusNoTLS
       portResult.Reason = "Port open but no TLS detected"
   }
   ```
3. `internal/scanner/pqc.go:11` — `SkipUnscannable` lists `StatusNoTLS`, so the
   port is deemed not worth asserting on.
4. `internal/output/junit.go:254` turns any status other than `StatusOK` into a
   skip string, and line 297 emits `<skipped>` when a workload has no scanned
   endpoint left. No failure path exists.

The information needed to tell the two apart was on the wire the whole time.
During the scan of 18445 the server logged three
`tls: no key exchanges supported by both client and server`, i.e. testssl sent
TLS 1.3 ClientHellos and got fatal alerts back. With `tlspoc` running, the
discriminator is one command:

```
$ openssl s_client -connect 127.0.0.1:18445 -groups X25519MLKEM768:P-256 </dev/null
  ssl/tls alert handshake failure ... SSL alert number 40
  SSL handshake has read 7 bytes          <- a 7-byte TLS alert record

$ openssl s_client -connect 127.0.0.1:18447 -groups X25519MLKEM768:P-256 </dev/null
  tls_validate_record_header:wrong version number
  SSL handshake has read 5 bytes          <- "HTTP/" misread as a record header
```

A server that answers a ClientHello with a TLS alert **is** a TLS server.

## Suggested fix

Before settling on `StatusNoTLS`, send one ClientHello and look at the first
byte of the reply. `0x15` (alert) or `0x16` (handshake) means the port speaks
TLS, and the result should be a failure — "TLS endpoint negotiates zero groups"
— not a skip. Everything else keeps today's `NO_TLS`. Roughly 20 lines next to
the check in `scanner.go`, no testssl change needed.

Unrelated but noticed while reading: the README documents `MTLS_REQUIRED`,
`FILTERED`, `CLOSED`, `TIMEOUT` and `ERROR` statuses that no longer exist in
`internal/scanner/types.go` — the only statuses the code can emit are `OK`,
`NO_TLS`, `LOCALHOST_ONLY`, `NO_PORTS` and `PROBE_PORT`.

## Where this bites in the real runs

In build `2128263382480982016`,
`openshift-multus/multus-admission-controller` port 6443 is exactly the 18445
case:

- the webhook got `--tls-curve-preferences=4588` (see `deployments.json`)
- the binary predates Go 1.24, so 4588 is not a group it implements
- the junit records `SKIP — Port open but no TLS detected`
- meanwhile `kube-apiserver-operator` logs `remote error: tls: handshake
  failure` against `multus-admission-controller.openshift-multus.svc:443` and
  the webhook logs `tls: no key exchanges supported by both client and server`
  from that same pod IP in the same second

So the `multus-validating-config.k8s.io` validating webhook is down for the
whole run and the scanner's verdict is "skipped". In the previous profile
(`2118115376393883648`, SecP384r1MLKEM1024) the same port was a FAIL —
`PQC: ML-KEM not supported` — because the binary still answered on classic
curves. Port 18446 reproduces that older verdict exactly. Fixing the plumbing
made the finding quieter.

## Side results worth keeping

The other half of the multus symptom is the pre-1.24 *client* being rejected by
a strict server. Against 18444, offering only classic groups:

```
$ openssl s_client -connect 127.0.0.1:18444 -groups P-256:P-384:P-521:X25519 </dev/null
  ssl/tls alert handshake failure ... SSL alert number 40
```

That path never reads a flag, which is why it is the evidence that the multus
image's toolchain, not its flag handling, is the problem.

18443 is a stock Go 1.26 server with nothing configured, and the scanner
reports its groups as exactly the seven-group list seen on 29 of the 37 failing
endpoints in the run: `SecP256r1MLKEM768, X25519MLKEM768, SecP384r1MLKEM1024,
prime256v1, secp384r1, secp521r1, X25519`. That confirms the "set A = Go 1.26
default" fingerprint used in the triage.
