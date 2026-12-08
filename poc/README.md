# PoC: the scanner's "Port open but no TLS detected" hides a dead TLS port

Confirmed against `openshift/tls-scanner` at `df6f8d4`, built from its own
`Dockerfile.local` and run in a container with its bundled testssl.sh 3.2.2.

```sh
./scan-upstream.sh          # clone + docker build + scan with the real binary
./scan-upstream.sh rebuild  # force a rebuild of the scanner image
```

Or manually, just the scan engine on a specific port:

```sh
GODEBUG=tlsmlkem=0 ./tlspoc
docker run --network=host --rm -it ghcr.io/testssl/testssl.sh 127.0.0.1:18445
```

## The endpoints

`tlspoc` (`main.go`) serves tls with different groups configs, to be scanned by the upstream scanner.

As a twist and to replicate the original failure mode, `tlspoc` is run with `GODEBUG=tlsmlkem=0`. This has the effect of filtering out `ML-KEM` groups, potentially resulting in a completely empty group list.

| Port | Name | Info |
|---|---|---|
| 18443 | default | Should connect but lack `X25519MLKEM768` |
| 18444 | tlsref-modern | Should connect but lack `X25519MLKEM768` |
| 18445 | pqc-only | Should fail to connect because no group are available |
| 18446 | private | Should fail to connect because that group is not implemented |

## What the real scanner reports

```
== scanner verdict per port ==
  PORT   WHAT IT IS      STATUS         REASON                                        TLS VERSION
  18443  default         OK             TLS scan successful                           TLSv1.3
  18444  tlsref-modern   OK             TLS scan successful                           TLSv1.3
  18445  pqc-only        NO_TLS         Port open but no TLS detected                 N/A
  18446  private         NO_TLS         Port open but no TLS detected                 N/A

== junit ==
  18443  default         pqc     FAIL  TLS Compliance Failed pod 127.0.0.1 (127.0.0.1:18443): PQC: ML-KEM not supported (no x25519mlke
  18444  tlsref-modern   pqc     FAIL  TLS Compliance Failed pod 127.0.0.1 (127.0.0.1:18444): PQC: ML-KEM not supported (no x25519mlke
  18445  pqc-only        pqc     SKIP  pod 127.0.0.1 (127.0.0.1:18445): Port open but no TLS detected
  18446  private         pqc     SKIP  pod 127.0.0.1 (127.0.0.1:18446): Port open but no TLS detected
  18443  default         groups  FAIL  TLS Groups Check Failed pod 127.0.0.1 (127.0.0.1:18443): observed groups [prime256v1, secp384r1
  18444  tlsref-modern   groups  FAIL  TLS Groups Check Failed pod 127.0.0.1 (127.0.0.1:18444): observed groups [prime256v1, secp384r1
  18445  pqc-only        groups  SKIP  pod 127.0.0.1 (127.0.0.1:18445): Port open but no TLS detected
  18446  private         groups  SKIP  pod 127.0.0.1 (127.0.0.1:18446): Port open but no TLS detected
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

## Where this bites in the real runs

In build `2128263382480982016`,
`openshift-multus/multus-admission-controller` port 6443 is exactly the 18445
case:

- the webhook got `--tls-curve-preferences=4588` (see `deployments.json`)
- its image is built by a `Dockerfile.openshift` that sets `ENV GO111MODULE=off`,
  so the build runs in GOPATH mode, `go.mod`'s `go 1.26.0` line is never read,
  and the binary inherits the pre-1.24 GODEBUG baseline — `tlsmlkem=0`. The
  toolchain is Go 1.26 and ML-KEM is still off, in both directions
- the junit records `SKIP — Port open but no TLS detected`
- meanwhile `kube-apiserver-operator` logs `remote error: tls: handshake
  failure` against `multus-admission-controller.openshift-multus.svc:443` and
  the webhook logs `tls: no key exchanges supported by both client and server`
  from that same pod IP in the same second

So the `multus-validating-config.k8s.io` validating webhook is down for the
whole run and the scanner's verdict is "skipped". In the previous profile
(`2118115376393883648`, SecP384r1MLKEM1024) the same port was a FAIL —
`PQC: ML-KEM not supported`, observed groups `prime256v1, secp384r1, secp521r1,
X25519`, which is exactly Go's default list with ML-KEM removed. Port 18446
reproduces that older verdict. Adding the flag to a binary that cannot honour
it turned a FAIL into a SKIP.

The curve flag passes validation on startup because
`component-base/cli/flag/curves_flag.go` only checks `CurveID.String()`, a
static table that names 4588 whatever GODEBUG says. The group is dropped later,
at handshake time. So the process starts clean and then refuses everyone.

## Side results worth keeping

The other half of the multus symptom is the same binary's *client* — plain
`clientcmd.BuildConfigFromFlags`, no TLS tuning anywhere — being rejected by
the apiserver, which this profile restricts to 4588 (`kubeapiserver.json`,
`observedConfig.servingInfo.curvePreferences: [4588]`). `tlsmlkem=0` applies to
the whole process, so its ClientHello carries no ML-KEM either. Against 18444,
offering only classic groups:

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
