# mieru-dbby

An Apache-2.0 Go library and standalone multi-user proxy server: an independently authored, library-first evolution of Mieru, unaffiliated with the original project. Module `github.com/DobbyVPN/mieru-dbby`, package `mierudbby`, protocol baseline `v3.40.0`, product specification **1.1**.

Offline verification passes across all packages, including the specification’s cryptographic vectors, all 248 low-entropy codec combinations and eight corpus digests, and local TCP/UDP end-to-end tests under the race detector. Local tests exercise standard/deferred CONNECT, UDP ASSOCIATE, all four low-entropy modes, multi-user authentication, concurrent multiplexing, negative authentication and safe/legacy mismatch. The sanitized external v1.0 verifier summary reports 259 passing live cases (77 client-to-stock-server, 80 stock-client-to-candidate-server, 102 safe-UDP), with zero nonce reuse and zero protocol errors. That baseline report also records truncated 512 KiB loss cases. External v1.1 stock-peer verification and external DobbyVPN integration remain pending.

The two-room clean-room firewall admits only the approved behavioral specification and sanitized verifier reports. Upstream implementation, tests, documentation text, internal names, source-location references, and revision identifiers do not cross into the author room. This implementation was authored offline from [SPEC.md](docs/SPEC.md), [SPEC-delta-v1.1.md](docs/SPEC-delta-v1.1.md), and standard Go engineering knowledge. [UPSTREAM.json](UPSTREAM.json) records the baseline and intentional wire deviation; it contains no upstream revision hash.

TCP uses an independent implicit XChaCha20-Poly1305 nonce counter in each direction. Default UDP uses **U2a**: payload encryption uses the metadata nonce plus one, interpreted as a 192-bit big-endian integer. The derived nonce is omitted on wire. UDP nonce allocation uses **O(1)** retained memory: per-packet CSPRNG bytes are shaped first, then an instance-wide monotonic 64-bit counter is encrypted by an eight-round balanced Feistel permutation with a fresh 32-byte CSPRNG key. Its pseudorandom output occupies nonce bytes `[12:20]`, and the user hint is applied to `[20:24]`. Traffic-pattern prefixes touch at most `[0:12]`. Counters whose final four nonce bytes equal `0xffffffff` are consumed and retried, so the payload increment never changes the permuted counter bytes. The permutation is bijective: metadata/payload pairs cannot overlap another datagram within the instance. The allocator has 2^64 counter inputs, including inputs consumed by carry rejection; wrap fails closed. There is no packet reservation map. Independent instances cannot guarantee global uniqueness: with a fixed 12-byte prefix and hint, only 64 variable counter bits remain, so residual collision risk across independent senders remains.

The live allocator shares its counter across every user, direction and slot key in one `Client` or `Server`. Any one key therefore receives a subset of at most 2^64 allocated datagrams (at most 2^65 AEAD operations); carry-rejected inputs reduce that maximum. This instance bound also bounds each key without retaining per-key maps. The uniqueness argument is the permutation plus disjoint metadata/payload pairs, rather than a birthday estimate within one allocator. This is an allocation bound, not an independently certified cryptographic usage limit for the Feistel construction. Slot rollover does not reset the counter. Fixture-only `cipher.Allocator` limits do not govern live traffic. Independent instances using the same key retain the collision limitation above.


`UnsafeLegacyUDP` (JSON/TOML: `unsafeLegacyUDP`) deliberately restores the nonce reuse tracked by [enfein/mieru#338](https://github.com/enfein/mieru/issues/338), for compatibility testing only. It defaults to false. Both endpoints must select the same mode; there is no negotiation, probing, or fallback. Imports never enable this switch. Safe/legacy mismatch can authenticate control metadata while dropping every nonempty payload. Payload-free controls, SOCKS success, and provisional CONNECT success do not establish end-to-end interoperation.

Build with Go 1.26 or newer and start two local processes:

```sh
CGO_ENABLED=0 go build -o mieru-dbby ./cmd/mieru-dbby
./mieru-dbby server -config examples/server.toml
./mieru-dbby client -config examples/client.toml --socks-ready-file ./client-ready.json
# Equivalent JSON files: examples/server.json and examples/client.json.
# Flags before the role also work:
./mieru-dbby -config examples/client.json client
# In another terminal, send SIGTERM or SIGINT to request shutdown.
kill -TERM <pid>
```

The fixtures use synthetic credentials; replace them for deployment. The examples explicitly permit local destinations for demonstrations. Change both underlay bindings to `udp` to select safe U2a. Local SOCKS credentials are separate from transport-user credentials. The CLI defaults to loopback no-auth; a LAN listen address requires explicit local password authentication. The embedding bridge always defaults to randomly generated RFC 1929 credentials.

The CLI prints one readiness line, such as `MIERU_DBBY_READY {"version":1,"role":"client","socksAddress":"127.0.0.1:1080"}`. Server readiness lists all bound listeners. Readiness means local listeners are servicing input; verify upstream health by exchanging nonempty destination-confirmed challenge and response bytes. Ready files use POSIX mode `0600`; on Windows, access follows the directory ACL because Go `Chmod` only controls the read-only attribute. They are published as complete files using an atomic same-directory hard link with no-replace semantics, never overwrite an existing artifact, and are removed only while still owned by the process. `-shutdown-timeout 10s` bounds signal shutdown.

## Releases & Docker

Download prebuilt binaries from [GitHub Releases](https://github.com/DobbyVPN/mieru-dbby/releases).
Archives include the executable, license, README and example configurations for Linux
amd64, arm64, 386 and ARMv7, macOS amd64 and arm64, and Windows amd64.
Verify downloaded archives against `SHA256SUMS.txt`:

```sh
sha256sum --ignore-missing -c SHA256SUMS.txt
mieru-dbby version
# -version and --version also print the version, commit and build date.
```

Docker images are available for Linux amd64, arm64, and ARMv7.

```sh
docker pull ghcr.io/dobbyvpn/mieru-dbby:latest
```

Create `server.json` from `examples/server.json`. Replace the demonstration
credentials, review destination permissions, and set `server.listenAddress` to
`0.0.0.0` for Docker port forwarding. The container runs as UID/GID `65532:65532`;
ensure it can read the mounted configuration file.

```sh
docker run -d \
  --name mieru-dbby \
  --restart unless-stopped \
  --mount "type=bind,src=$PWD/server.json,dst=/etc/mieru-dbby/server.json,readonly" \
  -p 8964:8964/tcp \
  ghcr.io/dobbyvpn/mieru-dbby:latest
```

Match the published TCP or UDP ports to your server configuration. The Release workflow is the sole automated publisher: its repository-wide concurrency group serializes exact-tag and alias writes, and the publication script accepts only its `publish` job. Exact-tag reruns skip identical digests and refuse existing differing content; every push checks the resulting remote digest.

This is workflow-level exclusion, **not registry-side atomic compare-and-swap or immutable GHCR tags**. `skopeo copy` writes tags unconditionally. An independent registry writer can race the check and be overwritten before verification, or replace a tag after verification. Exclusive registry write authority is an external administrative precondition; the workflow cannot enforce or verify it. Package administrators must [configure GHCR access](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility) to grant Actions write access only to this repository, remove inherited/user/team write grants and other publishing credentials, and keep `packages: write` exclusive to this workflow's publication job. Administrators remain able to change those permissions. Pin a manifest digest when registry-level identity is required.

Build-metadata SemVer releases receive exact tags only and never move rolling aliases. Dry runs execute non-mutating artifact, remote-tag, alias, image-metadata and digest checks. Preflight requires repository contents write permission to see draft releases and fails if push access is unavailable; publication repeats it before writing. Release image timestamps use the commit's `SOURCE_DATE_EPOCH`; runtime images include license, provenance and builder `go version` evidence. CI and releases share a container lifecycle smoke test and a packaged client/server application exchange. Releases execute it on amd64, arm64 and ARMv7 (ARM execution uses QEMU on the amd64 runner).

```sh
docker logs mieru-dbby
docker stop --time 15 mieru-dbby
```

For production deployments, pin an exact release tag or image digest. Stable
releases provide both `vX.Y.Z` and `X.Y.Z` tags, plus `X.Y`, `X` and `latest` aliases
when they are the newest stable release in that scope. Prereleases receive only
exact tags. SemVer build metadata keeps `+` in binary versions and release names;
Docker tags replace it with `_`.

Pushing a strict `v`-prefixed SemVer tag starts the release workflow. To verify an
existing tag without publishing, run the **Release** workflow manually with
`dry_run: true` (the default). Manual publication requires dispatching from `main`
with `dry_run: false`. Builds and the container readiness, TCP and SIGTERM smoke
test must pass before publication. Authentication uses only `GITHUB_TOKEN`;
the repository must have permission to publish GHCR packages. Make the package
public after its first publication to allow anonymous pulls.

## Library usage

A library client:

```go
package main

import (
    "context"
    "io"
    "log"
    "os"
    "time"
    mieru "github.com/DobbyVPN/mieru-dbby"
)

func main() {
    c, err := mieru.NewClient(mieru.ClientConfig{
        Username: "alice", Password: "test-only",
        Servers: []mieru.Endpoint{{Host: "127.0.0.1", Ports: []mieru.PortSpec{{Port: 8964, Network: "tcp"}}}},
    })
    if err != nil { log.Fatal(err) }
    defer c.Close()
    ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
    defer cancel()
    conn, err := c.Dial(ctx, "tcp", "example.com:80")
    if err != nil { log.Fatal(err) }
    defer conn.Close()
    conn.SetDeadline(time.Now().Add(10*time.Second))
    if _, err = io.WriteString(conn, "GET / HTTP/1.0\r\nHost: example.com\r\n\r\n"); err != nil { log.Fatal(err) }
    if _, err = io.Copy(os.Stdout, conn); err != nil { log.Print(err) }
}
```

A library server:

```go
s, err := mieru.NewServer(mieru.ServerConfig{
    ListenAddress: "127.0.0.1",
    Ports: []mieru.PortSpec{{Port: 8964, Network: "tcp"}, {Port: 8964, Network: "udp"}},
    Users: []mieru.User{{Name: "alice", Password: "test-only", AllowLoopbackIP: true}},
})
if err != nil { return err }
defer s.Close()
// ctx controls the server lifetime; cancellation aborts Serve.
return s.Serve(ctx)
```

The example enables `AllowLoopbackIP` so both `c.ListenPacket(ctx)` and the local SOCKS UDP relay can send their initial UDP ASSOCIATE request for `0.0.0.0:0`. Set it per user; `AllowPrivateIP` alone does not permit that request. The following end-to-end permission matrix is tested over TCP and safe UDP underlays through the local SOCKS bridge:

| AllowLoopbackIP | AllowPrivateIP | Initial UDP ASSOCIATE `0.0.0.0:0` |
|---|---|---|
| false | false | Refused |
| false | true | Refused |
| true | false | Allowed |
| true | true | Allowed |

Association permission does not replace the per-datagram `Policy` hook described below.

For graceful shutdown, run `Serve` in an owner goroutine with a separate lifetime context, call `WaitReady(ctx)`, and call `Shutdown(deadlineCtx)` when the owner receives its stop signal. `SetUsers` validates and publishes a complete immutable registry; invalid reloads preserve the prior registry. Established sessions retain their user/key/policy snapshot.

For DobbyVPN-style protected sockets and a proxy address available before `Open`:

```go
// ctx carries socket-protection values. The caller owns the returned cleanup.
func newAdapter(ctx context.Context, cfg mieru.ClientConfig, suppliedTransport mieru.Transport) (*localsocks.Bridge, func(), error) {
    cfg.Transport = suppliedTransport
    c, err := mieru.NewClient(cfg)
    if err != nil { return nil, nil, err }
    b, err := localsocks.New(ctx, c, localsocks.Options{Transport: suppliedTransport})
    if err != nil { c.Close(); return nil, nil, err }
    closeAdapter := func() { b.Close(); c.Close() }
    proxyAddress := b.ProxyAddress() // user:password@127.0.0.1:<reserved port>
    _ = proxyAddress                // give this to the device before Open
    if err = b.Open(); err != nil { closeAdapter(); return nil, nil, err }
    if err = b.WaitReady(ctx); err != nil { closeAdapter(); return nil, nil, err }
    return b, closeAdapter, nil
}
```

Import `github.com/DobbyVPN/mieru-dbby/localsocks`. The caller keeps the returned bridge live and calls `closeAdapter` when the device stops. Construction reserves the listener; `Open` serves that same socket. `Credentials` returns the random local credentials. UDP ASSOCIATE reserves a loopback relay, completes its remote handshake before reporting success, and sends every reply from that relay socket. The TCP control connection owns the relay lifetime. Empty datagrams remain datagrams. `UpstreamIPs`, `IPv6Unavailable`, and cancellable `WaitReady` support adapter probing; external DobbyVPN/tun2socks integration has not been tested.

All socket creation goes through the selected `Transport` hooks; nil hooks use `net.Dialer`, `net.ListenConfig`, and `net.DefaultResolver`. Hooks must honor cancellation and own cleanup on failure. Context values survive derived deadlines and lifetime contexts. `UpstreamIPsContext(ctx)` resolves only configured upstream hosts through the injected resolver and refreshes the bypass cache. Literal upstream addresses are available immediately. The bypass cache holds at most 1,024 addresses, always retaining addresses used by active underlays, including across DNS refreshes. Destination domains are sent to the remote server without local resolution.

`Dial` runs CONNECT immediately in standard mode. Cancellation before remote handshake completion aborts the session and returns the context error. After successful handshake the connection is independent of that operation context. `HandshakeNoWait` defers the request until the first application write, combining that request with initial data; a read-first application waits for a write. Application reads consume the real reply internally. A local provisional CONNECT reply is not a health result. UDP association is never deferred by this option. Read deadlines apply to the session. A TCP session write deadline bounds waiting for the shared frame lock and frame preparation. Once a frame starts, only the connection-wide 10-second write timeout applies, allowing that frame to finish without tearing down sibling sessions. A local SOCKS client may half-close upload while download drains; after that FIN, each received download chunk renews a one-minute idle timeout. The tunnel has no write-half-close message: the local FIN does not deliver EOF to the destination. A destination that waits for upload EOF before responding can therefore stall until the idle timeout; use an application request length or delimiter when possible. A deferred first-write timeout before any request commitment preserves the CONNECT request for retry after resetting the deadline. Partial commitment ends the session.

`ListenPacket(ctx)` returns a packet-over-stream association. `ListenPacketWithOptions(ctx, mieru.PacketOptions{AllowDomainAddresses:true})` additionally accepts typed domain-form source addresses (`mieru.Addr` implements `net.Addr`). `WriteTo` supports IPv4, IPv6, and domain destinations. Empty payloads return zero with no error. A short read buffer consumes one entire packet and returns `io.ErrShortBuffer`. Headers and framing must fit 65,535 bytes together. A deadline error before any frame bytes are accepted can be retried after resetting the deadline. An interrupted partial frame closes that association, so a retry cannot reinterpret the remaining bytes as a new frame.

Native loaders accept the configuration object itself; CLI files use the `client`/`socks` or `server` envelope shown in [examples](examples/). Durations are Go duration strings such as `"10s"`. Unknown fields, duplicate JSON keys, duplicate/conflicting TOML definitions, invalid enums, and invalid credentials are errors. Traffic-pattern scalar pointers preserve unset versus explicit zero/false. Every unset pattern field is generated even without an explicit pattern; seed zero is deterministic.

The dependency-free TOML parser supports tables, arrays of tables, quoted/literal strings, decimal integers, booleans, single-line arrays and inline tables, dotted/quoted keys, and comments. Multiline strings/arrays, floats, dates, numeric separators and nondecimal integers are explicitly unsupported. It supports the complete native configuration model and supplied examples. Files are limited to 1 MiB and JSON nesting to 32. Native exporters are not provided.

Compatibility imports use only the standard library and plain model types:

```go
import "github.com/DobbyVPN/mieru-dbby/compat"

clientCfg, err := compat.FromUpstreamClientJSON(clientJSON)
serverCfg, err := compat.FromUpstreamServerJSON(serverJSON)
profileCfg, err := compat.FromUpstreamClientJSONProfile(clientJSON, "work")
linkCfg, err := compat.FromMieruURI("mieru://Ci0KAXASEgoFYWxpY2USCXRlc3Qtb25seRoSCgkxOTIuMC4yLjIaBQiERhACMAESAXAYhUYguAg=")
queryCfg, err := compat.FromMierusURI("mierus://alice:test-only@192.0.2.2?profile=p&port=8964&protocol=TCP")
```

Check each returned error before using its configuration. Simple imports select the active profile, retain optional transport-field presence, and ignore known CLI settings without opening sockets. They reject unknown fields and malformed protobuf wire input. Binary links use standard padded Base64 with no protobuf runtime. Export/CLI-sidecar round trips are not offered. Importing UDP never opts into unsafe legacy cryptography. Nonempty egress-proxy chaining and dialer sections are unsupported.

The default egress check rejects loopback and unspecified IPs unless `AllowLoopbackIP` is enabled, and private and link-local unicast/multicast IPs unless `AllowPrivateIP` is enabled. This includes cloud metadata addresses such as `169.254.169.254`. The baseline domain-name policy checks the listed localhost names before DNS, rather than automatically denying every private DNS answer. The usual UDP ASSOCIATE request for `0.0.0.0:0` requires `AllowLoopbackIP`. Inner datagrams retain the baseline private/loopback policy, while unspecified and link-local resolved addresses are checked for every command and datagram. Use a per-datagram `Policy` hook (`ServerConfig.Policy`) for strict per-packet private/loopback egress filtering; the hook receives each original destination and each resolved address. Static DNS hosts and dual-stack preferences are supported. Quotas count session-stream upload/download bytes, including SOCKS and inner framing, once per logical transfer; outer padding/encryption and retransmissions are excluded. Admission rejects when whole MiB over a rolling interval exceeds a configured quota. Users without quotas retain cumulative metrics without quota history. Quota-bearing users keep a fixed 128-bucket ring (4 KiB of bucket values per user), covering the longest configured interval. Bucket width is `ceil(longest interval in seconds / 127)`, independent of traffic volume. Validation requires that width to be at most 5% of the shortest configured interval: mixing 1-day and 6-day quotas is supported; 1-day and 7-day (or 3,660-day) quotas is rejected. A single 3,660-day quota remains supported. Thus newly recorded dense traffic expires less than 5% of any configured window late, with no early expiry. Each bucket retains its first occupied second separately and coalesces later traffic at its latest occupied second: sparse one/two-second buckets expire exactly, while dense boundary buckets conservatively delay expiry by less than one bucket width. Quota checks examine at most 128 buckets per configured window (64 windows maximum). Changing window sizes preserves existing charges, including any previous coarsening until those samples expire. Switching to unlimited clears quota history while preserving metrics; enabling quotas starts tracking subsequent traffic. Quota days are limited to 3,660; at most 8,192 identities are tracked, counting current users and removed users with live sessions. Removed identities are pruned when their last session releases its accounting reference.

Resource capacities are finite; these are capacity bounds, **not measured RSS claims**:

| Resource | Client default / ceiling | Server default / ceiling |
|---|---:|---:|
| Underlays | 32 / 512 configurable | 512 / 512 accepted TCP; at most 1,024 UDP bindings |
| Sessions, including closed streams retaining unread bytes or egress cleanup | 256 / 1,024 | 1,024 / 1,024 |
| Pending dials / handshakes | 256 | 256 |
| Retained payload budget | 128 MiB | 256 MiB |
| Per-session receive / charged send budgets | 4 MiB each | 4 MiB each |
| Receive / outstanding segments | 4,096 each | 4,096 each |
| Pending send segments | 1,024 | 1,024 |
| Accept backlog setting | 64 | 64 |
| Replay capacity per generation and transport | 65,536 | 4,194,304 |
| Recently closed UDP sessions per listener | — | 65,536, retained for 4 minutes |
| Users / normalized bindings / quotas per user | — / 1,024 / — | 4,096 / 1,024 / 64 |
| Remembered UDP destinations per association | — | 1,024 |

Replay capacity zero explicitly disables that cache; other zero capacity settings select defaults. Negative or over-ceiling values are rejected. `MaxSessionRecvBytes` must be at least 32,768 bytes; an incoming record or outgoing reservation larger than the per-session or aggregate capacity fails immediately. Receive and charged send limits are independent. UDP future fragments use at most half the receive limit, independent of either peer’s MTU. UDP send reservations and future fragments together use at most half the aggregate budget, preserving capacity for contiguous input and ACK progress. Idle underlays that cannot ever be selected again (multiplexing off, exhausted volume, or aged UDP key) are reclaimed on new-session demand and count against `MaxUnderlays` until socket closure completes; active sessions and the normal disabled-underlay retirement interval retain their ownership. UDP packet intake is serialized per listening socket, with a 1,501-byte buffer to detect oversized input. TCP proxy workers acquire backlog capacity after reading a complete SOCKS request, then hold it until a successful reply or setup termination. Waiting workers remain bounded by the session limit and cancel with their sessions; the TCP reader can continue reading frames for other sessions. UDP reserves backlog capacity before admitting an OPEN. The initial TCP authentication deadline bounds opening-payload admission. Exhausted global TCP session capacity receives a status-1 close; UDP admission drops the request for retry. TCP receive backpressure stalls the entire multiplexed underlay; freeing shared payload capacity wakes blocked receivers and writers across sessions. Initial TCP authentication, first-record validation, admission and failure discard share an absolute 10-second budget, including when the idle timeout is disabled. Authenticated connections rearm ordinary read timeouts when no idle expiry is configured. Unexpected TCP, UDP or local SOCKS listener failure terminates the owning service and makes the CLI exit nonzero; `Bridge.Wait()` reports listener failures. There is no goroutine per unadmitted datagram. Workers are one reader per underlay, one scheduler per UDP session, one proxy handler and one copying/packet worker per server session, one CLI bridge accept loop and at most 256 bridge handlers, plus at most two relay workers per admitted local association, one socket-cancellation worker per running server, one cancellation worker per local bridge, and per-operation context-cancellation callbacks. Cancellation callbacks are joined when stopped; each periodic maintenance worker owns its ticker and lifetime. Metrics snapshots are synchronous; automatic periodic reporting is disabled. Egress resolution and sockets use a session context; admission capacity remains held until egress cleanup and readable-byte draining finish. On a clean remote CONNECT close, queued upload bytes have up to 10 seconds to drain to egress. `Bridge.CloseContext(ctx)` starts owner-managed cleanup and bounds only the caller’s wait; cleanup continues after context expiry, and a later `Close` joins it. `Close` waits for owned workers; `Shutdown(ctx)` drains sessions and waits for close completion within its context budget, then aborts remaining work.

Each UDP server listener retains closed `(peer, sessionID)` tombstones independently of the nonce replay cache. Tombstones and active sessions share a 65,536-entry bound; new opens are deferred at capacity until tombstones expire. Delayed opens for a retained pair are dropped. Authenticated close requests still receive the orphan close response.

For capacity accounting let `S` be admitted sessions, `U` admitted underlays, `R` replay capacity, `E ≤ 1024` remembered endpoints per association. Retained payload is bounded by `min(instanceBudget, 2 × MaxSessionRecvBytes × S)`; send buffers are charged at three times plaintext size for retained expansion/ciphertext. Additional storage consists of **4R replay entries** (two transports × two generations, tags capped at 128 bytes), **up to 65,536 tombstones per server UDP listener**, **constant nonce-generator state per instance**, **S × (4096 receive + 4096 outstanding + 1024 pending segment slots)**, **E header entries per association** (headers at most 262 bytes), **128 fixed buckets per quota-bearing identity**, per-instance user/binding tables, and bounded per-worker frame/copy scratch space. Each quota bucket contains 32 bytes of values (first/last occupied seconds and two byte totals); unlimited users allocate no bucket ring. Go map/slice growth, allocator overhead and goroutine stacks add runtime-dependent overhead to these explicit slot bounds; they are separate from the retained-payload budget. Replay caches can dominate memory at the server default; quota bucket storage stays at 4 KiB per quota-bearing identity regardless of duration.

Version 1.1 UDP close rejects new writes, drains accepted outgoing data and waits for its acknowledgments before sending close. Close requests retain their sequence across at most three transmissions and cannot be retired by cumulative data ACKs. Incoming close waits for receive gaps within the specified grace period; readable bytes drain before EOF, and a persistent gap returns an error matching `io.ErrUnexpectedEOF`. Authenticated requests for removed sessions receive a best-effort close response. Explicit application close discards unread inbound bytes and releases client admission after outgoing drain completes; remote close preserves readable bytes until the application reads or closes. TCP retains ordered data-before-close writing. Baseline v1.0 peers can still expose their old short-clean-EOF tail-loss limitation; an application byte count/digest remains the delivery check.

Hardening regressions cover silent/partial TCP authentication, blocked session egress, no-quota overflow, shared-budget wakeups, bounded upstream IPs, replay source ownership across cache rotation, one-MiB gap recovery/expiry, terminal error propagation through the local SOCKS bridge, and dropped/racing close responses. Delta regression tests cover close/data/ACK loss with an injected clock, zero-window stalls and recovery, reader backpressure, orphan closes, retry exhaustion at 20 sends, exact RTT/RTO values, fast retransmit, credential slice ownership, cipher failure rollback and pattern/clone isolation. Lifecycle tests run 100 active service generations, 100 failed/cancelled startup generations, 100 bridge cycles, repeated synchronous metrics/user reconfiguration, and joined cancellation callbacks.

Live loopback CONNECT tests transfer exactly 524,288 bytes in each direction over default safe UDP with deterministic 5% loss in each direction: one packet is dropped per block of 20, with a fixed hash selecting each block’s position. Ten race-detector repetitions per direction delivered matching digests with no truncation and no metadata/payload nonce overlap. A fixed every-20th schedule can repeatedly erase the same sequence in a retry batch; persistent loss is covered by explicit truncation/error tests and is not reported as complete delivery. These are correctness tests, not throughput or footprint measurements.

| Underlay | Application | Candidate ↔ candidate | Stock baseline in either role |
|---|---|---|---|
| TCP | CONNECT | Local end-to-end PASS | v1.1 external verification pending |
| TCP | UDP ASSOCIATE | Local end-to-end PASS | v1.1 external verification pending |
| Safe U2a UDP (default) | CONNECT | Local end-to-end PASS | Intentionally incompatible for nonempty payloads |
| Safe U2a UDP (default) | UDP ASSOCIATE | Local end-to-end PASS | Intentionally incompatible for nonempty payloads |
| Explicit legacy UDP | CONNECT | Local end-to-end PASS | v1.1 external verification pending; unsafe opt-in required |
| Explicit legacy UDP | UDP ASSOCIATE | Not exercised | v1.1 external verification pending; unsafe opt-in required |

No stock binary, reference implementation, or external network was accessed in the author room. Updated stock comparisons and raw external verifier verdicts remain external acceptance work.

| Metric | Measurement |
|---|---|
| Tracked files | 85 |
| Production Go files | 26 |
| Go test files | 34 |
| Python release-policy tests | 16 |
| Go source lines (excluding tests and vendor) | 7645 |
| Top-level tests | 162 |
| Binary size | 6,384,123 bytes (6.09 MiB) |
| Idle RSS | **not measured** |
| RSS at stated concurrency | **not measured** |
| Goroutine count under load | **not measured** |
| Throughput | **not measured** |
| RTT / handshake latency | **not measured** |
| Impaired-UDP delivery | **not measured** |
| Completed 30-minute localhost soak | Linux/amd64, Go 1.27.3: 98.80 GiB reported verified; TCP counter 95.29 GiB, safe `U2a` UDP counter 3.44 GiB; 0 errors; client RSS 21–24 MiB; clean exit 0 in 13 ms |

Refresh these exact file/test counts with `python3 scripts/update_metrics.py`; CI verifies them with `--check`. Source lines count physical newline-terminated lines in repository `*.go` files, excluding tests and vendor. Tests count top-level `Test…` functions across all packages; subtests are additional. Binary measured on 2026-12-11, Linux/amd64, Go 1.27.3, using `go build -mod=vendor -o mieru-dbby ./cmd/mieru-dbby`, default build/link flags, with CGO enabled and no workload. The soak row reports the completed run supplied with the release findings; the aggregate and transport counters are reported independently. Hardware, build flags, codec and direction split were not supplied for that run. Other load/performance metrics remain unmeasured.

Any future measurement must state hardware, OS, Go version, build options, load, directions, codec/transport and test date. No upstream footprint or performance claims are reproduced.

Dependencies are pinned in `go.mod` and `go.sum`: `golang.org/x/crypto v0.61.0` and `golang.org/x/sys v0.51.0`. Standard Go commands resolve these pinned dependencies for a fresh checkout. The optional `vendor/` directory is gitignored; a locally populated vendor tree supports offline builds.

Standard build and test commands:

```sh
go vet ./...
go build ./...
CGO_ENABLED=0 go build ./...
go test -race ./...
```

When a local vendor tree is present, these commands use it automatically. For strict offline verification, set `GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local` and supply `-mod=vendor` explicitly; add `-count=1` to rerun tests without cached results.
