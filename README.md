# mieru-dbby

An Apache-2.0 Go library and standalone multi-user proxy server: an independently authored, library-first evolution of Mieru, unaffiliated with the original project. Module `github.com/DobbyVPN/mieru-dbby`, package `mierudbby`, protocol baseline `v3.40.0`, product specification **1.1**.

Offline verification passes across all packages, including the specification’s cryptographic vectors, all 248 low-entropy codec combinations and eight corpus digests, and local TCP/UDP end-to-end tests under the race detector. Local tests exercise standard/deferred CONNECT, UDP ASSOCIATE, all four low-entropy modes, multi-user authentication, concurrent multiplexing, negative authentication and safe/legacy mismatch. The sanitized external v1.0 verifier summary reports 259 passing live cases (77 client-to-stock-server, 80 stock-client-to-candidate-server, 102 safe-UDP), with zero nonce reuse and zero protocol errors. That baseline report also records truncated 512 KiB loss cases. External v1.1 stock-peer verification and external DobbyVPN integration remain pending.

The two-room clean-room firewall admits only the approved behavioral specification and sanitized verifier reports. Upstream implementation, tests, documentation text, internal names, source-location references, and revision identifiers do not cross into the author room. This implementation was authored offline from [SPEC.md](docs/SPEC.md), [SPEC-delta-v1.1.md](docs/SPEC-delta-v1.1.md), and standard Go engineering knowledge. [UPSTREAM.json](UPSTREAM.json) records the baseline and intentional wire deviation; it contains no upstream revision hash.

TCP uses an independent implicit XChaCha20-Poly1305 nonce counter in each direction. Default UDP uses **U2a**: payload encryption uses the metadata nonce plus one, interpreted as a 192-bit big-endian integer. The derived nonce is omitted on wire. UDP nonce allocation uses **O(1)** retained memory: per-packet CSPRNG bytes are shaped first, then an instance-wide atomic even counter occupies nonce bytes `[12:20]`, and the user hint is applied to `[20:24]`. The counter starts at a CSPRNG-selected even offset in the lower half of its range and steps by two, allowing at least 2^62 datagrams before exhaustion. Traffic-pattern prefixes touch at most `[0:12]`. A payload increment either leaves the even counter unchanged or carries into the next odd counter, so no metadata/payload pair can overlap another datagram within the instance. There is no packet reservation map or practical instance lifetime ceiling. Counter wrap fails closed. Independent processes cannot guarantee global uniqueness: with a fixed 12-byte prefix and hint, only the randomly offset 64-bit counter remains variable, so residual collision risk across independent senders remains.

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

The CLI prints one readiness line, such as `MIERU_DBBY_READY {"version":1,"role":"client","socksAddress":"127.0.0.1:1080"}`. Server readiness lists all bound listeners. Readiness means local listeners are servicing input; verify upstream health by exchanging nonempty destination-confirmed challenge and response bytes. Ready files are owner-only, published atomically, never overwrite an existing artifact, and are removed only while still owned by the process. `-shutdown-timeout 10s` bounds signal shutdown.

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
    Users: []mieru.User{{Name: "alice", Password: "test-only"}},
})
if err != nil { return err }
defer s.Close()
// ctx controls the server lifetime; cancellation aborts Serve.
return s.Serve(ctx)
```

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

`Dial` runs CONNECT immediately in standard mode. Cancellation before remote handshake completion aborts the session and returns the context error. After successful handshake the connection is independent of that operation context. `HandshakeNoWait` defers the request until the first application write, combining that request with initial data; a read-first application waits for a write. Application reads consume the real reply internally. A local provisional CONNECT reply is not a health result. UDP association is never deferred by this option. Connection deadlines use standard `net.Conn` semantics.

`ListenPacket(ctx)` returns a packet-over-stream association. `ListenPacketWithOptions(ctx, mieru.PacketOptions{AllowDomainAddresses:true})` additionally accepts typed domain-form source addresses (`mieru.Addr` implements `net.Addr`). `WriteTo` supports IPv4, IPv6, and domain destinations. Empty payloads return zero with no error. A short read buffer consumes one entire packet and returns `io.ErrShortBuffer`. Headers and framing must fit 65,535 bytes together.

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

The default private/loopback egress check applies to the SOCKS request destination unless the authenticated user explicitly permits it. The baseline domain-name policy checks the listed localhost names before DNS, rather than automatically denying every private DNS answer. For UDP ASSOCIATE with `0.0.0.0:0`, only that SOCKS request destination is checked by default: inner datagrams can target private or loopback addresses. Use a per-datagram `Policy` hook (`ServerConfig.Policy`) for strict per-packet private/loopback egress filtering; the hook receives each original destination and each resolved address. Static DNS hosts and dual-stack preferences are supported. Quotas count session-stream upload/download bytes, including SOCKS and inner framing, once per logical transfer; outer padding/encryption and retransmissions are excluded. Admission rejects when whole MiB over a rolling interval exceeds a configured quota. Users without quotas retain cumulative metrics without quota history. Quota-bearing users keep rolling minute aggregates covering the longest configured interval; each bucket retains second totals so every simultaneous window expires its boundary bytes at the exact second. History is pruned as time advances, with no active-second limit or synthetic overflow lockout. Switching to unlimited clears quota history while preserving metrics; enabling quotas starts tracking subsequent traffic. Quota days are limited to 3,660; at most 8,192 historical identities are retained.

Resource capacities are finite; these are capacity bounds, **not measured RSS claims**:

| Resource | Client default / ceiling | Server default / ceiling |
|---|---:|---:|
| Underlays | 32 / 512 configurable | 512 / 512 accepted TCP; at most 1,024 UDP bindings |
| Sessions, including closed streams retaining unread bytes or egress cleanup | 256 / 1,024 | 1,024 / 1,024 |
| Pending dials / handshakes | 256 | 256 |
| Retained payload budget | 128 MiB | 256 MiB |
| Per-session payload budget | 4 MiB | 4 MiB |
| Receive / outstanding segments | 4,096 each | 4,096 each |
| Pending send segments | 1,024 | 1,024 |
| Accept backlog setting | 64 | 64 |
| Replay capacity per generation and transport | 65,536 | 4,194,304 |
| Recently closed UDP sessions per listener | — | 65,536, retained for 4 minutes |
| Users / normalized bindings / quotas per user | — / 1,024 / — | 4,096 / 1,024 / 64 |
| Remembered UDP destinations per association | — | 1,024 |

Replay capacity zero explicitly disables that cache; other zero capacity settings select defaults. Negative or over-ceiling values are rejected. UDP packet intake is serialized per listening socket, with a 1,501-byte buffer to detect oversized input. TCP receive backpressure stalls the entire multiplexed underlay; freeing shared payload capacity wakes blocked receivers and writers across sessions. Initial TCP authentication, first-record validation, admission and failure discard share an absolute 10-second budget, including when the idle timeout is disabled. Authenticated connections rearm ordinary read timeouts when no idle expiry is configured. Unexpected TCP, UDP or local SOCKS listener failure terminates the owning service and makes the CLI exit nonzero; `Bridge.Wait()` reports listener failures. There is no goroutine per unadmitted datagram. Workers are one reader per underlay, one scheduler per UDP session, one proxy handler and one copying/packet worker per server session, one CLI bridge accept loop and at most 256 bridge handlers, plus at most two relay workers per admitted local association, one socket-cancellation worker per running server, one cancellation worker per local bridge, and per-operation context-cancellation callbacks. Cancellation callbacks are joined when stopped; each periodic maintenance worker owns its ticker and lifetime. Metrics snapshots are synchronous; automatic periodic reporting is disabled. Egress resolution and sockets use a session context; admission capacity remains held until egress cleanup and readable-byte draining finish. On a clean remote CONNECT close, queued upload bytes have up to 10 seconds to drain to egress. `Close` waits for owned workers; `Shutdown(ctx)` drains sessions and waits for close completion within its context budget, then aborts remaining work.

Each UDP server listener retains closed `(peer, sessionID)` tombstones independently of the nonce replay cache. Tombstones and active sessions share a 65,536-entry bound; new opens are deferred at capacity until tombstones expire. Delayed opens for a retained pair are dropped. Authenticated close requests still receive the orphan close response.

For capacity accounting let `S` be admitted sessions, `U` admitted underlays, `R` replay capacity, `E ≤ 1024` remembered endpoints per association, and `D ≤ 3660` the largest quota interval in days for each retained identity. Retained payload is bounded by `min(instanceBudget, 4 MiB × S)`; send buffers are charged at three times plaintext size for retained expansion/ciphertext. Additional storage consists of **4R replay entries** (two transports × two generations, tags capped at 128 bytes), **up to 65,536 tombstones per server UDP listener**, **constant nonce-generator state per instance**, **S × (4096 receive + 4096 outstanding + 1024 pending segment slots)**, **E header entries per association** (headers at most 262 bytes), **at most (1440 × D + 1) minute buckets per quota-bearing identity**, per-instance user/binding tables, and bounded per-worker frame/copy scratch space. Each quota bucket contains 504 bytes of values (minute, last occupied second, total and 60 second counters); only minutes with traffic allocate buckets. Go map/slice growth, allocator overhead and goroutine stacks add runtime-dependent overhead to these explicit slot bounds; they are separate from the retained-payload budget. Replay caches can dominate memory at the server default; exact long-window quota history can also be substantial.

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
| Go source lines (excluding tests and vendor) | 7037 |
| Top-level tests | 91 |
| Binary size | 6,337,040 bytes (6.04 MiB) |
| Idle RSS | **not measured** |
| RSS at stated concurrency | **not measured** |
| Goroutine count under load | **not measured** |
| Throughput | **not measured** |
| RTT / handshake latency | **not measured** |
| Impaired-UDP delivery | **not measured** |

Source lines count physical newline-terminated lines in repository `*.go` files, excluding tests and vendor. Tests count top-level `Test…` functions across all packages; subtests are additional. Binary measured on 2026-12-11, Linux/amd64, Go 1.27.3, using `go build -mod=vendor -o mieru-dbby ./cmd/mieru-dbby`, default build/link flags, with CGO enabled and no workload. These are source/artifact measurements; no load or network performance was measured.

Any future measurement must state hardware, OS, Go version, build options, load, directions, codec/transport and test date. No upstream footprint or performance claims are reproduced.

Dependencies are pinned in `go.mod` and `go.sum`: `golang.org/x/crypto v0.61.0` and `golang.org/x/sys v0.51.0`. As a repository policy, `vendor/` is gitignored to keep the repository lightweight; the approved tree remains on disk for offline builds. A fresh checkout needs that approved vendor tree restored separately. No dependency download or automatic toolchain download is part of the offline workflow.

Standard build and test commands:

```sh
go vet ./...
go build ./...
CGO_ENABLED=0 go build ./...
go test -race ./...
```

When a local vendor tree is supplied, `-mod=vendor` is optional for these commands. For strict offline verification, set `GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local` and supply `-mod=vendor` explicitly; add `-count=1` to rerun tests without cached results.
