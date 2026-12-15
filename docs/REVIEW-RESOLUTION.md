# Review resolution

The changes resolve H1, H2, H3, R1, every actionable Medium finding (including M6), the five Low correctness findings, R4 smoke coverage, and the configuration/specification discrepancies.

| Finding | Resolution and regression coverage |
|---|---|
| H1 | Minimum 32,768-byte session capacity; immediate impossible-reservation rejection; authentication context covers payload admission and TCP backlog waits. `TestMinimumReceiveCapacity`, `TestImpossiblePayloadReservations`, `TestTCPAuthenticationDeadlineDuringAdmission`. |
| H2 | Deferred CONNECT remains pending until accepted; an entirely uncommitted timeout can retry; uncertain partial commitment aborts. `TestDeferredCONNECTPreservesCallerDeadlines` over TCP/UDP and `TestDeferredPartialCommitAborts`. |
| H3 | Current credential, policy, draining, quota check and usage pin share the registry publication lock. `TestReloadAdmissionIsAtomic`, existing live-session reload/reference tests. |
| M1 | Partial packet-frame errors close the association; zero-byte timeout recovery and complete-frame short-buffer recovery remain supported. `TestPacketStreamInterruptedFraming`. |
| M2 | Deferred accounting counts all accepted fragments once on every return path. `TestPartialWriteAccounting`. |
| M3 | Keep 128 × 32-byte buckets per quota-bearing identity; reject configurations whose bucket width exceeds 5% of the shortest window. Single 3,660-day quotas remain valid. `TestMixedQuotaPrecisionBound`, existing fixed-storage and conservative-expiry tests. Previously coarsened samples retain their old precision until expiry. |
| M4 | Cancellable TCP backlog backpressure; explicit status-1 refusal at global TCP session capacity; UDP retry behavior preserved. `TestTCPAdmissionBackpressureAndRefusal` and admission-deadline tests. |
| M5 | Retry discovery after unsuccessful stale-generation trials; share immutable replacement key slices. `TestDiscoveryRetriesUnsuccessfulStaleGeneration`. |
| M6 | `Bridge.CloseContext` bounds the caller's wait while the lifetime watcher retains cleanup ownership. `TestCloseContextLeavesCleanupOwned`. |
| M7 | Close sockets returned alongside relay-hook errors; recheck cancellation before success. `TestPartialRelayHookCleanupAndCancellation`. |
| M8 | Own expanded validated bindings and normalized DNS hosts at construction. `TestServerOwnsBindingsAndNormalizedDNS`. |
| M9 | Publish a complete temporary inode using atomic hard-link no-replace semantics. `TestReadyAtomicCompetingPublishers`, existing readiness-ownership tests. |
| M10 | Reclaim idle permanently unusable underlays on session demand; retain active sessions and disabled retirement rules. `TestInactiveUnderlaysReclaimedAtCapacity`. |
| Low correctness | Full TCP wire-byte receive accounting, remaining idle-time rearming, positional role parsing, consistent startup usage, normalized DNS/duplicate rejection. `TestTCPWireAccountingAndRemainingIdle`, `TestTCPIdleTimeoutRearmsRemainingDuration`, `TestRoleParsingAndStartupUsage`, construction/DNS tests. |
| R1 | Compare exact-tag manifest digests before publication; skip identical images and refuse differing content. Set commit-derived `SOURCE_DATE_EPOCH` and rewrite layer timestamps. Executed shell regression uses a local registry double for absent, identical, differing and unauthorized exact tags. |
| R2 | Build-metadata candidates get exact tags only; published higher-precedence variants still prevent alias downgrades. SemVer regression covers equal-precedence builds, prereleases, older scopes and reruns. |
| R3 | Read-only preflight runs during dry runs; publication repeats it before writes. Executed preflight regression rejects stale remote tags, bad image metadata and corrupted artifacts. Partial draft recovery and published asset immutability are tested. |
| R4 / CI | Shared container lifecycle smoke plus packaged client/server application challenge/digest exchange in ordinary CI and releases. Runtime image includes license/provenance and exact builder Go version. |
| Strict imports | Exact compatibility JSON schema spelling; sealed TOML inline tables, strict commas, distinct table-array definitions and dotted-table conflicts. Dedicated compatibility/config tests. |
| Acceptance gaps | Live local UDP relay: empty/nonempty payloads, reply source, control-close ownership and TCP/UDP permission matrix. MTU 1280/1400/1500 plus SOCKS-inclusive first-write boundaries. Negative-auth/mode tests use working destinations and healthy controls. |
| Documentation | README and specification clarify per-key Feistel allocation rationale, UDP permissions, missing tunneled EOF, application-close ownership and quota precision. Exact file/test/source counts are regenerated and checked in CI. |

Maintenance also consolidates traffic-pattern validation, authenticated low-entropy decoding, successful control bookkeeping, scheduler deadline calculation and duplicate cipher fixtures. It removes unreachable pending-close branches, unused close status and small handwritten wrappers while preserving public cipher APIs and their isolation tests.

## Verification

Verified on Linux/amd64 with Go 1.27.3. There are 125 top-level Go tests across 32 test files and 13 packages, plus seven Python release/workflow tests. README and SPEC tables record 83 tracked files, 26 production Go files and 7,351 production Go lines.

| Command/check | Result |
|---|---|
| `gofmt -l .` | PASS; no output |
| `go vet ./...` | PASS |
| `CGO_ENABLED=0 go test -race -count=1 ./...` | Executed; Go exits 2: `-race requires cgo; enable cgo by setting CGO_ENABLED=1` |
| `CGO_ENABLED=1 go test -race -count=1 ./...` | PASS; all 13 packages, no race reports |
| `GOOS=linux GOARCH=386 CGO_ENABLED=0 go build ./...` | PASS |
| `GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0 go build ./...` | PASS |
| `go test ./...` | PASS |
| `go mod verify` | PASS; all modules verified |
| `python3 -m unittest discover -s scripts -p 'test_*.py' -v` | PASS; seven tests, including executed image/publication policy and read-only preflight with local service doubles |
| `python3 scripts/update_metrics.py --check` | PASS |
| Workflow YAML parsing, every embedded shell block and extracted shell scripts | PASS |
| Pure-Go packaged CLI application smoke | PASS; authenticated challenge/digest through server and local client; both SIGTERM exits zero |
| Docker/container execution and live GitHub/GHCR publication | Not run locally: Docker is unavailable; container execution is wired into CI/release jobs. No release or registry writes were performed. |

The CGO-disabled build remains supported; the Go race runtime is the reason the requested CGO-disabled race invocation cannot run. Docker timestamps follow [Docker's reproducible-build guidance](https://docs.docker.com/build/ci/github-actions/reproducible-builds/).

## Exact changed-file manifest

Generated from the working change relative to its parent commit; `D` denotes the duplicate fixture file consolidated into another test file.

```text
M	.github/workflows/ci.yml
M	.github/workflows/release.yml
M	.gitignore
M	Dockerfile
M	README.md
A	admission_regression_test.go
M	cipher/cipher_test.go
D	cipher/nonce_test.go
M	client.go
M	cmd/mieru-dbby/main.go
M	cmd/mieru-dbby/main_test.go
M	compat/binary.go
M	compat/compat_test.go
M	compat/json.go
A	docs/REVIEW-RESOLUTION.md
M	docs/SPEC-delta-v1.1.md
M	docs/SPEC.md
M	integration_test.go
M	internal/configio/config.go
M	internal/configio/config_test.go
M	internal/socks/socks.go
M	internal/wire/records.go
M	lifecycle_hardening_test.go
M	localsocks/bridge.go
A	localsocks/udp_regression_test.go
M	model/validate.go
M	model/validation_test.go
M	proxy.go
A	scripts/application_smoke.py
A	scripts/docker_smoke.sh
A	scripts/release_image.sh
A	scripts/release_policy.py
A	scripts/release_preflight.sh
A	scripts/release_publish.sh
A	scripts/test_release.py
A	scripts/update_metrics.py
M	security_hardening_test.go
M	server.go
M	session.go
M	trafficpattern/pattern.go
M	transport.go
M	underlay.go
```
