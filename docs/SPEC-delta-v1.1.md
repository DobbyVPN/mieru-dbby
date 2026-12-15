# mieru-dbby — Behavioral delta v1.1

Apply this document to `SPEC-v1.0.md` in Change Package order D-1 through D-5. Together they are the complete specification for version 1.1. This file describes only the update and the regression checks needed to preserve its boundaries. It contains no implementation source, source-location references or upstream revision identifiers. All identifiers referring to Go APIs below belong to `github.com/DobbyVPN/mieru-dbby` or to the Go standard library.

No wire layout, numeric record ID, credential output, key derivation, nonce width, successful TCP nonce sequence, traffic-pattern encoding, low-entropy algorithm, SOCKS framing or config field number changes. U2a remains the default; `UnsafeLegacyUDP` / `unsafeLegacyUDP` remains an explicit opt-in with no authentication fallback. The baseline tag remains `v3.40.0`. Retained invariants are called out where the update's regression coverage requires them; they are not represented as newly introduced behavior.

D-1 specifies its intermediate timing constants so each change can be rehearsed independently. D-3 replaces those constants and the old retransmission formula. The final v1.1 behavior is the composition of all five packages.

## D-1 — UDP close, pending-data drain and receive-gap handling

Replace baseline single-stage UDP close with a closing phase followed by finalization. A local close rejects new writes and unblocks waiting local I/O while protocol workers continue draining. Preserve bytes already readable after remote close and finalization while the application still owns the stream. Reads drain those bytes before the terminal result; protocol finalization must not erase them. **[dbby choice, ownership clarification]** An explicit client application `Close()` relinquishes unread inbound bytes immediately and releases their capacity; reads after that application close have no readable-tail guarantee. Server egress cleanup retains its own draining ownership until the proxy worker finishes. A local Close call need not wait for the full remote handshake; owner-level Shutdown waits within its context budget.

### Outbound close

1. Reserve one close-request sequence, once, and place the request after already accepted outgoing data. Abortive fallback reuses that reserved sequence rather than allocating another.
2. A UDP close request becomes eligible only when all preceding queued data has been transmitted and the outstanding-send buffer is empty. A zero peer window does not block the close itself once preceding data is acknowledged. A zero window can still block queued data before close.
3. Retain the transmitted close request in the outstanding buffer. Ordinary cumulative data/ACK bounds must never remove it. Only a valid close response received after the request was sent, exhausted close attempts, or an abort finalizes local close.
4. Retry close using the applicable attempt timeout and the same logical sequence. Each retry gets a fresh metadata timestamp, nonce, ciphertext and padding. At the D-1 checkpoint allow **5 total transmissions** including the first; after the fifth attempt's timeout, finalize without a response. D-3 lowers this to 3.
5. Track drain progress from close initiation. Reset its progress time only when a cumulative ACK retires earlier data/opening traffic or the peer window changes from zero to positive. Repeated ACKs without progress do not extend it.
6. At the D-1 checkpoint, abort on a retransmission decision when no progress has occurred for **5 seconds** and the affected outstanding ordinary segment has already been transmitted at least **5 times**. Also abort after 5 seconds if the outstanding buffer is empty but pending data before close cannot be sent because of a zero window. D-3 changes all three thresholds to 3. These are bounded-stall rules, not an unconditional 5-second lifetime for every graceful close.
7. On errors, timeout, underlay teardown or session removal, use abortive termination: at most one best-effort close request, then finalize. If one was already sent, do not manufacture another best-effort send. A client must not emit close before it has emitted its open request. Do not write a TCP close onto an underlay already being torn down.

For TCP, preserve ordered data-before-close writing. Finalize immediately after writing the close request; remove the baseline 1-second hand-off polling fallback. A received TCP close request sends a response and finalizes; a received close response finalizes. TCP does not gain a UDP-style receive-gap grace period.

### Incoming UDP close

Maintain a target next-receive sequence. On a close request, set the target to the greatest of its sequence, any previous close target, and one beyond the greatest buffered receive sequence. Do not overflow when considering the largest uint32; the baseline product already retires sessions before sequence wrap.

- If the next expected sequence has reached the target, send one close response and finalize normally.
- Status 1 (quota exhausted) permits immediate response/finalization without waiting for a gap. Preserve readable bytes.
- Otherwise keep close pending, continue receiving and ACKing missing data, and start a grace deadline. Newly admitted data can increase the target to its sequence plus one. Only contiguous progress that advances the next expected sequence renews the deadline. Duplicates or repeated close requests alone do not keep a gap alive indefinitely.
- At the D-1 checkpoint, grace is 500 ms without a valid RTT estimate; otherwise `clamp(2·effectiveRTO,200 ms,2 s)`, using the baseline RTO estimator. D-3 changes the clamp and estimator.
- Reaching the target completes normally. Grace expiry with a persistent gap completes with a truncated-stream error detectable by `errors.Is(err, io.ErrUnexpectedEOF)` after readable bytes have been returned. It MUST NOT report a short clean EOF as successful completion.
- A full delivery queue is receiver backpressure, not evidence of packet loss. Do not expire the grace timer while the delivery queue has no room to move contiguous buffered data. Once space becomes available, move contiguous data and reassess the target and deadline before deciding that a gap persists. Keep all queues under the baseline finite limits; cancellation must still terminate the session.
- Once finalized, a late packet cannot reopen the session. A pending-close state and its target/status/deadline must be published consistently so a concurrent worker never sees an uninitialized deadline.

Respond to an authenticated duplicate close request for a finalized-but-still-registered UDP session using its current next-send sequence. An authenticated close request for an unknown/removed session must receive a best-effort close response while its underlay is available. That response has the same session ID, sequence 0, status 0 and no payload, and is sent to the request's source using the authenticated context. Do not respond to unauthenticated noise. Unknown-session data/ACK keeps the baseline close-request behavior with sequence equal to the incoming cumulative-ACK bound. Unknown close responses are ignored. Close responses have no independent retry timer; another received request can cause another response.

### Admission and fast-retry integration

Retain full-accept-backlog deferral: do not register a new session, send its open response, or record a successful source-to-user association until admission has a free slot. Drop/defer that open and allow the client's retry; existing sessions on the same UDP listener must continue. This invariant already exists in the baseline; it is not a new layout or admission feature in D-1.

When a standalone ACK raises a once-transmitted segment's duplicate-ACK count to three, mark its retransmission immediately due and wake output. Merely waking an output loop that still gates on a later timer is insufficient. A repeated ACK after that segment has been retransmitted must not trigger a second fast retransmission. All baseline window and directional-validation rules remain.

### D-1 verification

Use a deterministic clock and network fault injection. Drop the first final-data transmission, final ACK, close request, and close response in separate cases. Verify data drains before the first close request, cumulative ACK cannot retire close, retries reuse its sequence, a sibling session remains live, and the total close attempts obey the current checkpoint's limit. Test zero-window stall and recovery, loss before an opening handshake, simultaneous close, close before first application write, and already-removed-session response.

Force remote close ahead of a missing sequence: arrival within grace yields exact bytes and normal EOF; a persistent gap yields the readable prefix followed by unexpected EOF. Fill the delivery queue and hold the reader beyond grace, then resume; queued contiguous bytes must not be discarded or misclassified as loss. Exercise the pending-gap logic at the session level if modern sender drain prevents that packet ordering in a live exchange. Backlog pressure must show no orphan registered session and no starvation of admitted sessions.

## D-2 — Credential input ownership

The credential result remains `SHA-256(password || 00 || username)`. Computation must not mutate any caller-owned byte storage, including the unused capacity following a password slice. It must not retain an alias that can later change the returned credential. Apply the rule to plaintext/password-slice entry points and internal helpers; public config strings remain strings.

Regression fixture: backing storage before hashing is `746573742d6f6e6c79a5a5a5a5a5a5a5a5`; the password view consists of the first nine bytes (`test-only`) and has capacity extending through the sentinel bytes. Username is `616c696365` (`alice`). The entire original backing storage, including all eight `a5` bytes, must remain identical. Credential output is `3d13bbb840f05e50f98ddbf7a1d0e3f6b0bbcbaaf4719cab48400c85132f6bf0`. Repeat with an overlapping caller view and a zero-length logical password in a helper-level test; input ownership does not depend on public config acceptance of that value. Wire credentials and config validation remain unchanged.

This strengthens an ownership contract; version 1.0 must not have deliberately reproduced input corruption.

## D-3 — UDP timing, RTT sampling and close tuning

Replace baseline retransmission timing and D-1's intermediate constants with this table. Timeouts use elapsed/monotonic scheduling; the wall clock remains necessary only for wire timestamp/key epochs.

| Item | Final v1.1 rule |
|---|---|
| Initial RTO | 2 s until the first valid measurement |
| First RTT sample s | SRTT=s and RTTVAR=s/2 |
| Later samples | RTTVAR=0.75·oldRTTVAR+0.25·abs(oldSRTT−s); SRTT=0.875·oldSRTT+0.125·s. Retain baseline binary32 arithmetic on integer microseconds for later EWMA updates and truncation to microseconds. |
| Estimated RTO | `SRTT+max(4·RTTVAR,10 ms)+1 ms`; no 1.5 multiplier |
| RTT eligibility | Sample only an acknowledged segment transmitted exactly once. Never sample a retransmitted segment, even when it is cumulatively acknowledged by reverse data. |
| Attempt k timeout | k counts all sends starting at 1: `min(5 s,RTO·1.5^(k−1))`. Multiply in floating-point nanoseconds before truncating to integer nanoseconds; do not floor the dimensionless multiplier first. |
| Initial retransmission check | At the segment's own deadline. An empty outstanding buffer replaces any stale deadline with this new deadline; do not add a 10-ms early check. |
| Subsequent scheduling | Choose the earliest outstanding deadline after updated transmission times. Pending ACK/heartbeat and close-grace deadlines also wake output; timers must not spin on an already obsolete deadline. |
| Fast retransmit | Retain D-1's immediate three-duplicate-ACK retry, once per segment when its transmission count is 1. Reset the duplicate count on retry. |
| Ordinary transmission limit | Retain at most 20 total sends, original included. Abort when a still-unacknowledged segment is examined at that limit. |
| ACK delay | Retain 1 ms coalescing; ACK is not constrained by the send window. |
| Heartbeat | Retain established-idle 5 s plus uniform integer jitter −1,000..1,000 ms; redraw after standalone ACK/heartbeat. No heartbeat while the client is still opening. |
| Close-request attempts | 3 total; finalize only after the third attempt's timeout if no response |
| Close drain | 3 s without progress; an ordinary outstanding segment must already have at least 3 sends when the due retry triggers abort. Empty-buffer queued-data zero-window stall uses the 3-s threshold. |
| Receive-gap grace | 500 ms with no RTT estimate; otherwise `clamp(2·RTO,100 ms,1 s)` |

The initial RTO was already 2 seconds in the baseline. The changes are removal of the multiplier **after measurement**, the backoff arithmetic/exponent, the cap, scheduling and sample eligibility. Before measurements, baseline per-attempt durations were 2,4,6,10,10 seconds; final durations are 2,3,4.5,5,5 seconds. These are intervals after each send, not absolute timestamps. First measurement 100 ms gives estimated RTO 301 ms (baseline effective RTO 451.5 ms). Final first three attempt intervals at that estimate are 301 ms, 451.5 ms, 677.25 ms. A subsequent eligible 140-ms sample produces RTTVAR 47.5 ms, SRTT 105 ms and RTO 296 ms; the same sample from a retransmitted segment must leave the prior 301-ms estimate unchanged.

Output ordering is: check eligible remote-grace expiry, process due retransmissions, send eligible new queued work, check a blocked close drain, and send due ACK/heartbeat. Retransmissions refresh cumulative ACK fields and are not constrained by the advertised/congestion send window. New data still waits during client opening; a close request at the head is allowed at zero window only when the outstanding buffer is empty. Preserve the baseline congestion algorithm and bounds.

Regression tests assert exact first deadlines, updated deadline ordering, retry cap, sample exclusion, EWMA outputs, duplicate-ACK wakeups, jitter bounds and no busy loop. Rerun D-1 under final constants. A retry-exhaustion test budget of 150 s is sufficient with the stated 20-send limit; report actual events rather than merely waiting for the budget. Prolonged loss may terminate with an error; incomplete content with clean EOF is never a successful delivery result.

## D-4 — Periodic worker stop and restart

Require explicit ownership and teardown of metrics/reporting and other periodic workers across startup, stop, restart, failed startup, and shutdown. A repeated enable/reconfigure operation retires the previous worker and timer before installing one replacement. Stop is idempotent and signals every worker belonging to that generation. A worker must use its own cancellation/timer generation; it must not consult mutable shared timer pointers that a replacement can redirect.

Enable reporting only for successfully started service state. Partial startup failure must unwind it. Client exit, server stop, server exit and failed-start cleanup must stop reporting. Finite period validation and bounded callback behavior are required. Runtime service cancellation must break blocked socket I/O and waits, rather than leaving a periodic loop to poll a closed resource. Normal closure should not be logged as an unexpected transport failure.

The original new-project Close/Shutdown ownership contract remains in force: after returning, its owned workers, tickers and sockets are gone. This package adds restart/reconfiguration coverage, not permission for version 1.0 to leak. An implementation without automatic periodic reporting may keep it disabled, but any offered reporter must meet this lifecycle contract.

Run at least 100 start/stop/restart and repeated enable/disable/reconfigure cycles, including concurrent cancellation and bind failure. Account for runtime/test-runner background goroutines separately. There must be zero surviving service-owned goroutines and no growing timer, descriptor or memory population after quiescence. Verify no callback after stop completion, no duplicate reporter after restart, successful immediate rebind, and no teardown race under the Go race detector. Each new service generation must behave independently of its predecessor's stop signal.

## D-5 — Cipher failure state, pattern state and template isolation

A successful cipher operation and its wire bytes remain identical. Strengthen internal cipher state behavior as follows; these need not be public APIs, but must be exercisable in package-level tests.

1. For the first implicit decrypt, adopt an owned copy of the supplied 24-byte nonce only after authentication succeeds. Failed input, including a valid-length but damaged tag, leaves the receiver uninitialized and returns no plaintext.
2. For a subsequent implicit decrypt, try incrementing the last successful nonce as an unsigned 192-bit big-endian integer. If authentication fails, restore the exact previous nonce, including every carry byte. Equivalently, commit the candidate nonce only on success. A valid retry then succeeds. Never decrement a nonce that was not incremented by that attempt.
3. Disabling implicit mode clears the stored nonce. Reenabling starts uninitialized; the next message requires a fresh explicit nonce. This clearing behavior was already present at baseline and is a required regression invariant.
4. Applying a nonce pattern resets its first-use/applied state even when the new pattern equals the old pattern. It does not reset a live stream nonce counter. A changed pattern affects the next fresh nonce generation; it cannot force an extra explicit nonce into an established TCP direction.
5. A full context clone retains the current first-use/applied flag as well as key, mode, user context, pattern and current counter. All mutable nonce/pattern storage is independently owned. Advancing either clone or changing a caller's old pattern storage must not alter the other clone. Counter/pattern ownership already existed as a baseline safeguard; retaining the applied flag is the new requirement.
6. A fresh stateless context derived from a key template contains the key/AEAD capability only: no user identity, nonce pattern, applied flag or running counter. Setting a user's context on it cannot contaminate the template or a later derived context. Shared immutable cryptographic capability is allowed; mutable session state is not. Preserve this isolation across authentication trials, users and directions.
7. Keep XChaCha20-Poly1305 as the sole wire algorithm. No suite selector or deprecated cipher enum is needed in the new API. This update adds no alternate cipher and no negotiation bytes.

TCP still closes its underlay on authentication failure. Retry-state tests below operate on the cipher alone; they do not authorize a live TCP transport to continue after damaged input.

### Exact failure-state hex fixture

Use empty associated data, no user-hint or prefix rewriting, and this key:

```text
key = 79f348e6c86a1a75b0ab525e60768912c92b692ccff59009272e5de9d1537a94
N   = 000102030405060708090a0b0c0d0e0f101112131415ffff
N1  = 000102030405060708090a0b0c0d0e0f1011121314160000
N2  = 000102030405060708090a0b0c0d0e0f1011121314160001
OPEN = 020001b055160102030400000000000003020000000000000000000000000000
ACK  = 080001b055160102030400000000000000010010000000000000000000000000
M = 3f8604b4e6fc798178e0446d76c1e23802bdc13dff95ed19b2b171ae43ff55372968a1188860fe90e9af94a4e07c5148
Mbad = 3f8604b4e6fc798178e0446d76c1e23802bdc13dff95ed19b2b171ae43ff55372968a1188860fe90e9af94a4e07c5149
B = cdb3c5b26b3a4d443447989a50927e8379c37e
Bbad = cdb3c5b26b3a4d443447989a50927e8379c37f
A = d64bcbefd76989e64d8b336938be45a7d07b0b86b8bbc3729072125968f8a7d3a0afbec1e6dff00c0323413253db4ce5
```

Initialize one implicit receiver with the key and no counter. Concatenation adds no delimiter or length:

| Step | Cipher input | Result | Stored nonce after call |
|---|---|---|---|
| 1 | N followed by Mbad | Authentication error, no plaintext | Uninitialized |
| 2 | N followed by M | Exact OPEN bytes | N |
| 3 | Bbad | Authentication error, no plaintext | N |
| 4 | B | `00ff41` | N1 |
| 5 | A | Exact ACK bytes | N2 |

Mbad and Bbad each flip only the least significant bit of the final byte. Step 3 tests rollback across the `ffff`→`0000` carry into byte 21. Separately test whole-counter wrap: 24 `ff` bytes increment to 24 `00` bytes; a failed attempted decrypt at that candidate restores 24 `ff` bytes. A too-short first input also leaves the context uninitialized. Test returned plaintext buffers do not alias the counter or caller input. If applying metadata freshness in the fixture, inject verifier minute `01b05516`.

Pattern fixture: inject 24 zero bytes as the fresh-nonce source, empty username, fixed prefix `aabb`, and first-only UDP application. First generated nonce is `aabb` followed by 22 zero bytes. Second is 24 zero bytes. Clone after the first generation: its next fresh nonce is also 24 zero bytes. Reapply the same pattern to the original: its next fresh nonce is again `aabb` followed by 22 zero bytes. Reapplying on one instance does not reset its clone. These are pattern-state tests without live encryption, not a nonce allocator for real traffic.

## Update artifact and acceptance

Change only `UPSTREAM.json`'s `spec_version` from `"1.0"` to `"1.1"`; keep `schema_version`, `baseline_tag` and the U2a deviation record unchanged. An optional `applied_change_packages` array may contain exactly `D-1` through `D-5` in order. It must not contain source locations or upstream revision hashes. Update the README's tested-version/close-behavior statement only after tests support it; measured-metric placeholders remain unmeasured until collected.

Run the baseline valid-wire vectors unchanged, all package-specific tests above, then repeat both client/server directions over TCP, explicit legacy UDP, and default candidate-to-candidate UDP against the update target identified privately by the verifier. Mixed baseline/update peers retain valid framing interoperability; baseline peers can still expose their old tail-loss limitation. Compare each stock-side failure with a matching stock-to-stock control instead of waiving candidate-to-candidate failures.

In final-data/ACK/close-loss rows require exact bytes once, eventual bounded termination, and no short clean EOF. Recoverable gaps complete; persistent gaps signal truncation. Gate targeted tests on observed fault matches. Keep valid/invalid sentinel controls and preserve FAIL/UNEXERCISED/HARNESS_ERROR distinctions. Do not turn authentication success or a payload-free handshake into a delivery verdict. Return only the baseline allowlisted behavioral failure-report schema across the firewall.

Gatekeeper verification: the five packages were reconciled against read-only reference behavior; the failure-state bytes were independently recomputed. Network and lifecycle acceptance against the future candidate remains required.
