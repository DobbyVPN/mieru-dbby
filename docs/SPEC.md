# mieru-dbby — Specification v1.0

Status: verified behavioral specification for the `v3.40.0` protocol baseline and the U2a, S2, and C1 product decisions. Module: `github.com/DobbyVPN/mieru-dbby`; root Go package: `mierudbby`. This file is the complete implementation input for version 1.0. The separately delivered v1.1 delta is not part of this baseline.

This document contains behavioral facts, original product contracts, mathematical rules and synthetic fixtures. It contains no implementation source. The clean-room author must implement from this document and public standards without accessing the reference implementation, its tests, or its documentation. The resulting independently authored project is to use Apache-2.0. This is a provenance requirement, not a claim that a specification alone establishes legal compliance.

MUST is required; SHOULD permits a documented reason to differ; MAY is optional. Offsets are zero-based, intervals `[a,b)` exclude b, `||` denotes byte concatenation, and multi-byte wire integers are big-endian unless expressly stated otherwise. “Stock” means the unmodified baseline peer. **[dbby choice]** marks an intentional library or product requirement rather than a claim about stock internals. Exact public config keys and wire enum values retain their spelling.

No network compatibility test is claimed by this document. The acceptance suite must be run against built artifacts. All nonce injection, clocks, credentials, and deterministic random sources in fixtures are test-only.

## 1. Cryptography and key schedule

### 1.1 Credential hashing

| Step | Rule |
|---|---|
| Inputs | `username` (UTF-8, 1..64 bytes), `password` (UTF-8, 1..64 bytes) |
| Credential `H` | `H = SHA-256(password ‖ 0x00 ‖ username)`, 32 bytes |
| Pre-hashed form | A config can carry `H` instead of the password, as 64 hex characters (either case). A value that does not decode to exactly 32 bytes is invalid. |

### 1.2 Time slots and salts

| Parameter | Value |
|---|---|
| Slot length `S` | 120 s |
| Slot anchor | `T0` = Unix time rounded to the nearest multiple of 120 s; an exact half rounds up |
| Candidate slots | `T0 − 120`, `T0`, `T0 + 120` (indices −1, 0, +1) |
| Salt for slot `T` | `SHA-256(uint64_be(T in Unix seconds))`, 32 bytes |
| Initiating client | A new underlay uses its current (index 0) slot key. Server replies use the authenticated selected key, which can be a neighboring slot relative to the server clock. |
| Receiver | A receiver authenticating a NEW context tries indices −1, 0, +1 of its own clock, in that order |
| Clock tolerance | Candidate key overlap is separate from the per-record minute check in 2.6. Successful key authentication never bypasses freshness. |

### 1.3 Key derivation

| Parameter | Value |
|---|---|
| KDF | PBKDF2-HMAC-SHA-256 |
| Password input / salt | `H` / slot salt |
| Iterations | 64 |
| Output | 32 bytes |
| Caching | Keys MAY be cached per (credential, `T0`). An entry for new-context discovery MUST be refreshed when `T0` changes; an existing underlay keeps its already selected key. Stock also expires entries after about 30 s minus up to 5 s of jitter; this is invisible on the wire. |

### 1.4 AEAD

XChaCha20-Poly1305: 32-byte key, 24-byte nonce, 16-byte tag appended after the ciphertext. Associated data is **always empty**. Ciphertext length = plaintext length + 16. No other algorithm exists. A key of any length other than 32 bytes is a construction error.

### 1.5 Fresh nonce construction

Build a fresh nonce in this order:

1. Take 24 bytes from a CSPRNG.
2. Apply the nonce-prefix rewrite, if one applies (3.3). It touches at most bytes 0..11.
3. If the sender has a non-empty user name, apply the **user hint**: `h = SHA-256(username ‖ nonce[0..16))`, then `nonce[20..24) = h[0..4)`.

Both directions carry a hint. A client uses its own name. A server uses the name it matched for that context.

A receiver checks a hint like this: user `u` matches nonce `n` when `SHA-256(u ‖ n[0..16))[0..4) == n[20..24)`. A hint only orders trial decryption (4.12). It never authenticates anything.

### 1.6 Nonce counter arithmetic (normative for both underlays)

`inc(N)`: read the 24 bytes as one unsigned 192-bit big-endian integer, add 1, and reduce mod 2^192. In practice: increment byte 23; a wrap from `0xFF` to `0x00` carries into byte 22, and so on toward byte 0. The hint bytes are changed like any other bytes. `dec(N)` is the inverse.

| N (24 bytes, hex) | inc(N) |
|---|---|
| `00…00 00 00` | `00…00 00 01` |
| `00…00 12 FF` | `00…00 13 00` |
| `00…00 FF FF` | `00…01 00 00` (byte 21 becomes 01) |
| all `FF` | all `00` |

### 1.7 Stream underlay (TCP): implicit nonce

Each direction of a TCP connection keeps its own AEAD context: a key and a running nonce.

| Rule | Detail |
|---|---|
| First AEAD operation in a direction | Build a fresh `N0` (1.5), send it in clear right before the first encrypted metadata, and encrypt that metadata with `N0`. |
| Every later operation | First `N := inc(N)`, then use `N`. Metadata and payload are separate operations, so a segment with payload uses two consecutive values. |
| Receiver | Takes `N0` from the first 24 bytes and applies `inc` before each later open. Any failed AEAD open is fatal to the TCP underlay (4.9). Version 1.0 specifies no recovery or retry contract for an implicit cipher after such failure; dispose of that context. |
| Server send context | Same key as the client's direction. Its own fresh `N0`, with the server's nonce rewrite and the matched user's hint. Never the client's counter. |
| Key lifetime | One slot-0 key is fixed when the connection is created and used in both directions for the life of the connection. There is no rekeying. |
| `UnsafeLegacyUDP` | No effect on TCP. |

Serialize each complete TCP segment across nonce selection, both possible AEAD operations, padding and socket writes. Concurrent multiplexed sessions must never interleave frame bytes or consume nonce values in an order different from transmission order. Parse the opposite direction sequentially. Short socket writes require completion of the same serialized segment; an incomplete or failed frame ends that underlay.

### 1.8 Packet underlay (UDP): explicit nonce, `U2a`

Each datagram carries its own fresh 24-byte nonce `Nm` at offset 0, and the metadata is encrypted with `Nm`. The payload nonce depends on the mode:

| Mode | Payload nonce | Peers |
|---|---|---|
| **Safe (default)** | `Np = inc(Nm)` (1.6) | `mieru-dbby` ↔ `mieru-dbby` |
| **`UnsafeLegacyUDP = true`** | `Np = Nm`: the same `(key, nonce)` encrypts both the metadata and the payload. This is the stock nonce-reuse behavior tracked by [enfein/mieru#338](https://github.com/enfein/mieru/issues/338). It is present in the baseline. | stock `mieru` / `mita`, for compatibility testing only |

Rules:

- `Np` is derived, never sent. It is computed from the exact 24 bytes on the wire, after the rewrite and the hint.
- The mode is a static per-endpoint setting on both client and server. **[dbby choice]** There is no fallback and no probing of the other mode.
- **Mismatch symptom:** metadata still authenticates, but every segment that carries a payload fails its payload open and is dropped. Only zero-payload segments survive, including a payload-free open, ACKs, heartbeats, open responses and close messages. With ordinary encoding and the usual short first write, the session fails to *open*: the client's first write (normally the SOCKS request, ≤ 1,024 bytes) rides inside the open request as payload, so the open request itself is dropped and retransmitted until the session gives up.
- **[dbby choice]** In safe mode, when metadata opens but the payload does not, `mieru-dbby` MUST count the event, log the first occurrence per peer address at debug level, and drop the datagram.
- `UnsafeLegacyUDP` defaults to false. The Go field is exactly `UnsafeLegacyUDP`; the JSON and TOML key is exactly `unsafeLegacyUDP`. Never expose an ambiguous compatibility alias or infer this flag from imported UDP endpoints.
- A retransmission is always a newly encrypted datagram with a fresh `Nm`; it retains its logical sequence number. Never allocate consecutive metadata nonces, since that would overlap a preceding payload nonce. **[dbby choice, current allocation clarification]** Draw fresh CSPRNG bytes, shape the prefix, replace bytes `[12:20]` with an eight-round keyed Feistel permutation of a synchronized instance-wide 64-bit counter, then apply the hint. Consume and reject any counter whose hinted final four bytes are all `ff`, preventing the payload increment from carrying into the counter field. This gives disjoint metadata/payload pairs within an instance, in O(1) retained state. Share the counter across all users, directions and slot keys; never reset it at slot rollover and fail closed at exhaustion. Each key gets a subset of at most 2^64 allocated datagrams, or at most 2^65 AEAD operations, including the reduction from rejected inputs. This instance-wide bound satisfies the live per-key allocation bound without a per-key map. Fixture allocator limits are separate. The permutation establishes uniqueness structurally; it does not constitute independent certification of broader cryptographic strength or a recommended maximum operational key lifetime. Expose deterministic allocation tests detecting pair overlap. With a fixed 12-byte prefix and hint only 64 variable counter bits remain across independent instances; shaping is not a global uniqueness proof. The two operations within a datagram are deterministically separated; independent senders cannot provide a global collision guarantee without coordination. Do not claim U2a eliminates that residual random-collision risk.
- Client key: one slot-0 key per UDP underlay, fixed at creation. New sessions stop being placed on that underlay 60 s after creation (4.11). Existing sessions keep the key.
- Server key per session: the key matched by the session's first authenticated datagram. Later datagrams from the same address are tried with it first (4.10).

### 1.9 Replay cache

There is one cache for TCP and one for UDP. Each has two generations, `current` and `previous`.

| Parameter | Value |
|---|---|
| Entry key | 64-bit FNV-1a of the **first 16 bytes** of the received encrypted block, before decryption |
| Capacity per generation | 4,194,304 (stock). **[dbby choice]** Configurable; server default = stock value, client default 65,536; 0 disables. |
| Generation interval `I` | 360 s |
| Lookup at time `t` | (a) If `t − expire > I`, clear both generations and set `expire = t + I`. (b) Otherwise, if `|current| ≥ capacity` or `t > expire`, set `previous = current`, start a new `current`, and set `expire = t + I`. (c) If the key is in `current`, apply the tag rule. If not, insert it into `current` with its tag, then check `previous` with the tag rule. |
| Tag rule | A hit is a duplicate if either tag is empty or the two tags differ |
| Tag | TCP: empty. UDP: sender `ip:port` text, so a resend from the same address is allowed. |
| Scope | Stock: one per process, shared across listeners and users. **[dbby choice]** One per `Server` or `Client` instance. |

Which bytes are hashed:

| Underlay / block | The 16 bytes are |
|---|---|
| TCP first read (nonce + metadata) | nonce bytes 0..15 |
| TCP later metadata | first 16 ciphertext bytes |
| TCP payload (after low-entropy decoding) | first 16 ciphertext bytes |
| UDP datagram | nonce bytes 0..15 |

What a duplicate causes:

| Case | Action |
|---|---|
| TCP first block (authenticated or not) | Replay error: drain, then close (4.9) |
| TCP later block or payload | Counted only; processing continues |
| Server-received UDP datagram that authenticates and is a cache duplicate | Dropped silently; same nonempty source tag remains permitted. Client source validation and session sequence deduplication still apply. |

---

## 2. Wire frames and metadata

### 2.1 Segment shapes

| Order | Field | TCP | UDP |
|---|---|---|---|
| 1 | nonce | 24 bytes in the first segment of each direction only | 24, always |
| 2 | encrypted metadata | 32 + 16 | 32 + 16 |
| 3 | prefix padding (data/ACK types only) | `prefixLen` | `prefixLen` |
| 4 | encrypted payload, or low-entropy body + unchanged tag | `payloadLen + 16` if `payloadLen > 0`, else nothing | same |
| 5 | suffix padding | `suffixLen` | `suffixLen` |

- Session types (2–5) have no prefix padding.
- Nothing precedes the nonce; receivers MUST NOT expect leading padding.
- **UDP:** the datagram length MUST equal the sum of all fields exactly, or the datagram is dropped. The minimum is 72 bytes. The accepted datagram cap is 1,500 bytes. **[dbby choice]** Detect oversized input explicitly (for example with an extra-byte receive buffer or a truncation flag); a 1,500-byte buffer alone cannot detect trailing bytes truncated by the OS.
- **TCP:** there is no outer length prefix. Read 48 bytes (72 on the first read), open them, then read exactly `prefixLen`, the optional body/tag, and `suffixLen`. Read `payloadLen+16` bytes only when `payloadLen>0`; a zero body has no tag and consumes no payload nonce operation.
- Padding content is ignored.

### 2.2 Protocol type codes (metadata byte 0)

| Code | Meaning | Layout | Sender |
|---|---|---|---|
| 0, 1 | reserved | — | never sent; TCP receiver: protocol error; UDP: drop |
| 2 | open session request | session | client |
| 3 | open session response | session | server |
| 4 | close session request | session | either |
| 5 | close session response | session | either |
| 6 / 7 | data c→s / s→c | data/ACK | client / server |
| 8 / 9 | ACK c→s / s→c | data/ACK | client / server |
| 10 / 11 | low-entropy data c→s / s→c | low-entropy | client / server |
| other | unknown | — | TCP: protocol error, close; UDP: drop |

**Direction rules.** A client session accepts types {3, 4, 5, 7, 9, 11}; a server session accepts {2, 4, 5, 6, 8, 10}. Any other type aborts the session. On a server, the first authenticated datagram of a new UDP context MUST also be client-direction, or it is dropped.

### 2.3 Session metadata (types 2–5), 32 bytes

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 1 | type | 2..5 |
| 1 | 1 | reserved | send 0; ignore on receipt |
| 2 | 4 | timestamp | `floor(unix_seconds / 60)`, recomputed at every (re)transmission |
| 6 | 4 | session ID | non-zero |
| 10 | 4 | seq | see 4.3 |
| 14 | 1 | status | 0 OK, 1 quota exhausted |
| 15 | 2 | payloadLen | 0..1024; a receiver MUST reject > 1024 |
| 17 | 1 | suffixLen | 0..255 |
| 18 | 14 | reserved | send 0; ignore |

### 2.4 Data/ACK metadata (types 6–9), 32 bytes

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 1 | type | 6..9 |
| 1 | 1 | reserved | send 0 |
| 2 | 4 | timestamp | as in 2.3 |
| 6 | 4 | session ID | |
| 10 | 4 | seq | data: this segment's seq; ACK: sender's next-to-send − 1 (0 if nothing sent yet) |
| 14 | 4 | unAckSeq | sender's next expected receive seq; everything below it is acknowledged; refreshed at each (re)transmission |
| 18 | 2 | windowSize | sender's free receive capacity, in segments |
| 20 | 1 | fragment | countdown inside one write: `n−1` … `0`; ACK: 0 |
| 21 | 1 | prefixLen | 0..255 |
| 22 | 2 | payloadLen | plaintext length; ACK: 0 |
| 24 | 1 | suffixLen | 0..255 |
| 25 | 7 | reserved | send 0 |

Ordinary data/ACK length fields can encode 0..65,535; baseline ordinary metadata decoding adds no 32,768-byte receive limit. Stock send fragments are bounded as in 2.8. A nonzero payload on types 8/9 is consumed and authenticated, then ignored. Bound all allocations by the authenticated length and instance limits.

### 2.5 Low-entropy data metadata (types 10–11)

The layout is 2.4 plus these fields:

| Offset | Size | Field | Rule |
|---|---|---|---|
| 1 | 1 | mode | 1..4 |
| 22 | 2 | payloadLen | ENCODED body length, without the tag; a multiple of 8 |
| 25 | 4 | half-mask | exactly `ones(mode)` bits set |
| 29 | 2 | extractedLen | ciphertext body length before encoding (= plaintext fragment length), ≤ 32768 |
| 31 | 1 | rotation | 0; 1..15 (rotate right); or 16·k for k = 1..15 (rotate left by k) |

Reject the segment (TCP: protocol error, close; UDP: drop) if:

- the mode is unknown;
- the half-mask has the wrong bit count;
- the rotation is invalid;
- `extractedLen > 32768`;
- `payloadLen mod 8 ≠ 0`;
- `extractedLen = 0` but `payloadLen ≠ 0`;
- `extractedLen > 0` but `payloadLen ≠ ceil(extractedLen / C) · 8`.

### 2.6 Timestamp freshness

At ordinary operational dates, accept a segment only if its minute `ts` differs from the current minute `m` by at most 1, inclusive. Encode each minute as unsigned 32-bit `floor(unix_seconds/60)`. The exact baseline boundary predicate is: compute `a = (ts−1) mod 2^32` and `b = (ts+1) mod 2^32`, then accept iff `min(a,b) ≤ m ≤ max(a,b)`. This is not a serial-number wrap comparison; `ts=0` or `ts=2^32−1` has unusual acceptance at the numeric endpoints. Test the ordinary date vectors and the exact predicate separately. Apply freshness to every segment, including established connections. On failure: TCP protocol error, close without authentication-failure drain; UDP drop. Refresh timestamps on retransmission.

### 2.7 Low-entropy body codec

| mode | config name | `C` (source bytes per chunk) | ones in half-mask | ones in 64-bit mask | expansion |
|---|---|---|---|---|---|
| 1 | `LOW_ENTROPY_MODE_32` | 4 | 16 | 32 | 2.0× |
| 2 | `LOW_ENTROPY_MODE_40` | 5 | 20 | 40 | 1.6× |
| 3 | `LOW_ENTROPY_MODE_48` | 6 | 24 | 48 | 8/6 |
| 4 | `LOW_ENTROPY_MODE_56` | 7 | 28 | 56 | 8/7 |

**Encode**, after normal payload AEAD with the underlay's payload nonce:

1. Split the AEAD output into the body (length `L = extractedLen`) and the 16-byte tag. Only the body is encoded; the tag follows the encoded body unchanged.
2. Draw a fresh half-mask `h`, uniform over 32-bit values with exactly `ones(mode)` bits set. Draw it again for every transmission, including retransmissions.
3. Set `M0 = (h << 32) | h`.
4. Process chunk `i = 0, 1, …` of `C` source bytes each (the last chunk may hold `c < C`):
   - `Mi` = `M0` rotated by `((i mod 64) · r) mod 64` bits, in the direction the rotation byte encodes; r is the low byte value for right rotation, or the byte divided by 16 for left rotation. Always rotate from `M0`, never cumulatively.
   - `s` = the `c` source bytes read as a big-endian integer in the low `8c` bits.
   - The data positions are the `8c` lowest set bits of `Mi`. Deposit bit `j` of `s` into the j-th lowest set position.
   - Every other position holds the sender's padding bit `p`, including unused mask positions in a short last chunk.
   - Write the 64-bit result big-endian.
5. `payloadLen = ceil(L / C) · 8`, which MUST fit in 16 bits.

`p` is 0 or 1 and fixed per sender instance. For the baseline traffic profile, use the stable host/version choice modulo 2 described in 3.2. Tests inject either polarity.

**Decode:**

1. Recompute each `Mi` and its data positions.
2. Infer `p` from chunk 0's non-data positions: all 0 → `p = 0`; all 1 → `p = 1`; mixed → reject.
3. Every later chunk's non-data positions MUST equal `p`, or reject.
4. Extract the data bits, rebuild the body, append the tag, and open with AEAD.

Original test vectors (mode 1, half-mask `0x0000FFFF`, `M0 = 0x0000FFFF0000FFFF`):

| Case | rotation | body | encoded, p = 0 | encoded, p = 1 |
|---|---|---|---|---|
| A | 0 | `AB CD EF 01` | `00 00 AB CD 00 00 EF 01` | `FF FF AB CD FF FF EF 01` |
| B | 1 (right 1) | `AB CD EF 01 23` | `00 00 AB CD 00 00 EF 01` · `00 00 00 00 00 00 00 23` | `FF FF AB CD FF FF EF 01` · `FF FF FF FF FF FF FF 23` |

In B, chunk 1 uses `M1 = 0x80007FFF80007FFF`, whose 8 lowest set positions are bits 0–7. Metadata for B: `payloadLen = 16`, `extractedLen = 5`, rotation byte `0x01`.

### 2.8 Fragment size limits

The fixed UDP overhead is `24 + 32 + 16 + 16 = 88` bytes.

| Underlay | Low entropy | Max plaintext per data segment |
|---|---|---|
| TCP | off | 32,768 |
| TCP | mode 1 | 32,764 (8,191 chunks × 4) |
| TCP | modes 2–4 | 32,768 |
| UDP | off | `mtu − 88` (1,312 at the default MTU of 1,400) |
| UDP | on | `floor((mtu − 88) / 8) · C`; if `mtu − 88 < 8`, the write fails |

- Application writes are cut into chunks of at most 32,768 bytes.
- Each chunk becomes `ceil(len / maxFragment)` fragments with consecutive seq values and the countdown fragment field.
- A UDP datagram MUST NOT exceed `mtu`. A low-entropy datagram over `mtu` is a send error.

### 2.9 Padding length bounds

For each position, compute a separate cap. For TCP the transport cap is 255 independently for prefix and suffix: do **not** subtract the prefix from the suffix cap. For UDP it is `max(0,min(255,mtu−wireBodyLen−88−paddingAlreadyChosen))`. The body length is the expanded ciphertext-body length for low entropy, otherwise the plaintext length. This conservative budget is used even for empty bodies.

The final prefix cap is the smaller of the transport cap and `padding.maxMiddlePaddingLen`. The final suffix cap is the smaller of its separately computed transport cap and `padding.maxEndPaddingLen`. Session-control records have only the suffix. Choose the prefix first and count it as already chosen for the UDP suffix. Explicit zero disables a position; unset values are generated by Section 3.

---

## 3. Traffic pattern and obfuscation engine

### 3.1 Fields

Every field is tri-state: **unset, or an explicit value**. An explicit 0 or false is a real value and never means unset.

| Field | Range | Meaning |
|---|---|---|
| `seed` | int32 | seed for deriving unset fields |
| `unlockAll` | bool | derived values may use the full option space |
| `tcpFragment.enable` | bool | split certain TCP writes (3.5) |
| `tcpFragment.maxSleepMs` | 0..100 | max sleep between pieces |
| `nonce.type` | 0 RANDOM, 1 PRINTABLE, 2 PRINTABLE_SUBSET, 3 FIXED | nonce prefix rewrite (3.3) |
| `nonce.applyToAllUDPPacket` | bool | UDP: rewrite every fresh nonce, or only the first per cipher context |
| `nonce.minLen` / `nonce.maxLen` | 0..12 each, min ≤ max | rewrite length range |
| `nonce.customHexStrings` | hex strings, each ≤ 12 bytes decoded | FIXED prefixes |
| `padding.maxMiddlePaddingLen` | 0..255 | `middleCap` |
| `padding.maxEndPaddingLen` | 0..255 | `endCap` |
| `lowEntropy.mode` | 0..4 | 2.7 |
| `lowEntropy.maskRotation` | 0, 1..15, 16..240 step 16 | 2.7 |

Reject out-of-range explicit values, invalid enum values, and invalid hex at validation. Reject minLen > maxLen when both were explicit. After generation a supplied maximum may be smaller than a generated minimum; the rewrite clamps the minimum to that maximum. Preserve this distinction.

### 3.2 Deriving unset fields

`FI(n, hint)`: for positive n, compute `SHA-256(UTF8(hint))`, clear the top bit of byte 0, read bytes 0..3 as a big-endian uint32, and take it mod `n`. The hint is `"<decimal seed>:<label>"`, where the label is the dotted field path exactly as shown below.

| Field (only when unset) | `unlockAll = false` | `unlockAll = true` |
|---|---|---|
| `seed` | `FI(2147483647, hostname + " 3.40.0")`; use an empty hostname if lookup fails. | same |
| `tcpFragment.enable` | false | `FI(2,"…:tcpFragment.enable") == 1` |
| `tcpFragment.maxSleepMs` | 0 | `FI(100,"…:tcpFragment.maxSleepMs") + 1` |
| `nonce.type` | `FI(2,"…:nonce.type") + 1` | `FI(3,"…:nonce.type")`; FIXED is never derived |
| `nonce.applyToAllUDPPacket` | `FI(2,"…:nonce.applyToAllUDPPacket") == 1` | same |
| `nonce.minLen` | `FI(7,"…:nonce.minLen") + 6` | `FI(13,"…:nonce.minLen")` |
| `nonce.maxLen` | `minLen + FI(13 − minLen,"…:nonce.maxLen")` | same |
| `padding.maxMiddlePaddingLen` | `max(0, FI(256,"…:padding.maxMiddlePaddingLen") − 128)` | same |
| `padding.maxEndPaddingLen` | 255 | `FI(256,"…:padding.maxEndPaddingLen")` |
| `lowEntropy.mode` | 0 | `FI(5,"…:lowEntropy.mode")` |
| `lowEntropy.maskRotation` | `k = FI(31,"…:lowEntropy.maskRotation")`; value `k` if `k ≤ 15`, else `(k − 15)·16` | same |

For baseline host/version choices, the version text is exactly `3.40.0`, including its dots. A versioned textual choice uses `hint + " " + versionText`. This camouflage identity is separate from the product release version. Explicit seed generation uses only the decimal seed and dotted path, with no appended version. It is independent of host and random-stream state. For n ≤ 0 define FI as zero.

With an **explicit** seed, `mieru-dbby` MUST reproduce this derivation exactly. Derivation still runs when no traffic pattern is configured at all. So by default the nonce prefix is rewritten (type 1 or 2, 6..12 bytes) and the middle-padding cap is somewhere in 0..127.

### 3.3 Nonce prefix rewrite

**When it applies** (on fresh nonce generation, 1.5 step 2):

- TCP: the first nonce of each direction.
- UDP: every datagram if `applyToAllUDPPacket` is true; otherwise only the first fresh nonce of each cipher context. Stock client: one context per UDP underlay. Stock server: one per UDP session.

**Rewrite length `L`:** clamp `maxLen` to ≤ 24 and `minLen` to ≤ `maxLen`, then draw `L` uniformly from `[minLen, maxLen]`.

| Type | Rewrite of bytes `[0, L)` |
|---|---|
| RANDOM | none |
| PRINTABLE | Leave bytes in `0x20..0x7E` alone. If a byte has its high bit set and clearing that bit makes it printable, clear the bit. Otherwise replace the byte with a uniformly random printable character, using 16-bit big-endian CSPRNG draws: reject values ≥ 65,455, otherwise use `0x20 + value mod 95`. |
| PRINTABLE_SUBSET | `b → A[b & 0x3F]` with `A = "WKYu29q87rl6ifoVgGGyiAN7JwYx8sgTSAebhHsySEeTfZKzWDOzhX6D1xneQlx0"` (some symbols repeat, by design) |
| FIXED | Copy one configured prefix, chosen uniformly at random, over the start of the nonce. An empty list behaves as RANDOM. Length bounds are ignored. |

The hint is computed after the rewrite.

### 3.4 Padding content

Notation: `R(n)` for positive n is a small-biased integer in `[0,n)`: draw integer K uniformly from `0..n` inclusive and independent real U in `[0,1)`, then return `floor(K·U^1.5)`. Define R(0)=0. Thus selecting an inclusive length a..b uses `a+R(b−a+1)`, not `a+R(b−a)`. Non-security random choices need these distributions but need no prescribed global PRNG sequence. Nonces and random content require a CSPRNG; expose bounded test injection only in test facilities.

**Data/ACK prefix and suffix:** length `R(max+1)`, filled with CSPRNG bytes.

**Session suffix:** each user name gets one of two strategies, stable for that name. Select `FI(2, username + " 3.40.0")`: 0 means printable-run, 1 means bit-bias.

*Printable-run strategy:*

1. `run = min(max, Q)`, where `Q = 24 + FI(17, hostname + " 3.40.0")`.
2. Length = `run + R(max − run + 1)`, filled with CSPRNG bytes.
3. A window of `run` bytes, starting at a uniform offset in `[0, length − run)` (or 0 when the length equals `run`), goes through the PRINTABLE rule.

*Bit-bias strategy:*

1. Simulate `E` random bytes: `E = 64 + payloadLen` on TCP, `E = 88 + payloadLen` on UDP.
2. Let `b` be the minority bit (ties count as 0), `x` its count, and `t = 0.325`.
3. `minBytes = ceil(max(0, floor(x/t − 8E)) / 8)`.
4. Length = `max` if `minBytes ≥ max`, else `minBytes + R(max − minBytes + 1)`.
5. `flips = clamp(floor((E + length)·8·t) − x, 0, 8·length)`.
6. If `b = 0`: start from all `0xFF` and clear `flips` uniformly random bits, drawn with replacement. If `b = 1`: start from all `0x00` and set `flips` bits.

### 3.5 TCP fragmentation option

When enabled, stock splits **only session segments (types 2–5)** into several socket writes:

- Piece length: uniform in `[a, max(a, floor(total/2))]`, where `a = floor(sqrt(total)) + 1`; the last piece is truncated.
- After every piece, sleep a uniform `[0, maxSleepMs]` ms.

Data and ACK segments are written whole. **[dbby choice]** Match this exactly.

### 3.6 Per-direction semantics

Each endpoint applies its own pattern to what it sends. Nothing is negotiated.

Low entropy:

- A client sends type 10 whenever its mode ≠ 0.
- A server sends type 11 only when its own mode ≠ 0 **and** it has already received type 10 in that session. It then uses its own mode and rotation.
- Receivers always decode types 10/11, whatever their own config says.

---

## 4. Multiplexing, sessions, reliability and underlays

### 4.1 Objects

| Object | Client | Server |
|---|---|---|
| Underlay | one TCP connection, or one connected UDP socket, to one endpoint | one per accepted TCP connection; one per UDP listening socket, shared by all peers |
| Session | a bidirectional byte stream identified by a 32-bit ID within its underlay | same |
| Accept backlog | — | 64 pending SOCKS setups per underlay, held until a successful SOCKS reply or setup termination. When it is full, a UDP open request is dropped without registering, ACKing or recording the source (the client retransmits). TCP registers OPENs within the global session limit and reads their SOCKS requests before proxy workers wait cancellably for backlog capacity; the serialized reader never waits for a proxy backlog token. Global session-capacity exhaustion receives a status-1 TCP close; UDP opens are dropped for retry. |

### 4.2 Session IDs

The client draws a uniform random uint32. **[dbby choice]** Redraw on 0 or on a collision within the same underlay. The server rejects ID 0: TCP closes the underlay, UDP drops the datagram. An open request for an ID that is already live is ignored.

### 4.3 Sequence numbers

Each direction of a session has a `nextSend` counter starting at 0. It is shared by the open request/response, data fragments, the close request and the close response. ACKs consume no value.

A baseline close request takes a fresh sequence number when constructed. Version 1.0 does not reserve a retry sequence. **[dbby choice]** Refuse new writes and replace the session before a 32-bit sequence wraps; ordinary sequence comparisons are unsigned numerical comparisons, not modular ordering. No zero-ID session is created.

### 4.4 Session states

States only move forward: `INIT → ATTACHED → ESTABLISHED → CLOSED`.

| Event | Client | Server |
|---|---|---|
| Added to underlay | → ATTACHED | → ATTACHED (created when the open request arrives) |
| First application Write | Queue an open request. If low entropy is OFF and the write is ≤ 1024 bytes, the request carries the whole write as payload and Write returns its length; otherwise the payload is 0 and the bytes follow as data. | — |
| Open request received | — | Check quota. If exhausted, set status 1 and close gracefully. Otherwise admit the opening payload into the receive buffer, then register the session, queue an open response (no payload) and move to ESTABLISHED. A UDP payload-admission failure drops the open without registration or response so it can be retried. |
| TCP: the reader consumes the open response | → ESTABLISHED | — |
| UDP: an open response OR any data segment arrives | → ESTABLISHED | — |
| UDP while ATTACHED | Only the open request may be sent; ACKs and heartbeats are suppressed; data waits | — |
| TCP while ATTACHED | Data follows the open request without waiting | — |

Version 1.0 uses the single-stage termination behavior in 4.7.

### 4.5 Stream underlay (TCP) sessions

- TCP delivers in order, so data goes straight to the session's receive queue, ordered by seq. There are no ACKs, no retransmission and no heartbeat. Received types 8/9 are ignored.
- Data metadata still fills `windowSize` with the free receive capacity. `unAckSeq` stays 0 in stock because TCP never advances it. **[dbby choice]** Send the same values; never interpret them on TCP.
- **Backpressure:** a full receive queue (4,096 segments) blocks the underlay read loop. That stalls every session on that TCP connection (head-of-line blocking). `mieru-dbby` keeps this model on TCP. It MAY add a per-session byte cap that blocks the same way.
- **Graceful close:** queue a close request (status = session status) behind pending data. Once it is written, the session is closed; no response is awaited. A baseline close request that has not been handed off within the bounded 1-second poll is sent directly, after which the session closes. This does not guarantee delivery of queued bytes.
- Close request received → send a close response, then invoke the baseline local close procedure. Close response received → invoke that procedure. That procedure can itself emit a close request if local close has not already begun; do not model received close as only a silent teardown.
- Data or ACK for an unknown ID → send a close request `{id, seq = received unAckSeq, status 0}`. Close messages for unknown IDs are ignored.

### 4.6 UDP reliability and scheduling — baseline

The session is an ordered byte stream. Receive and outstanding-send buffers each hold at most 4,096 segments; the pending-send queue holds at most 1,024; bounded per-session input dispatch holds at most 256. Byte limits in 6.2 apply in addition. Opening request/response and data participate in sequence ordering. A client opening UDP session sends only its open request, with its possible piggybacked body; later queued data, ACKs and heartbeat wait until an open response or server data establishes the session. This behavior already belongs to the baseline.

| Item | Baseline behavior |
|---|---|
| Peer window | Initially 16; replaced by each data/ACK advertised window |
| Receive window | `max(0,4096−reorder-buffer count−delivery-queue count)` in segments; an additional byte cap may conservatively reduce it |
| Send window | `max(0,min(cwnd−outstanding count,peerWindow))` |
| Cumulative ACK | `unAckSeq` acknowledges every sequence strictly smaller; baseline can also retire a close request this way |
| Receive data | Process its cumulative ACK, then discard past/duplicate sequences; buffer future sequences within capacity; move contiguous sequences to delivery queue, advancing next expected seq once per segment. Data beyond the window is dropped. Request an ACK even when duplicates need reacknowledgement. |
| Standalone ACK | Contains current next expected seq and free receive window; consumes no sequence and is not retransmitted. Nonempty ACK bodies are authenticated and ignored. |
| Delayed ACK | Coalesce requests within 1 ms; do not keep postponing an already pending deadline. ACKs ignore send-window limits. |
| Heartbeat | Established idle UDP sends an empty ACK after 5 s plus uniform integer jitter in −1,000..1,000 ms; redraw after each standalone ACK/heartbeat. Any send refreshes idle-send time. |
| RTT samples | Positive elapsed time from last transmission to cumulative ACK of every retired segment, including retransmitted segments, measured in microseconds |
| RTT estimator | First sample s: SRTT=s, RTTVAR=s/2. Later: RTTVAR=0.75·oldRTTVAR+0.25·abs(oldSRTT−s); SRTT=0.875·oldSRTT+0.125·s. Later updates use IEEE-754 binary32 arithmetic on integer microsecond values and truncate back to whole microseconds. Ignore nonpositive or infinite samples. |
| Effective RTO | **2 s before the first measurement**, regardless of multiplier. Afterwards `1.5·(SRTT+max(4·RTTVAR,10 ms)+1 ms)`, truncated to integer nanoseconds. |
| Attempt timeout | For total transmission count k starting at 1: `min(10 s, effectiveRTO·floor(1.5^k))`. The floor is before multiplication. Before any RTT sample, successive timeout durations are 2 s, 4 s, 6 s, 10 s, then capped at 10 s. |
| First timer check | If outstanding buffer was empty, schedule first check at `min(segment deadline,send time+10 ms)`. The early check itself does not authorize an early retransmission. Otherwise maintain the earliest outstanding deadline. |
| Fast retransmit | A standalone ACK with cumulative bound equal to an outstanding segment's seq increments its duplicate count. Three such ACKs allow an early retry only if it has been transmitted once. Baseline does not wake the output loop solely on reaching this threshold; another event or deadline runs it. Reset duplicate count on retransmission. Reverse data cumulatively acknowledges but does not add duplicate-ACK counts. |
| Retry budget | At most 20 total transmissions of an ordinary retained segment, including the original. If still retained when the output loop next examines it at the limit, abort. This is not 20 retries in addition to the original. |
| Idle receive expiry | Remove sessions with no received segment for 60 s; maintenance runs every 5 s. |

Output runs on send-work, ACK, heartbeat and retransmission events. First examine outstanding segments in sequence order and retransmit eligible ones, independently of the send window. Recompute the metadata timestamp and next-expected bound and regenerate encryption, padding, and any low-entropy mask. Then send eligible queued segments while there is more than one free outstanding-buffer slot. Suppress new sends if the send window is zero; compare this round's total transmissions with the current send window. There is no baseline rule holding close until all data is acknowledged. Finally send any due ACK/heartbeat. A timer must always be rescheduled into the future when no work is due; do not busy-spin.

Congestion window is clamped to 16..4,096 segments. Start at 16 in slow start; add 1 per acknowledged segment. Outside slow start, after a reduction set `K=cuberoot(Wmax·0.3/0.4)`, and on each ACK compute `floor(0.4·(t−K)^3+Wmax)+floor(A/16)`, where t is elapsed seconds since reduction and A counts ACKed segments since it. An early retry indicates loss: remember the prior W as Wmax, multiply W by 0.7 with integer truncation, and leave slow start. Timer loss resets W to 16 and restarts slow start. Timer loss wins if both occur during one output round.

### 4.7 Baseline close and its delivery limitation

Starting close makes new writes fail. Reads may consume already queued bytes and then finish; pending outgoing data is not a delivery guarantee. For attached or established sessions, a graceful close constructs a close request at the next send sequence and appends it behind queued data. Poll at 1-ms intervals for up to 1,000 iterations for hand-off to the underlay; if insertion or hand-off fails, attempt the same constructed request directly. Then close, clear outgoing queues and outstanding retransmissions, and await no close response. No retry survives finalization. An error close attempts one request immediately and finalizes. Baseline teardown/removal invokes graceful close. An attached client may emit a close even if its open has never been sent.

A received close request sends a close response immediately using the local next send sequence, increments that sequence, then invokes local close. A received close response also invokes local close even if this side did not initiate one. Close for an unknown or already finalized session is ignored. Unknown-session data/ACK can elicit a close request with sequence equal to the received cumulative-ACK bound. There is no receive-gap grace period or special truncated-EOF signal in this baseline.

Consequently, a lost final UDP data segment can be abandoned, and a remote close can overtake a gap and yield a short stream ending in EOF. This is an observed baseline limitation to document, not a successful application-delivery result. Version 1.0 tests must record it separately from interoperability on complete transfers. Never require synthetic corruption, buffer mutation, or resource leaks just to imitate an implementation defect.

### 4.8 Server quota (S2)

Track, per user, session-stream bytes read by the server (upload) and written by it (download), as time series. These include tunneled SOCKS requests/replies and inner UDP framing; they exclude outer encryption, padding, ACKs and retransmission overhead. Count stream bytes once, not again on retries. A quota `{days, megabytes}` is exhausted when `floor((up + down over the last days·24 h) / 1,048,576) > megabytes`. The check runs on every open request. When any quota is exhausted, the server replies with a status-1 close request instead of an open response. Existing admitted sessions are not continuously terminated merely because a later counter crosses the threshold. **[dbby choice]** Quota accounting must be initialized before admission and never fail open due to a missing counter; define bounded rolling retention covering every configured quota interval. The current implementation retains 128 buckets × 32 bytes = 4,096 bytes per quota-bearing user, plus accounting/map overhead. Width is `ceil(longest days*86400/127)` seconds. Require width ≤ `shortest days*86400/20` seconds (5%); reject the whole configuration/reload if this fails, preserving the old registry. Thus 1-day plus 6-day windows pass; 1-day plus 7-day or 3,660-day windows fail; a single 3,660-day window passes. Each bucket preserves its first occupied second and coalesces later bytes at the last occupied second. Expiry is never early and new traffic is delayed less than one width. Reloads preserve already coarsened samples until expiry, so their prior width can temporarily exceed the new precision bound. Removing quotas clears history, enabling quotas starts subsequent history, and cumulative metrics survive both. Partial successful writes count every accepted byte exactly once even when the remaining write fails.

### 4.9 Underlay error handling

| Error | TCP | UDP |
|---|---|---|
| Authentication failure, or replay of the first block | Bounded discard described below, then close | drop |
| Protocol error (type, timestamp, length, wrong first segment) | close at once | drop |
| Read timeout (60–120 s, fixed per instance) | re-arm; not an error | same |
| Server `tcpIdleTimeout` (≥ 60 s; 0 = off) | close a TCP underlay idle in both directions, even if it has sessions; rearm at last activity plus timeout, using the remaining duration | — |
| First TCP segment from a client | must be an open request with a non-zero ID, or protocol error | first authenticated datagram must be client-direction; an open request must have a non-zero ID |

For the baseline discard distribution, use R and FI from Section 3: deadline in milliseconds is `1000+R(9000)+FI(50000,hostname+" 3.40.0")`. Buffer cap is `2^(12+FI(4,hostname+" 3.40.0"))` bytes. Minimum bytes to discard is `R(bufferCap−254)+FI(256,hostname+" 3.40.0")`; zero ends immediately, otherwise discard at least that minimum but at most the buffer cap or until deadline/EOF. Cancellation always interrupts discard. Ordinary read timeout is `60+FI(61,hostname+" 3.40.0")` seconds. These choices camouflage failure timing; resource limits still apply.

### 4.10 Server UDP demultiplexing

For each datagram, in order:

1. Require length ≥ 72.
2. Replay check.
3. Try keys of live sessions whose remote address equals the source (IP, port and zone).
4. If none matches, run user discovery (4.12).
5. Parse and authenticate the complete segment, then dispatch by session ID. **[dbby choice]** Confirm that the source address and authenticated identity/key agree with an existing session before delivery; a session ID is never authorization. Different users sharing one source IP must work.

A session's remote address is fixed at open; there is no migration. A client drops datagrams that do not come from its server.

### 4.11 Client underlay scheduling

| Rule | Value |
|---|---|
| Multiplex factor `f` | off 0, default/low 1, middle 2, high 3 |
| Reuse | `A` = usable underlays (not closed, not disabled). If `f > 0`, draw `n` uniform in `[0, |A|·f]`; if `n < |A|·f`, reuse `A[floor(n/f)]`; otherwise create a new one. `f = 0` always creates a new one. |
| New underlay endpoint | uniform over all (host, port, transport) endpoints |
| Idle | An underlay with no sessions, no pending dials and nothing scheduled for `120 s + Q′` (Q′ fixed per instance in [0, 60] s) is disabled. It is closed once it has also been disabled for that long. |
| Volume | stop scheduling after `512 MiB << f` in either direction |
| UDP key age | stop scheduling 60 s after the UDP underlay was created |
| Maintenance / dial timeout | 5 s / 10 s |

**[dbby choice]** Count complete wire bytes in both directions for volume scheduling, including first nonce, authentication tags, codec expansion and padding. Reclaim an idle permanently unusable underlay when admitting new work (multiplexing off, exhausted volume, aged UDP key); preserve active sessions and the normal disabled-underlay retirement interval.

### 4.12 Server user discovery (S2)

**Registry.** A generation is an immutable list of users sorted by name. **[dbby choice]** Reject an entire configuration or reload atomically if any user has an empty/duplicate name, a name over 64 bytes, or invalid credential material; preserve the last valid registry. Do not silently drop bad accounts. Publishing a new generation is atomic. A discovery that races with a reload retries against the new generation on both successful and unsuccessful stale trials. Current credential validation, draining checks, quota-policy selection and usage-reference acquisition are one server-locked admission operation. Preserve the underlay-to-server lock order; established sessions retain their snapshots.

**Trial order.** For new-context discovery each trial tries the previous, current, then next slot key, and each user is tried at most once:

1. Users cached for this source IP whose hint matches.
2. Every other user whose hint matches.
3. Cached users without a hint match (skipped when the hint is mandatory).
4. Everyone else (skipped when the hint is mandatory).

**Source cache** **[performance; optional for dbby]**:

- Key: 16-byte IP; IPv4 is normalized to IPv4-mapped form; port and zone are ignored.
- Size: 4,096 buckets × 4 ways, with 16 users per source.
- Lifetime: 600 s.
- Recorded only after the first segment has fully validated and been dispatched.

---

## 5. Remote proxy layer inside a session

### 5.1 Request and reply

Inside the authenticated session the client writes a bare SOCKS5 request. There is no tunneled SOCKS method greeting: local SOCKS method/password authentication occurs at the client bridge, while protocol credentials authenticate the encrypted transport to the remote server.

| Field | Size | Value |
|---|---|---|
| VER | 1 | 5 |
| CMD | 1 | 1 CONNECT, 3 UDP ASSOCIATE (2 BIND gets reply 7) |
| RSV | 1 | 0 |
| ATYP | 1 | 1 IPv4 (4 bytes), 4 IPv6 (16 bytes), 3 domain (1 length byte + 1..255 bytes) |
| DST.ADDR / DST.PORT | var / 2 | big-endian port |

The reply has the same layout, with REP instead of CMD and BND instead of DST. The server allows 10 s to read the request; the client allows 10 s to read the reply.

Reply codes:

| Code | When |
|---|---|
| 0 | success |
| 2 | egress rejected, including the private/loopback policy |
| 3 | network unreachable, or no resolved IP fits the dual-stack preference |
| 4 | domain resolution failed, or any other connect failure |
| 5 | connection refused |
| 7 | command not supported |
| 8 | address type not supported |

Error replies carry BND `0.0.0.0:0`.

### 5.2 CONNECT

The server resolves a domain using its static `hosts` map first, then the `dualStack` preference (USE_FIRST_IP, PREFER_IPv4, PREFER_IPv6, ONLY_IPv4 or ONLY_IPv6). It dials TCP, replies 0 with BND set to the outbound socket's local address, and copies bytes both ways. Either side closing closes the other.

Static DNS keys are normalized once at construction (lowercase, one trailing dot removed); reject ambiguous normalized duplicates. Construction owns the validated expanded port bindings and the DNS map, so later caller mutations cannot change startup or routing.

Client handshake modes:

- *standard:* send the request, wait for the reply, then pass data.
- *no-wait:* defer the request until the first application Write, combine it with those bytes, and consume the real reply internally before delivering application reads. A read-first application may wait for a write. The local CLI bridge may return provisional CONNECT success; this is not destination success. Its UDP ASSOCIATE must complete the remote exchange and reserve the relay before reporting success. The SDK may explicitly offer deferred association, but that option must be separate and documented. A first-write timeout before the CONNECT request is committed preserves that request for retry after resetting the deadline; partial commitment with uncertain framing aborts the session.

### 5.3 UDP ASSOCIATE (packet over stream)

The client sends CMD 3. After the initial egress-policy check, the server ignores DST for UDP routing. The server opens an ephemeral wildcard UDP socket and replies 0 with BND `0.0.0.0:<port>`; the port is informational only. From then on, the session stream carries frames:

| Field | Size | Value |
|---|---|---|
| start | 1 | `0x00` |
| length | 2 | big-endian `X`, 0..65,535 |
| body | `X` | SOCKS5 UDP datagram: RSV `0x0000`, FRAG `0x00`, ATYP, DST.ADDR, DST.PORT, DATA |
| end | 1 | `0xFF` |

A bad marker or an oversized frame is a stream error and ends the association. A partial frame read/write interrupted by a deadline or other error ends that association; a zero-byte uncommitted deadline error can be retried. Consuming a complete frame into a short caller buffer returns `io.ErrShortBuffer` and preserves the next frame.

**Client → server:**

- The body must be longer than 6 bytes, with RSV = 0 and FRAG = 0, and a complete address and port: at least 10 bytes for IPv4, 22 for IPv6, or `7+domainLength` for a nonempty domain. Unsupported address type, truncated header, empty domain or invalid reserved/fragment bytes ends the association.
- A domain DST is resolved per datagram. A resolution failure drops that datagram only.
- An empty DATA is sent as a zero-length UDP datagram, never dropped. The entire body including SOCKS header must fit 65,535 bytes; use wide arithmetic before adding overhead.
- The server remembers the received header for each resolved `ip:port`. This cache owns an immutable copy, replaces the previous header on a later request to that endpoint, and is bounded by the association limits. Eviction permits an IP-form fallback response.

**Server → client:**

- Datagrams from any source are accepted.
- The header is the remembered one, so a domain-form DST is echoed back in domain form; otherwise an IP-form header is built from the source.
- Zero-length payloads are delivered.

The association ends when either direction fails or the session closes, and its UDP socket is then closed.

### 5.4 Server egress policy (S2)

- **IP destinations:** a private (RFC 1918, ULA) or loopback IP gets reply 2, unless the user has `allowPrivateIP` or `allowLoopbackIP` respectively.
- **Domain destinations** are not resolved for this check. Only these names, compared case-insensitively with one trailing dot removed, count as loopback:
  - IPv4: `localhost`, `localhost4`, `localhost.localdomain`, `localhost4.localdomain4`;
  - IPv6: `localhost6`, `ip6-localhost`, `ip6-loopback`, `localhost6.localdomain6`.
- An IP literal sent as a domain is checked as an IP.
- The same initial check applies to CONNECT and UDP ASSOCIATE. The library and local bridge send initial UDP ASSOCIATE DST `0.0.0.0:0`, requiring `AllowLoopbackIP`; `AllowPrivateIP` alone is insufficient. Inner datagrams retain baseline private/loopback semantics; unspecified addresses additionally require `AllowLoopbackIP` and resolved link-local unicast/multicast addresses require `AllowPrivateIP` for every datagram. The README gives the tested TCP/UDP permission matrix.
- **[dbby choice]** A policy hook (6.2) also lets the embedding app check each datagram and each resolved address.
- Stock egress-proxy chaining is **[dbby choice]** out of S2 v1. `compat` rejects any non-empty `egress` section with an explicit error.

### 5.5 Client UDP API semantics

- `WriteTo` wraps the payload in a SOCKS5 UDP header for the destination (IPv4, IPv6 or domain) and frames it.
- `ReadFrom` unframes and unwraps.
- An empty payload returns `n = 0` and no error, never EOF.
- A domain-form source address is returned as a typed host:port value only when the caller opts in; otherwise that datagram is an error. Provide original `Addr` semantics implementing `net.Addr` with host, port and network, without forcing a DNS lookup. `ListenPacketWithOptions(ctx, PacketOptions{AllowDomainAddresses:true})` selects this behavior; `ListenPacket(ctx)` uses false. A short read buffer returns `io.ErrShortBuffer` after consuming that one frame without desynchronizing the next one (dbby choice).

---

## 6. Public Go SDK (`mierudbby`), `S2` server, `C1` config and compat

### 6.1 Module and dependency contract

The module is `github.com/DobbyVPN/mieru-dbby`, root package `mierudbby`. Its public subpackages are `compat` and `localsocks`; the one executable lives at `cmd/mieru-dbby` and is named `mieru-dbby`. These are names of the new project. Internal organization is the author's choice. The library MUST be pure Go and embeddable without a subprocess, privilege requirement, management daemon, generated source, or global listener.

Use the standard library and `golang.org/x/crypto` for cryptography. A maintained Apache-2.0/MIT/BSD-compatible pure-Go TOML parser MAY be added for native configuration; otherwise implement and document the supported TOML 1.0 subset. It must support every provided native example and all config types, presence, tables, arrays of tables, quoted strings, integers, booleans and comments. Unsupported TOML must fail explicitly. The `compat` subpackage itself uses only the standard library and this project's plain model types; no external protobuf, gRPC, or TOML dependency is permitted in it. Native JSON uses the standard library. A CGO-disabled build must work.

All names in the following API tables are original requirements for this module; they do not prescribe implementation structure.

### 6.2 Config structs (`C1`)

These are plain structs. Persisted fields carry lowerCamel `json` and `toml` tags. Traffic-pattern fields are pointers, so unset differs from zero. Runtime-only hooks are tagged `json:"-" toml:"-"`.

**`ClientConfig`**

| Field | Type | Default / rule |
|---|---|---|
| `Username` | string | 1..64 bytes |
| `Password` / `HashedPassword` | string / 64-char hex | exactly one is required; the password is ≤ 64 bytes |
| `Servers` | `[]Endpoint{Host; Ports []PortSpec{Port int; Range "a-b"; Network "tcp"/"udp"}}` | at least 1 server and 1 port; `Host` is an IP literal or a domain |
| `MTU` | int | 0 means 1,400; otherwise 1,280..1,500 |
| `Multiplexing` | `""`, `"off"`, `"low"`, `"middle"`, `"high"` | `""` means low |
| `HandshakeNoWait` | bool | false |
| `TrafficPattern` | `*TrafficPattern` | nil = all fields unset |
| `UnsafeLegacyUDP` | bool | false |
| `Limits` | `{MaxUnderlays, MaxSessions, MaxSessionRecvBytes int; ReplayCapacity *int; DialTimeout, HandshakeTimeout time.Duration}` | omitted/zero capacities use documented defaults except explicit replay capacity zero disables; every limit is bounded |
| `Transport` | `{Dialer, PacketDialer, Resolver}` (runtime only) | nil means OS defaults |

**`ServerConfig`**

| Field | Type | Rule |
|---|---|---|
| `ListenAddress` | string | IP literal, or empty for all interfaces |
| `Ports` | `[]PortSpec` | at least 1 |
| `Users` | `[]User{Name, Password, HashedPassword, Quotas []Quota{Days, Megabytes}, AllowPrivateIP, AllowLoopbackIP}` | at least 1 valid user; quota values > 0 |
| `MTU` | int | as for the client |
| `UserHintMandatory` | bool | false |
| `TCPIdleTimeout` | Duration | 0 = off, otherwise ≥ 60 s |
| `DNS` | `{DualStack string; Hosts map[string]string}` | |
| `TrafficPattern` / `UnsafeLegacyUDP` | as for the client | |
| `Limits` | client limits plus `MaxConcurrentSessions`, `AcceptBacklog` (default 64) | |
| `Transport` | `{StreamListen, PacketListen, EgressDialer, EgressPacketListen, Resolver}` (runtime only) | |
| `Policy` | `func(ctx context.Context, user string, dst Addr, cmd byte) error` (runtime only) | nil means the rules in 5.4 |

`Transport` is an injectable set of functions/interfaces. Stream dial and egress dial accept `(context.Context, network string, address string)` and return `(net.Conn,error)`; packet dial accepts those arguments and returns a connected packet abstraction supporting `net.PacketConn` operations with a fixed peer; stream listen returns `net.Listener`; packet listen and egress packet listen return `net.PacketConn`. Resolver accepts a context and hostname and returns numeric addresses with an error. Local bridge listen hooks have the same listen forms. Nil hooks use documented OS defaults. All actual socket creation, including local relays, goes through the selected hook; never bypass a supplied hook on fallback, reconnect, or a new address family. Hooks must honor cancellation; hook failure must release partially opened resources.

Keep the original context values through derivation of deadlines/cancellation. In particular, do not substitute a background context for one carrying socket-protection information. The embedding owner can supply a lifetime context for maintenance and resolution; operation contexts remain authoritative for their operation. DNS decisions, sockets, and IPv4/IPv6 fallbacks must be testable with fake hooks.

**Required finite defaults (dbby choices):** client maximum 32 underlays and 256 total sessions; server maximum 512 accepted TCP underlays and 1,024 concurrent sessions; maximum 256 pending dials/handshakes per instance; independent 4 MiB receive and charged send budgets per session and aggregate payload budgets 128 MiB client / 256 MiB server; accept backlog 64; maximum 1,024 remembered endpoints per UDP association; maximum 4,096 configured users, 1,024 normalized endpoint bindings and 64 quotas per user. `MaxSessionRecvBytes` accepts 32,768..4,194,304 bytes (zero selects the default). Reject a single reservation larger than its per-session or aggregate capacity immediately; a satisfiable wait remains cancellable, including during the absolute 10-second first-TCP authentication/admission budget. Sender queues count against the aggregate payload budget, with separate per-session receive and send limits. UDP future fragments occupy at most half the session receive limit, regardless of either endpoint’s MTU. UDP sends and future fragments each have an independent quarter of the aggregate budget, together preserving half for contiguous input. Retained payload is bounded by `min(instanceBudget, 2 × MaxSessionRecvBytes × admittedSessions)`. Retired underlays count against `MaxUnderlays` until socket closure completes. Count native data, ciphertext, expanded codec data and retained slices when budgeting. Apply backpressure or refuse admission before allocation; never buffer indefinitely. A fixed bounded worker count plus a documented constant number per admitted underlay/session/association is required; no goroutine per unadmitted datagram. Quota retention and logs must also have finite caps. Publish the exact memory-bound formula including replay caches, metadata and active workers. These are capacity bounds, not measured memory claims.

`ReplayCapacity` is an optional integer: omitted uses 65,536 per generation for a client and 4,194,304 for a server; explicit zero disables. Other integer capacity values use documented defaults only when omitted/zero and reject negative values; memory ceilings must remain finite. Replay memory is budgeted separately from payload memory and documented. Durations persist as Go duration text. Port/range values are 1..65,535 inclusive; exactly one of port or inclusive range is allowed. DNS names are not locally resolved when they represent a destination to be resolved by the remote server. Explicit hooks may impose stricter caps.


### 6.3 Client lifecycle

| Call | Contract |
|---|---|
| `NewClient(cfg)` | Returns `(*Client,error)` after full validation; no socket I/O or background work; typed errors |
| `Dial(ctx, "tcp", addr)` returning `(net.Conn,error)` | Opens a session (new or reused underlay) and runs CONNECT in the configured mode. Cancelling `ctx` before a standard handshake finishes aborts the session and returns `ctx.Err()`. In deferred mode, Dial may return before the handshake; its pending I/O then surfaces `ctx.Err()` if cancelled before completion. After successful remote handshake the conn is independent of that operation context. |
| `ListenPacket(ctx)` returning `(net.PacketConn,error)` | Opens a UDP ASSOCIATE session; semantics in 5.5 |
| `UpstreamIPs() []net.IP` | Numeric cached server IPs, v4 and v6, never destination IPs; literal endpoint IPs are available at construction. Resolve names with the context-bearing method before a VPN needs its bypass list. `UpstreamIPsContext(ctx) ([]net.IP,error)` resolves through the injected resolver and refreshes the cache. |
| `Close()` | Idempotent. Aborts sessions, closes underlays, and returns only after every goroutine and ticker has exited. A later Dial returns `ErrClosed`. |
| `Shutdown(ctx)` | Request baseline session close per 4.7, then Close; abortive once `ctx` ends |

### 6.4 Server lifecycle (`S2`)

| Call | Contract |
|---|---|
| `NewServer(cfg)` | Full validation, no socket I/O; returns `(*Server,error)` |
| `Serve(ctx)` | Binds all ports, all or nothing (one failure closes the others and returns the error), then runs until `ctx` ends; ends with an abortive Close |
| `Shutdown(ctx)` | Stops accepting, sends close requests, waits for sessions until `ctx` ends, then aborts. Returns only after every goroutine, ticker and socket is released. |
| `SetUsers([]User) error` | Validate fully, then atomically swap the registry generation; failed validation changes nothing. Sessions already running keep their authenticated identity, credential/key and quota-policy snapshot. |
| Egress | Built in, per Section 5. There is no accept-style hand-off in v1. |
| Metrics hook | Optional bounded synchronous counters/snapshots: per-user up/down bytes, auth failures by reason, replay hits, safe-mode payload failures. Periodic reporting is not needed for baseline operation. |
| `Close() error` | Idempotent abort; close listeners, sessions, sockets and workers; future Serve/Dial operations fail with `ErrClosed`. |
| `WaitReady(ctx) error` | Return only after all configured listeners are bound and servicing input, or return cancellation/startup failure. |

### 6.5 DobbyVPN `ProtocolDevice` embedding invariants

1. **Socket protection.** The embedding contract supplies a device-factory context carrying socket-protection scope. Every socket to a mieru server MUST be created through `Transport` hooks built from that context. `mieru-dbby` never calls `net.Dial` directly.
2. **Proxy address before Open.** DobbyVPN reads the proxy address *before* it calls `Open()`, and an empty value is fatal. So `localsocks.New(ctx, client, opts)` returns `(*Bridge,error)` and binds through the local-listen hook `127.0.0.1:0` at construction and immediately exposes `user:password@127.0.0.1:<port>`, with random credentials per instance. `Open()` starts serving that same reserved listener; it MUST NOT release and rebind the port. `ProxyAddress() string` returns the credential-bearing address before Open, and `Addr() net.Addr` returns the listener address without credentials. If construction fails, release any reservation. Closing before Open also releases it.
3. **Authentication.** For the DobbyVPN bridge profile, RFC 1929 user/password with exactly those credentials is required. Every other method is refused. An explicit CLI-only no-auth profile may be used on loopback; it must not change this embedding default.
4. **UDP relay.** tun2socks sends UDP ASSOCIATE with DST `0.0.0.0:0` and allows 5 s for the exchange. It connects a UDP socket to BND, and replaces an unspecified BND IP with the control connection's peer IP. Therefore:
   - BND MUST be `127.0.0.1:<relay port>`;
   - every reply datagram MUST be sent from exactly that socket;
   - closing the control connection ends the association and frees the socket;
   - empty datagrams pass both ways.
5. **Close.** `Close()` is idempotent, releases the bound ports and joins all cleanup. `CloseContext(ctx)` initiates the same owner-managed cleanup but may return `ctx.Err()` before cleanup completes; ownership remains with the bridge lifetime watcher. A later `Close()` joins completion. A hook returning both a socket and an error relinquishes that socket to cleanup; recheck cancellation before publishing relay success.
   A local TCP upload FIN preserves download with a one-minute idle timeout renewed per received chunk. There is no tunneled write-half-close message, so FIN does not deliver destination EOF. A destination awaiting EOF before generating a response can stall until timeout; this is a protocol limitation.
6. **Optional capabilities DobbyVPN probes for:**
   - `UpstreamIPs() []net.IP`, used for the bypass policy, v4 and v6;
   - `IPv6Unavailable() bool`;
   - `WaitReady(ctx) error`, which MUST return promptly on cancellation. **[dbby choice]** It returns once the bridge is serving.
7. **Health integration.** Support a caller budgeting initial probes at 6 attempts of 5 s, 200 ms apart, then periodic probes every 10 s. Return cancellation promptly. A bound local port or provisional SOCKS reply does not prove upstream or destination health; an end-to-end probe must exchange nonempty data. This specification defines the adapter contract, not a claim that the external application has already been tested.

### 6.6 `compat` (standard library only)

Required entry points: `FromUpstreamClientJSON(data []byte) (ClientConfig,error)` selects `activeProfile`; `FromUpstreamServerJSON(data []byte) (ServerConfig,error)` imports S2; `FromUpstreamClientJSONProfile(data []byte, name string) (ClientConfig,error)` explicitly selects a profile; `FromMieruURI(uri string) (ClientConfig,error)` selects the active profile in a binary link; `FromMierusURI(uri string) (ClientConfig,error)` imports the query-form link. Keep CLI settings in a separately returned document/sidecar API when export round trips are offered. The required simple imports normalize transport settings and never silently activate local listeners. Imports are atomic and perform no I/O. Preserve optional-field presence before validation/default generation.

Limit input to 1 MiB and nested messages to depth 32. Reject overflowing/truncated varints, field number zero or above 536,870,911, illegal wire types, impossible lengths and duplicate JSON keys. Reject ambiguous duplicate profile names or a nonexistent active selection. Protobuf singular scalars use last-one-wins and repeated fields append; singular embedded-message occurrences merge field-wise. Unknown binary fields are skipped safely, not treated as an error. Groups (wire types 3/4) are unsupported and rejected. JSON schema key spelling is exact and case sensitive; Go decoder case folding is not accepted. Unknown JSON keys are errors, including in otherwise ignored known sections; maintain an explicit known-key schema for those sections. Reject simultaneous nonempty plaintext and hashed credentials as an intentional strict-import choice. Client-only user quota/permission data may be accepted but has no authorization effect at the server.

**Upstream JSON** uses the public lowerCamel keys listed here. Enums are written as name strings; reads accept names or integers. Absent fields are omitted on export. Unknown keys are an error on import.

Client JSON:

| Path | Maps to |
|---|---|
| `profiles[].profileName`, `activeProfile` | profile selection (the active one by default; `FromUpstreamClientJSONProfile` picks another) |
| `profiles[].user.{name,password,hashedPassword}` | credentials; user-side `quotas`, `allowPrivateIP`, `allowLoopbackIP` are accepted and ignored on client import |
| `profiles[].servers[].{ipAddress,domainName,portBindings[].{port,portRange,protocol:"TCP"/"UDP"}}` | Servers; a domain name wins over an IP |
| `profiles[].mtu` | MTU |
| `profiles[].multiplexing.level` | `MULTIPLEXING_DEFAULT`, `MULTIPLEXING_OFF`, `MULTIPLEXING_LOW`, `MULTIPLEXING_MIDDLE`, `MULTIPLEXING_HIGH` |
| `profiles[].handshakeMode` | `HANDSHAKE_DEFAULT`, `HANDSHAKE_STANDARD`, `HANDSHAKE_NO_WAIT` |
| `profiles[].trafficPattern` | see the trafficPattern shape below |
| `profiles[].dialer` | **[dbby choice]** rejected as unsupported (use `Transport`) |
| `rpcPort`, `socks5Port`, `socks5ListenLAN`, `httpProxyPort`, `httpProxyListenLAN`, `socks5Authentication`, `advancedSettings`, `loggingLevel` | accepted as inert CLI settings on the simple transport-config import; preserve in an explicit document sidecar when export is offered |

trafficPattern shape (used by client and server):

- `seed`, `unlockAll`
- `tcpFragment{enable, maxSleepMs}`
- `nonce{type, applyToAllUDPPacket, minLen, maxLen, customHexStrings[]}`, where `type` is one of `NONCE_TYPE_RANDOM`, `NONCE_TYPE_PRINTABLE`, `NONCE_TYPE_PRINTABLE_SUBSET`, `NONCE_TYPE_FIXED`
- `padding{maxMiddlePaddingLen, maxEndPaddingLen}`
- `lowEntropy{mode, maskRotation}`, where `mode` is `LOW_ENTROPY_MODE_OFF`, `LOW_ENTROPY_MODE_32`, `LOW_ENTROPY_MODE_40`, `LOW_ENTROPY_MODE_48` or `LOW_ENTROPY_MODE_56`, and `maskRotation` is `LOW_ENTROPY_MASK_NO_ROTATION`, `LOW_ENTROPY_MASK_ROTATE_RIGHT_1` … `_15`, or `LOW_ENTROPY_MASK_ROTATE_LEFT_1` … `_15`

Server JSON:

| Path | Maps to |
|---|---|
| `listenIPAddress`, `portBindings[]`, `mtu` | ListenAddress, Ports, MTU |
| `users[].{name,password,hashedPassword,quotas[].{days,megabytes},allowPrivateIP,allowLoopbackIP}` | Users |
| `advancedSettings.{userHintIsMandatory,tcpIdleTimeout}` | flags; `tcpIdleTimeout` is Go duration text, ≥ 1 min |
| `dns.{dualStack,hosts}` | DNS; `dualStack` is one of `USE_FIRST_IP`, `PREFER_IPv4`, `PREFER_IPv6`, `ONLY_IPv4`, `ONLY_IPv6` |
| `trafficPattern` | same shape as the client |
| `egress` | rejected if non-empty |
| `loggingLevel`, `advancedSettings.metricsLoggingInterval` | ignored |

**`mieru://` links** are `"mieru://"` followed by standard base64 (padded) of the protobuf binary encoding of the client config. `compat` contains a minimal proto3 wire codec:

- varint (wire type 0) and length-delimited (wire type 2) fields;
- unknown fields of wire types 0, 1, 2 and 5 are skipped;
- presence is kept, so an explicit 0 or false is encoded;
- negative int32 values use 10-byte sign-extended varints;
- repeated fields appear once per element.

Field numbers:

| Message | Fields |
|---|---|
| client document | 1 profiles (msg, rep), 2 activeProfile, 3 rpcPort, 4 socks5Port, 5 advancedSettings (msg), 6 loggingLevel (enum), 7 socks5ListenLAN, 8 httpProxyPort, 9 httpProxyListenLAN, 10 socks5Authentication (msg, rep) |
| profile entry | 1 profileName, 2 user, 3 servers (rep), 4 mtu, 5 multiplexing, 6 handshakeMode, 7 trafficPattern, 8 dialer |
| user entry | 1 name, 2 password, 3 hashedPassword, 4 quotas (rep), 5 allowPrivateIP, 6 allowLoopbackIP |
| quota entry | 1 days, 2 megabytes |
| server entry | 1 ipAddress, 2 domainName, 3 portBindings (rep) |
| binding entry | 1 port, 2 protocol (0 unknown, 1 UDP, 2 TCP), 3 portRange |
| multiplexing object | 1 level (0..4, in the listed order) |
| traffic-pattern object | 1 seed, 2 unlockAll, 3 tcpFragment, 4 nonce, 5 padding, 6 lowEntropy |
| TCP-fragment object | 1 enable, 2 maxSleepMs |
| nonce object | 1 type, 2 applyToAllUDPPacket, 3 minLen, 4 maxLen, 5 customHexStrings (rep) |
| padding object | 1 maxMiddlePaddingLen, 2 maxEndPaddingLen |
| low-entropy object | 1 mode, 2 maskRotation |
| local-auth entry | 1 user, 2 password |

Enum values: handshake mode 0 default, 1 standard, 2 no-wait. Dual stack 0..4, in the order listed above.

**`mierus://` links** (one per server):

```
mierus://<escaped user>:<escaped password>@<host>?<query>
```

IPv6 hosts are bracketed. The query is form-encoded, with keys sorted on export:

| Key | Value |
|---|---|
| `profile` | required |
| `mtu` | number |
| `multiplexing`, `handshake-mode` | enum names |
| `traffic-pattern` | standard padded Base64 of the binary traffic-pattern object |
| `port`, `protocol` | repeated, paired by position, same count; `port` is `n` or `a-b`; `protocol` is `TCP` or `UDP` |

Import fails on a missing user, password, host or profile; on a bad port or range; and on unequal port/protocol counts. **[dbby choice]** Unknown enum names are errors (stock silently maps them to 0). Exporting a `mierus://` link needs a plaintext password.


Binary field types: names/passwords/hex/addresses/ranges/durations are UTF-8 length-delimited strings; nested objects are length-delimited messages; integer, bool and enum fields are varints. For a known field with an incompatible wire type, reject. Preserve signed int32 seed values via low 32 bits of the decoded varint. Bool zero is false and any nonzero varint true. An absent optional scalar must remain absent. A present empty nested object is distinct from an absent one for round-trip purposes.

The client `advancedSettings` object contains `noCheckUpdate` (field 1, bool) and `metricsLoggingInterval` (field 2, string). A `dialer` object, if present, is rejected as unsupported, including through the binary import. Known JSON dialer keys are `protocol`, `host`, `port`, `socks5UDPAssociate`, `socks5Authentication`; recognize them only to give an explicit unsupported-feature error. Client/server logging-level enum numbers 0..6 map to `DEFAULT`, `FATAL`, `ERROR`, `WARN`, `INFO`, `DEBUG`, `TRACE`. Server JSON `advancedSettings` permits only `metricsLoggingInterval`, `userHintIsMandatory`, `tcpIdleTimeout`. `dns.hosts` is a string-to-string map. Empty `egress` is accepted; a nonempty object is rejected explicitly. Native config does not need binary server encoding.

All compatibility imports leave `unsafeLegacyUDP` false. Enabling legacy behavior is a separate native config/API decision after import. A base64 traffic-pattern value uses the traffic-pattern object field map above, not a client document. Standard Base64 characters `+`, `/`, and `=` must survive URI parsing; do not apply query-form plus-to-space decoding to the opaque body of `mieru://`.

Native JSON/TOML use the same normalized model. Provide `LoadClientConfig(reader, format)` and `LoadServerConfig(reader, format)` with typed validation errors identifying a field without printing passwords. JSON/TOML readers preserve zero/false presence and reject unknown keys and duplicate/conflicting definitions. Inline TOML tables are sealed and cannot be reopened by dotted assignments or headers; inline tables reject leading, trailing or repeated commas. Dotted assignments cannot traverse an existing array of tables; table headers may select its current element. Ordinary array values cannot become arrays of tables, and dotted-key table definitions cannot be redefined by table headers. Validation and import never alter the active config on failure. Native configuration exports, if offered, must not emit runtime hooks.

### 6.7 Standalone CLI — S2 and client bridge

Build `cmd/mieru-dbby` into one `mieru-dbby` binary. Required invocations are `mieru-dbby client -config <path>` and `mieru-dbby server -config <path>`; also accept `mieru-dbby -config <path> client` and the corresponding server form. Select JSON for `.json`, TOML for `.toml`; reject other extensions unless an explicit format flag is provided. Recognize roles only in positional argument slots, never in flag values. Print usage once and return a nonzero exit status for unknown flags, missing config, invalid config, bind failure or startup failure. Never daemonize implicitly.

Native loaders read the config object itself; CLI parsing unwraps the envelope before calling them. The CLI client file is an envelope with `client` holding the native ClientConfig and `socks` holding local options. The server envelope contains `server` holding ServerConfig. `socks` keys are `listenAddress` (default `127.0.0.1:1080`), `authentication` (`none` by default on loopback, or `password`), `username`, and `password`. Local SOCKS credentials are separate from transport-user credentials. The DobbyVPN bridge profile always uses randomly generated RFC 1929 credentials. An explicitly configured CLI password profile uses its supplied local credentials. A selected password profile with missing credentials is invalid and must never downgrade to no-auth. The CLI loopback default is separate from the authenticated DobbyVPN bridge default. Arbitrary LAN SOCKS listening requires an explicit listen address and password authentication.

On SIGINT/SIGTERM, stop accepting, request graceful baseline session close, and wait within a configurable shutdown deadline (default 10 s). Then abort remaining work, close all sockets, remove owned readiness artifacts and exit. A second signal may force abort. A clean user-requested shutdown exits zero; startup/runtime failure exits nonzero. No management daemon is needed. Multiple users and multiple TCP/UDP bindings must work in the server process, with immutable per-session authentication and quota attribution. An error binding any configured listener must close every listener already opened.

Provide `--socks-ready-file <path>` on the client and a machine-readable stdout readiness line. Emit exactly one line starting `MIERU_DBBY_READY ` followed by a JSON object with `version:1`, `role:"client"`, and `socksAddress:"host:port"`; the server uses `role:"server"` and a `listeners` array of `{network,address}`. Emit only after every required listener is bound and serving. This is local readiness, not a remote connectivity assertion. Logs go to stderr. Never print credentials or share links in readiness/stdout logs. The ready-file, when requested, contains the same JSON object; create through a same-directory temporary file, set POSIX mode `0600` (on Windows access follows the directory ACL; Go `Chmod` only toggles the read-only attribute), and atomically publish the complete file with same-directory hard-link no-replace semantics after readiness (fail if the filesystem cannot provide them). Refuse an unexpected existing artifact rather than overwrite someone else's file. Remove the published and temporary paths on shutdown/failure only after `Lstat` and `SameFile` confirm ownership of each. Test immediate cancellation, occupied ports, and partial startup. Random-auth credentials are available through the embedding API; an automated CLI harness may configure explicit local credentials.

Minimal client JSON (synthetic credentials and documentation address):

```json
{
  "client": {
    "username": "alice",
    "password": "test-only",
    "servers": [{"host": "192.0.2.2", "ports": [{"port": 8964, "network": "tcp"}]}]
  },
  "socks": {"listenAddress": "127.0.0.1:1080", "authentication": "none"}
}
```

Equivalent native client TOML:

```toml
[client]
username = "alice"
password = "test-only"
[[client.servers]]
host = "192.0.2.2"
[[client.servers.ports]]
port = 8964
network = "tcp"
[socks]
listenAddress = "127.0.0.1:1080"
authentication = "none"
```

Minimal server TOML (replace fixture credentials for deployment):

```toml
[server]
listenAddress = "0.0.0.0"
[[server.ports]]
port = 8964
network = "tcp"
[[server.users]]
name = "alice"
password = "test-only"
```

Use a UDP port binding on both candidate endpoints to select U2a; omitted `unsafeLegacyUDP` remains false. Stock UDP requires explicit `unsafeLegacyUDP = true` on the candidate endpoint and an accompanying warning. This flag has no TCP effect.

### 6.8 README and provenance artifact

The README MUST present an Apache-2.0 embeddable Go library and standalone multi-user server evolution of Mieru, independently implemented through two rooms and unaffiliated with the original project. State the baseline tag, product spec version and actual tested support. Explain that only approved behavioral specs and sanitized verifier reports cross the firewall; no upstream implementation, tests, documentation text, internal names, source-location references, or revision identifiers go to the clean author.

Explain U2a, its within-datagram nonce separation, residual nonce-allocation obligations, and the explicit unsafe compatibility switch. Link [enfein/mieru#338](https://github.com/enfein/mieru/issues/338) as the project reference. TCP interoperability and opt-in legacy UDP interoperability must be distinguished from default candidate-to-candidate UDP. Payload-free controls and provisional SOCKS success do not establish end-to-end interoperation. Document the baseline UDP close limitation honestly.

Include runnable quick starts for a library client, a library server, `mieru-dbby client -config client.toml`, `mieru-dbby server -config server.toml`, native JSON/TOML, both compatibility JSON imports, binary-link import, and the protected-socket/local-SOCKS adapter. Include readiness and signal-shutdown examples. Explain local SOCKS credentials separately from protocol credentials, cancellation/deadlines, all finite resource defaults, replay-cache memory, remote DNS, quotas, policy hooks and unsupported egress chaining. Provide a TCP/UDP × CONNECT/UDP-ASSOCIATE compatibility table with test status, not presumed passes.

Release publication requires exclusive registry write authority for the Release workflow’s `publish` job. This is an external administrative precondition: administrators must restrict package/Actions write grants and other publishing credentials, and the workflow cannot enforce or verify those registry permissions. Workflow concurrency and the local publication lock serialize cooperating publishers. Existing exact tags must match the candidate digest; every copy must re-read and verify the remote digest, failing on mismatch or inspection/digest errors. Registry tag writes remain unconditional. An independent writer can insert content between the absence check and copy and have it overwritten before verification, or replace content after verification. These checks do not provide registry-side compare-and-swap or immutable tags; digest references provide stable content identity.

The following repository counts describe the current implementation rather than the wire protocol. Regenerate both tables using `python3 scripts/update_metrics.py`; CI checks exact values with `--check`. Go tests count top-level `Test…` functions, excluding subtests and `TestMain`.

| Metric | Count |
|---|---:|
| Tracked files | 85 |
| Production Go files | 26 |
| Go test files | 34 |
| Go source lines (excluding tests and vendor) | 7645 |
| Top-level tests | 162 |
| Python release-policy tests | 16 |

Add a measured-metrics table with placeholders explicitly marked **not measured** for binary size, idle RSS, RSS under stated concurrency, goroutine count, throughput, RTT/handshake latency, and impaired-UDP delivery. Later measurements must include hardware, OS, Go version, build options, load, directions, codec/transport and test date. Do not copy upstream performance claims.

Ship `UPSTREAM.json` with this required schema (additional fields may not contain source locations or revision hashes):

```json
{
  "schema_version": 1,
  "project": "enfein/mieru",
  "baseline_tag": "v3.40.0",
  "spec_version": "1.0",
  "intentional_wire_deviations": [
    {
      "id": "U2a",
      "reference": "enfein/mieru#338",
      "url": "https://github.com/enfein/mieru/issues/338",
      "transport": "udp",
      "rule": "A nonempty payload uses metadata nonce plus one as a 192-bit big-endian integer; omit the derived nonce on wire.",
      "default": true,
      "legacy_opt_in": "unsafeLegacyUDP",
      "automatic_fallback": false
    }
  ]
}
```

Validate the schema version as integer 1, the three identity/version fields as strings with these exact values, the deviation list as a nonempty array, the URL as the specified issue reference, and its booleans as literal booleans. A normal build must not populate upstream revision hashes. Preserve this artifact with the spec and release evidence.

## 7. Deterministic baseline vectors

Hex strings denote bytes; concatenation has no separator. Use the supplied clock and synthetic credentials only in fixture tests. These fixtures contain no upstream Go source.

### KDF, hint, and time boundaries

Username `616c696365` (`alice`), password `746573742d6f6e6c79` (`test-only`), Unix time `1700000040`, metadata minute `01b05516`.

```text
credential = 3d13bbb840f05e50f98ddbf7a1d0e3f6b0bbcbaaf4719cab48400c85132f6bf0

slot 1699999920
salt = bf71147373a00aa9438b806fc65fef28ecd092f6ea992578e28dbbaeb914fa61
key  = 06fc61aa6a8260412e4e3807fd0579c7afe2b87b5b4d3ece43f9ab530b9fa317

slot 1700000040
salt = a93a74ae995047bb8ec3d7f2584a97d4bfffe25c81d83d19552e1bee60cda822
key  = 79f348e6c86a1a75b0ab525e60768912c92b692ccff59009272e5de9d1537a94

slot 1700000160
salt = 2112b9b256a032448e53a023924713e19f9fef67e59cb6448bd3faff128f485d
key  = 6619b3280ed33dc03228dac3c805c81f02b29496cb55872ccf692c443088ad12

nonce before hint = 000102030405060708090a0b0c0d0e0f1011121314151617
nonce after hint  = 000102030405060708090a0b0c0d0e0f101112134e3b9a70
```

At `1700000099.999999999` the selected slot is `1700000040`. At `1700000100.000000000` it is `1700000160`. At verifier minute `01b05516`, metadata minutes `01b05515`, `01b05516`, and `01b05517` pass freshness; `01b05514` and `01b05518` fail.

### Metadata, carry, and complete records

```text
OPEN = 020001b055160102030400000000000003020000000000000000000000000000
DATA = 060001b0551601020304102030400a0b0c0d0102020100030200000000000000
ACK  = 080001b055160102030400000000000000010010000000000000000000000000
LOW  = 0a0101b0551601020304102030400a0b0c0d0102020100100255555555000510

N    = 000102030405060708090a0b0c0d0e0f101112131415ffff
N+1  = 000102030405060708090a0b0c0d0e0f1011121314160000
N+2  = 000102030405060708090a0b0c0d0e0f1011121314160001

M = 3f8604b4e6fc798178e0446d76c1e23802bdc13dff95ed19b2b171ae43ff55372968a1188860fe90e9af94a4e07c5148
B = cdb3c5b26b3a4d443447989a50927e8379c37e
A = d64bcbefd76989e64d8b336938be45a7d07b0b86b8bbc3729072125968f8a7d3a0afbec1e6dff00c0323413253db4ce5
```

Use the middle key above, the supplied nonce without hint rewriting, plaintext `00ff41`, and raw suffix `a55a`.

| Operation | Exact expected output |
|---|---|
| Seal `OPEN` at `N` | `M` |
| Seal `00ff41` at `N+1` | `B` |
| First TCP record, or one complete safe UDP open datagram | `N || M || B || a55a`, 93 bytes |
| Next TCP record in the same direction, empty ACK at `N+2` | `A`, 48 bytes |
| Decode `DATA` | Session `01020304`, sequence `10203040`, first unacknowledged `0a0b0c0d`, window 258, fragment 2, middle pad 1, body 3, suffix 2 |
| Decode `LOW` | Same session, sequence, window, fragment and pads; mode 1, expanded 16, extracted 5, half-mask `55555555`, left rotation 1 |

A complete U2a low-entropy **data** datagram follows. It uses `LOW`, the middle key, explicit nonce `00…17` in ascending byte order, application bytes `00ff418001`, zero fill polarity, middle pad `11`, and end pad `2233`. Whitespace separates fields.

```text
000102030405060708090a0b0c0d0e0f1011121314151617
e5d385fdccbfe0b9f75a56580e3af845810df8ac5ebebb0882731e213e4312cae954e58d52c954e44129d438bebf5fda
11
50010544054500400000000000008222
9eb6323ee121e92e2c796933d69b0353
2233
```

Concatenated length is 107. SHA-256 is `d507f2cc2406faa7cc8e15c2b2ee4572bbc60029e5252a005308a28cb6bdb618`. This one vector checks the data branch, body/tag boundary, carry convention, position of both pads, and partial final chunk.

### Low-entropy codec corpus

Each row gives source ciphertext bytes, half-mask, and exact 16-byte output for **left rotation 1**, first with zero fill and then with one fill. Decode each back to the source.

| Mode | Source | Half-mask | Zero fill | One fill |
|---|---|---|---|---|
| 1 | `0102030405` | `55555555` | `00010004000500100000000000000022` | `aaabaaaeaaafaabaffffffffffff5577` |
| 2 | `010203040506` | `1f1f1f1f` | `0004010006010005000000000000000c` | `e0e4e1e0e6e1e0e5fffffffffffff1cd` |
| 3 | `01020304050607` | `3f3f3f3f` | `0010080301001406000000000000000e` | `c0d0c8c3c1c0d4c6fffffffffffff98f` |
| 4 | `0102030405060708` | `7f7f7f7f` | `0040403020140c070000000000000010` | `80c0c0b0a0948c87fffffffffffffd11` |

For each row and polarity, concatenate the 31 binary outputs in rotation-byte order `00…0f,10,20,…,f0` and SHA-256 the resulting 496 bytes. This tests all 248 combinations with fixed expected values.

| Mode | Zero-fill digest | One-fill digest |
|---|---|---|
| 1 | `bb2d28135893798684a246012f48bb9e7fb531fdbff82d17877e132726896f63` | `d8c75bd9560327af871b503b74c44ccb1d9cefdb3518b1bafb48b06019cafade` |
| 2 | `4177606fd1e67da63ab0115dffa975afb4c5ec8340940b691130d055e00d22df` | `de7b6455a7b26c7de39917dbaf9e505045ea695e840183a2312024fb0bef4175` |
| 3 | `a9b7303ff6cfb63d0d12c82285ba73f23760fcb6a47679cb693c2aa6aa1e25ce` | `7d64c957d8e0f69b0ce65af50976774bb4f7407dcc3c246010c8d35f101a86ce` |
| 4 | `066eb481c5998285642214534be9df7c6d711598a1b7b193307edea4e4e43420` | `6e30af1b56a90f486db678902061a8fcfbcb402d1e72eacbd1799edf9bc96ac5` |

Negative decoder fixtures are independent changes to the valid vectors. Change `LOW` byte 31 from `10` to `11`; clear one set bit in the half-mask; change expanded length from `0010` to `0008` while retaining extracted length five; or change the first byte of the mode-1 zero-fill body from `00` to `80`. Each must fail. Also test ordinary metadata with nonzero reserved bytes, 31- and 33-byte plaintext metadata, control payload lengths `0400/0401`, and the mode-1 TCP boundary `32764/32765`.

### SOCKS, packet framing, config, and pattern vectors

| Input or operation | Exact expected bytes or result |
|---|---|
| Local no-auth SOCKS greeting (explicit CLI loopback no-auth profile only) | `050100` → `0500` |
| CONNECT `127.0.0.1:8080` | `050100017f0000011f90` |
| CONNECT `[::1]:443` | `050100040000000000000000000000000000000101bb` |
| CONNECT `a.test:443` | `0501000306612e7465737401bb` |
| UDP ASSOCIATE wildcard IPv4 | `05030001000000000000` |
| Empty UDP application datagram to `127.0.0.1:53` inside packet-over-stream | `00000a000000017f0000010035ff` |
| UDP application payload `00ff` to `a.test:53` inside packet-over-stream | `00000f0000000306612e74657374003500ffff` |
| Bare packet-over-stream payload `00ff41` | `00000300ff41ff` |
| Bare empty packet | `000000ff` → one zero-length packet |
| Invalid delimiter / incomplete frame | `010000ff`, `000000fe`, `00000300ff` at EOF → frame errors |
| Traffic-pattern seed `0`, all other fields absent, locked | Fragment false, sleep 0, nonce type 1, all-UDP true, nonce min/max 9/11, middle/end caps 77/255, low entropy off, rotation `a0` |
| Fixed first-only prefix with injected all-zero nonce source and empty username | Set prefix `aabb` → next nonce starts `aabb`, following nonce starts `0000`. The two draws are isolated cipher-pattern unit tests; do not reuse their injected all-zero nonce source for live encryption. |

A `mieru://` URI contains standard padded Base64 of a binary client document. Preserve `+`, `/`, `=`, active-profile selection, repeated fields, and optional-field presence. The scheme `mierus://` has a different grammar. A traffic-pattern string likewise encodes binary traffic-pattern data using standard Base64.

```text
mieru://Ci0KAXASEgoFYWxpY2USCXRlc3Qtb25seRoSCgkxOTIuMC4yLjIaBQiERhACMAESAXAYhUYguAg=
```

Decoded document has active profile `p`, username `alice`, password `test-only`, server `192.0.2.2`, binding TCP `8964`, standard handshake, RPC port `8965`, and local SOCKS port `1080`. The simple import returns only the normalized transport config; RPC/SOCKS port values are inert document data and never open sockets. `UnsafeLegacyUDP` remains false. Test equivalent upstream JSON, native JSON, and native TOML against the same normalized config and actual connection. Also test two profiles, a domain endpoint overriding its IP field, an inclusive port range, a hashed credential, explicit zero pattern caps, malformed Base64, truncated binary input, and an unknown active profile. A failed import must leave the previous usable config intact. Importing an upstream UDP binding must never implicitly opt into legacy crypto.


Additional byte-level checks:

- With the KDF middle key, nonce N and plaintext `00ff41`, the legacy payload is `3d7944185b53db44cbe3653b5bd792ec9b6c96`. Its complete open datagram is `N || M || legacy-payload || a55a` (93 bytes). Safe payload B and legacy payload each fail under the other mode's nonce; M authenticates in both.
- Increment 24 bytes of `ff` to 24 bytes of `00`; increment 24 bytes of `00` to 23 bytes of `00` followed by `01`. No little-endian carry is permitted.
- Metadata fixtures are standalone layout/cipher fixtures. In particular DATA and LOW have arbitrary high seq/ACK fields and are not an established live-session script. Inject the stated verifier clock to avoid freshness failures.
- Reserved ordinary fields may be nonzero and are ignored; exact metadata size must be 32. Control payload `0400` is legal for every control ID, `0401` is invalid. The low-entropy encoder must fragment a 32,765-byte mode-1 write; encoding it as one chunked body exceeds the 16-bit length. It is not a forbidden application write.
- The generic empty packet frame `000000ff` is valid for packet framing but is too short to be a SOCKS UDP datagram. The empty UDP application fixture contains its complete SOCKS header and is valid.
- No-auth offer `050100` must receive `05ff` from the default authenticated DobbyVPN bridge. In that profile an offer `050102` receives `0502`; an RFC 1929 exchange then verifies the exact generated username/password before accepting commands.

## 8. Acceptance and clean-room feedback

Test this version against the baseline stock peer in both roles. Over TCP cross standard/no-wait handshakes, CONNECT/UDP ASSOCIATE, and IPv4/IPv6/FQDN destinations. Run both candidate-client→stock-server and stock-client→candidate-server; repeat both applications over explicitly enabled legacy UDP. Separately run safe candidate-to-candidate UDP with the flag omitted and explicitly false. Require actual nonempty destination-confirmed challenge and distinct response bytes; never infer delivery from process exits, SOCKS success or an open response alone. A UDP-only case must offer no TCP fallback endpoint.

Exercise first tunneled-write totals 1,023/1,024/1,025 bytes including the SOCKS request, data sizes 32,764/32,765/32,768/32,769, all four low-entropy modes in both directions, different peer modes, rotations 00/01/0f/10/f0, zero/nonzero padding caps, explicit seed zero, generated/unlocked patterns, nonce rewrite types and fragmented TCP writes. Test MTUs 1,280/1,400/1,500 around each codec fragment cap. UDP application sizes include 0/1/2/255/1200/4096. Preserve packet boundaries, FQDN reply headers, IPv6, empty datagrams and control-connection ownership. Test arbitrary split/coalesced TCP reads and bounded short writes.

Multiplex at least two observed session IDs on one underlay, then 32 concurrent short streams plus one long stream; close some while others transfer. Several protocol users behind the same source address must remain isolated. Test plaintext and prehashed server users, atomic invalid-reload rejection, wrong-password/no-hint/mandatory-hint cases, quotas, egress denial, and no socket-hook bypass under reconnect and cancellation.

Negative U2a cases cross safe/legacy in each direction and candidate/stock with the flag omitted/false. Payload-free opens/ACKs may pass; require nonempty protected application transfer to fail with zero completed unauthorized challenge at the destination, no fallback, and a fresh healthy control still working. Verify nonce N+1 on every safe payload, both control and data, including carry and retransmissions. Inspect allocator collisions independently of crypto round trips.

Use deterministic per-direction 1% and 5% packet-loss schedules, burst loss and reordering; record actual matched packets, source/role, seq and ACK bounds. Run transfers with final-data loss, final-ACK loss, lost close request, lost close response, reader backpressure, duplicate and cross-source replay. Ordinary complete delivery must be byte/digest exact and once-only. For baseline close-loss defects, preserve an explicit limitation result with stock-to-stock comparison; never label a short clean EOF a PASS, and never require the candidate to manufacture silent loss. Baseline tests do not require a missing implementation-level defect to be reproduced.

Fresh clocks at offsets 0 and exact ±60 seconds pass; exact ±120/±300 seconds fail application delivery away from minute-boundary ambiguity. Test the KDF midpoint separately and keep an established connection alive across it. Each record still passes freshness. A duplicate TCP initial flight admits no extra destination; same-source UDP duplication delivers application bytes at most once; a replay from a new fixture source admits no extra session. Fresh valid controls must work afterward.

Validate bridge construction reserves an address before Open, another binder cannot take it, Open serves on the same socket, WaitReady cancels, RFC 1929 works, UDP BND is reachable and replies use that socket, Close before/after Open frees all resources, repeated Open while running is harmless, Open after Close returns ErrClosed, and signal shutdown releases ports. Exercise resource ceilings under admission floods and stalled readers. The native JSON and TOML examples and the binary-link fixture must normalize consistently.

A verifier owns destination evidence, faults, timeouts and raw verdicts. Include a known-good end-to-end sentinel and a deliberate expected-response-digest mismatch sentinel; the latter must yield raw FAIL despite successful process exits. Missing routes or untriggered faults are UNEXERCISED, not PASS; infrastructure errors are HARNESS_ERROR. Keep captures, source/binary provenance, credentials, internal diagnostics and source-derived details in the verifier room. Return only allowlisted behavioral reports: spec version, synthetic case ID, role/transport/application, controlled condition and whether observed, expected/observed byte counts/digest match/terminal state, repetitions, verdict and a plain-language symptom. The clean author receives no raw logs, source-location references, internal symbols or revision hashes.

Gatekeeper verification: baseline layouts and behavior were reconciled with read-only reference objects; all supplied baseline cryptographic/codec hex fixtures were independently recomputed. Source inspection is not a substitute for executing this acceptance suite against the future implementation.
