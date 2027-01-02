# Releases

## 1.2.0 — 2027-01-02

Adds reusable per-connection I/O deadlines so keep-alive loops do not churn the
timer wheel on every request. No breaking changes.

- **`Runtime.withResettableIOTimeout(_:)` and `IOTimeoutHandle`.** A task can
  hold one resettable I/O deadline across many waits and call `set(for:)` /
  `clear()` on each wait. Extending a deadline while an earlier wheel entry is
  still armed only updates the target timestamp; when that earlier tick fires,
  the wheel lazily re-arms once instead of inserting and removing a timer entry
  on every read.
- **`IOInterruptSlot.resetFired()`** allows a resettable deadline to be cleared
  and re-armed after a timeout fires.

---

## 1.1.2 — 2026-12-26

Two fixes for servers that lost connections as they stopped, or shared a
socket. No API changes.

- **Accept on io_uring is single-shot again**, as in 1.1.0. The multishot
  accept of 1.1.1 took connections `accept()` had not been called for. On a
  socket several shards share, one shard took nearly all of them, and a
  listener that closed dropped the ones it had queued unserved, so a rolling
  restart lost connections. epoll was not affected.
- **`TCPServer.shutdown(gracePeriod:)` waits for the accept loops too**, not
  only for open connections. With none open the grace period ended at once, and
  a connection accepted just as the server stopped was closed unserved.

---

## 1.1.1 — 2026-12-12

Hot-path additions and transport/QUIC optimizations for Garuda 2.2.1.

- **Multishot io_uring accept.** On Linux io_uring, listeners arm a single
  `IORING_ACCEPT_MULTISHOT` request (`cv_acc`) that queues accepted file
  descriptors for `accept()` on any worker.
- **Vectored writes and non-blocking reads on stream protocols.**
  `AsyncWriter` gains a two-buffer `write(_:_:)` (gathered into one vectored
  syscall when supported, with a default fallback), `AsyncReader` adds a
  default `tryRead(into:)` returning `nil`, and `IOBuffer` adds
  `removeSubrange(from:count:)`.
- **Warmer TLS read/write path.** `CVegaTLS` keeps record buffers warm across
  active keep-alive records, takes a fast `WANT_READ` path when input runs
  dry, and `TLSStream` combines ciphertext output take/return under one lock
  on split streams.
- **Allocation-free QUIC stream and frame reuse.** `QUICConnectionState`
  reuses retired `QUICStreamState` instances and packet-planning scratch;
  `QUICSentFrames` stores single-stream 1-RTT packet metadata inline without
  heap allocation.
- **`IOTimeoutTrigger` and `IOInterrupt` fast paths** avoid marking deadlines
  lent unless a fire actually raced with attach.

---

## 1.1.0 — 2026-10-21

Idle connections hold no read buffer. All of it is additions; nothing that
built against 1.0 changes.

- **`receive()`** on TCP, Unix and vsock streams waits holding no buffer
  and returns `ReceivedBytes`, the bytes in storage the runtime lends until
  it is dropped. Empty means end of stream. `AsyncReader` gains it too, with
  a default that reads into a receive block taken when the read needs it.
  - Under io_uring the kernel picks the buffer from the worker's
    provided-buffer ring (`PBUF_RING`, 256 buffers of 16 KiB by default,
    `VEGA_RECV_BUFS`) as the bytes arrive: one buffer-select `RECV` per
    call. `VEGA_RECV=multishot` arms one `RECV_MULTISHOT` per connection
    instead. It is not the default: the receive stays on the ring of the
    worker that armed it, so its bytes wait for that worker to poll.
    `VEGA_RECV=readiness` waits for readiness and reads.
  - A busy worker polls its ring between jobs once the kernel has flagged
    completions (`IORING_SQ_TASKRUN`) and a millisecond has passed since it
    last did, not only every 61 jobs: a slow request's p99 behind a busy
    worker went from 21 ms to 19 ms, and from 21 to 18 under multishot.
  - epoll, kqueue, IOCP and AFD wait for readiness (IOCP with its zero-byte
    `WSARecv`) and read into a 16 KiB receive block, from a short
    per-worker list.
- **`tryRead(into:)`** reads what has arrived without waiting, and returns
  nil when nothing has: Tokio's `try_read`.
- **`IOBuffer.releaseStorage()`** gives a buffer's storage back while its
  owner waits; a 16 KiB buffer's goes to the receive-block list, and the
  next write or read takes storage again.
- **TLS holds nothing while idle.** `TLSStream` and its read half have
  their own `receive()`: when the engine has no plaintext to give it waits
  on the transport's `receive()` and takes a receive block only once
  ciphertext has come. Ciphertext is decrypted in place, the inbound buffer
  gives its storage back when empty, OpenSSL runs with
  `SSL_MODE_RELEASE_BUFFERS`, and the engine's output buffer is freed
  before a wait. Receive offload (kTLS) keeps its bounded read.

Garuda 2.2 waits in `receive()` once a connection has been quiet for 100 ms:
27.0 KiB per idle connection becomes 21.5 KiB, and 41.2 becomes 24.5 over
TLS, the same under every receive mode.

---

## 1.0.0 — 2026-10-19

Vega's API is frozen: from 1.0, Vega follows semantic versioning. A minor
release adds; only a major one breaks. 1.0 is 0.5 reshaped so that it can
stay that way. Most of the work is renames, and a few behaviours change.

### Conventions

- **Errors are structs with a `code`**, not enums, so kinds can be added
  without breaking anyone. Match with `catch IOError.cancelled` or
  `error == .timedOut`, or switch over `error.code` with a `default`. A
  payload is a property (`error.ioError`), not a pattern binding. Enums that
  will grow are structs too (`IOBackend`, `ContentCoding`, `HashAlgorithm`).
- **Cancellation.** A wait with its own error type throws that type's
  `.cancelled`. A wait without one throws `CancellationError`: `Notify.notified()`,
  `ShutdownToken.wait()`, `TCPServer.wait()`, `SignalStream.recv()`,
  `JoinSet.next()`, `Runtime.sleep`, `Interval.tick`. A sequence of values ends
  with nil: iterators, `QUICEndpoint.accept()`, `QUICConnection.acceptStream()`.
- **Timeouts read like `Clock`:** `for:` takes a `Duration`, `until:` an instant.
- **Modules.** A protocol's networked module has its plain name and its
  sans-I/O logic is in its `Core` module. What Garuda builds on is
  `@_spi(Garuda)`; what the modules share is `package`.

### Renamed

| 0.5 | 1.0 |
|---|---|
| `Runtime.timeout(_:)` | `Runtime.timeout(for:)`, `timeout(until:)` |
| `Runtime.withIODeadline` | `Runtime.withIOTimeout(for:)`, `withIOTimeout(until:)` |
| `IODeadlineTrigger` | `IOTimeoutTrigger` |
| `withWriteStallTimeout(_:)` | `withWriteStallTimeout(for:)` |
| `Channel` | `MPSCChannel` |
| `JobStamp`, `Runtime.currentJobStamp` | `PollStamp`, `Runtime.currentPollStamp` (nil off a worker) |
| `ShutdownSignal` | `ShutdownToken` |
| `ShardOptions` | `ShardConfiguration` |
| `Runtime(workers:...)` | also `Runtime(configuration:)` with `Runtime.Configuration` |
| `Runtime.seeded`, the paused clock | `VegaTest` |
| `Decoder`, `Encoder` (VegaIO) | `FrameDecoder`, `FrameEncoder` |
| `IOBuffer.write` | `IOBuffer.append` (grows); `appendWithinCapacity` stops at the capacity |
| `halves()`, `SplitStream`, `DuplexStream.Split` | `split()` returning `StreamHalves` |
| `UDPSocket.connect(to:)` on a socket | `setPeer(_:)`; `UnixDatagram.connect(path:)` is `setPeer(path:)` |
| `Runtime.blocking` refusing when the queue is full | `Runtime.tryBlocking` (nil when full); `blocking` always waits its turn |
| `H2FrameHeader`, `H2FrameType`, `H2Flags`, `H2Error`, `H2Setting` | `HTTP2FrameHeader`, `HTTP2FrameType`, `HTTP2Flags`, `HTTP2ErrorCode`, `HTTP2Setting` |
| `WS*` (`WSCloseCode`, `WSOpcode`, `WSFrameHeader`, `WSDeflate`...) | `WebSocket*` |
| `HTTP3Error` (UInt64 constants) | `HTTP3ErrorCode` (a struct; `.rawValue`) |
| `QUICError` | `QUICErrorCode` |
| `QUICConnectionHandle`, `QUICStreamHandle` | `QUICConnection`, `QUICStream` |
| `QUICConnection`, `QUICStream` (state machines) | `QUICConnectionState`, `QUICStreamState` (VegaQUICCore) |
| `QUICServerConfig`, `QUICClientConfig` | `QUICServerConfiguration`, `QUICClientConfiguration`; `applicationProtocols: [String]`, `maxIdleTimeout: Duration`, `certificateKey(s)` |
| `HTTP1Connection` | `HTTP1Client` |
| `HTTP1Server.Configuration`, `HTTP1Limits`' `maxHeadSize`, `maxFields` | `HTTP1Configuration`; `maxHeaderSize`, `maxHeaderCount` |
| `HTTP2Configuration.maxHeaderListSize`, `HTTP3Configuration.maxFieldSectionSize` | `maxHeaderSize` |
| `TLSConfiguration.TrustRoots`, `CertificateVerifier.TrustRoots` | `TrustRoots` (VegaCrypto) |
| `TLSConfiguration.Version`, NetworkTLS's `tls_protocol_version_t` | `TLSVersion` |
| `TLSConfiguration.Verification.none` | `.disabled` |
| `CertificateVerifier.verify(chain:hostname:)` | `verify(chain:serverName:)` |
| `TCPStream.networkTLS()` | `tlsSession()` |
| `NetworkTLS.Trust.anyCertificate` | `.insecureAnyCertificate` |
| VegaTLS's `Digest`, `DigestError` | VegaCrypto's `Digest`, throwing `CryptoError` |
| `VegaExtras` | `Quiesce` in `Vega`, `VegaProxy`, `VegaCompression` |

### Changed

- `IOError` adds `limitExceeded`, `unexpectedEndOfStream`, `hostNotFound` and
  `lookupFailed`. A stream read into a full buffer throws `.limitExceeded`
  instead of returning 0, which read as end of stream.
- `IOBuffer.count` is read-only; `removeLast(_:)` trims.
- `QUICConnectionError` adds `idleTimeout`, `handshakeFailed(code:)` and
  `cancelled`. `connect` and `openStream` are cancellable. A server that never
  answers now times out: the idle timeout's floor no longer grows with each
  probe.
- `HTTP3Server.serve` takes `shutdown:` and drains with GOAWAY, as the HTTP/1
  and HTTP/2 servers do. Bodies default to at most 8 MiB in all three.
- VegaWire's `ByteBuffer` and `ByteSpan` are public.
- A TLS client that verifies needs a server name. `Decompressor` needs an
  explicit limit.

VegaNIO and the swift-metrics and swift-log adapters are in a repository of
their own, [vega-nio](https://github.com/grepjava/vega-nio), which builds against this release.
