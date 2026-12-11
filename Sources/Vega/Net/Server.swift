#if os(Linux) || canImport(Darwin) || os(Windows)
import CVega
import Synchronization
#if canImport(Glibc)
import Glibc
#elseif canImport(Darwin)
import Darwin
#elseif os(Windows)
import ucrt
#endif

/// A TCP server: accept loops that spawn a task per connection, NIO's
/// `ServerBootstrap` and Tokio's accept-and-spawn loop in one.
///
/// ```swift
/// let server = try TCPServer.bind(port: 8080) { stream in
///     await serve(stream)
/// }
/// // ...
/// await server.shutdown(gracePeriod: .seconds(10))
/// ```
///
/// - Several accept loops (`acceptors`) share the port with SO_REUSEPORT,
///   so the kernel spreads connections across them (Linux).
/// - `maxConnections` stops accepting while that many are open: excess
///   connections wait in the kernel's backlog instead of exhausting fds.
/// - Transient accept failures (out of fds or memory, a connection aborted
///   before it was accepted) don't stop the server; it backs off and goes on.
/// - Each connection's task is detached from the accept loop: its handler
///   sees none of the task-locals of the code that started the server.
/// - `shutdown(gracePeriod:)` stops accepting, lets open connections finish
///   for the grace period, then cancels the rest. It triggers
///   `shutdownToken` first: give that to `HTTP1Server` and `HTTP2Server`
///   (or watch it) to close keep-alive connections between requests.
public final class TCPServer: @unchecked Sendable {
    public struct Configuration: Sendable {
        /// Accept loops, each with its own listener on the port. More than
        /// one implies `reusePort`. Windows has no SO_REUSEPORT: one there.
        public var acceptors = 1
        public var backlog = 1024
        public var reusePort = false
        /// The most connections open at once; nil for no limit.
        public var maxConnections: Int?
        /// Set on each listener after it's bound (`.fastOpen`, buffer sizes).
        public var listenerOptions: [SocketOption: Int] = [:]
        /// Set on each accepted connection before its handler runs; one that
        /// fails drops the connection.
        public var connectionOptions: [SocketOption: Int] = [:]
        /// Triggered when `shutdown` begins; nil for one of the server's own.
        public var shutdownToken: ShutdownToken?

        public init(acceptors: Int = 1, maxConnections: Int? = nil,
                    connectionOptions: [SocketOption: Int] = [:], shutdownToken: ShutdownToken? = nil) {
            self.acceptors = acceptors
            self.maxConnections = maxConnections
            self.connectionOptions = connectionOptions
            self.shutdownToken = shutdownToken
        }
    }

    /// Long-lived connection task reused across accepted connections so churn
    /// does not pay Swift Task creation, IOTaskHook setup, or Watch locking.
    private final class ConnectionRunner: @unchecked Sendable {
        var stream: TCPStream?
        var waiter: UnsafeContinuation<Bool, Never>?
        var task: Task<Void, Never>?
        var activeIndex = -1

        init(stream: consuming TCPStream) {
            self.stream = consume stream
        }
    }

    private struct PoolState {
        var cancelling = false
        var idle: [ConnectionRunner] = []
        var active: [ConnectionRunner] = []
    }

    /// Waited on by `wait` and `shutdown`.
    private struct State: Sendable {
        var acceptorTasks: [Task<Void, Never>] = []
        var acceptorsRunning = 0
        var acceptError: IOError?
    }

    private static let maxIdleRunners = 256

    /// The address the server listens on (its port, if bound to port 0).
    public let localAddress: SocketAddress
    private let configuration: Configuration
    private let handler: @Sendable (consuming TCPStream) async -> Void
    private let scheduler: Scheduler
    private let permits: Semaphore?
    private let state = Watch(State())
    private let poolLock = RawLock()
    private let pool = Guarded(PoolState())
    /// Triggered when `shutdown` begins (`configuration.shutdownToken`, if
    /// given).
    public let shutdownToken: ShutdownToken
    private let open = Atomic<Int>(0)
    private let shuttingDown = Atomic<Bool>(false)

    deinit {
        pool.destroy()
        poolLock.destroy()
    }

    /// Listen on `host` and `port` (0 picks a free one) and serve each
    /// connection with `handler`, in its own task. Call from a task on a
    /// Vega runtime.
    public static func bind(host: String = "", port: Int, configuration: Configuration = .init(),
                            handler: @escaping @Sendable (consuming TCPStream) async -> Void) throws(IOError) -> TCPServer {
        guard let scheduler = Worker.currentScheduler else { throw .notOnRuntime }
        #if os(Windows)
        // No SO_REUSEPORT: one listener, one accept loop.
        let acceptors = 1
        #else
        let acceptors = max(configuration.acceptors, 1)
        #endif
        #if canImport(Network)
        if NetworkIO.active {
            // One NWListener (Network.framework won't share a port between
            // listeners); the accept loops share it.
            let first = try listener(host, port, configuration, configuration.reusePort)
            let more = (1..<acceptors).map { _ in first.reg.nwShared() }
            let server = TCPServer(localAddress: try first.localAddress, configuration: configuration,
                                   handler: handler, scheduler: scheduler)
            for reg in more { server.startAcceptor(TCPListener(reg: reg)) }
            server.startAcceptor(first)
            return server
        }
        #endif
        let reusePort = configuration.reusePort || acceptors > 1
        let first = try listener(host, port, configuration, reusePort)
        let server = TCPServer(localAddress: try first.localAddress, configuration: configuration,
                               handler: handler, scheduler: scheduler)
        server.startAcceptor(first)
        for _ in 1..<acceptors {
            do {
                server.startAcceptor(try listener(host, server.port, configuration, reusePort))
            } catch {
                server.stopAccepting()
                throw error
            }
        }
        return server
    }

    /// Serve connections from `listener`, already bound (one a shard
    /// adopted, say: `Shard.listener(_:)`), with one accept loop.
    /// `configuration`'s listener settings don't apply. Call from a task on
    /// a Vega runtime.
    public static func serve(_ listener: consuming TCPListener, configuration: Configuration = .init(),
                             handler: @escaping @Sendable (consuming TCPStream) async -> Void) throws(IOError) -> TCPServer {
        guard let scheduler = Worker.currentScheduler else { throw .notOnRuntime }
        let server = TCPServer(localAddress: try listener.localAddress, configuration: configuration,
                               handler: handler, scheduler: scheduler)
        server.startAcceptor(listener)
        return server
    }

    private static func listener(_ host: String, _ port: Int, _ configuration: Configuration,
                                 _ reusePort: Bool) throws(IOError) -> TCPListener {
        #if canImport(Network)
        if NetworkIO.active {
            // Connection options are fixed when Network.framework makes the
            // connection: give them to the listener.
            let l = TCPListener(reg: try NetworkIO.listen(host: host, port: port, backlog: configuration.backlog,
                                                          reusePort: reusePort,
                                                          connectionOptions: configuration.connectionOptions))
            for (option, value) in configuration.listenerOptions { try l.setOption(option, to: value) }
            return l
        }
        #endif
        let l = try TCPListener.bind(host: host, port: port, backlog: configuration.backlog, reusePort: reusePort)
        for (option, value) in configuration.listenerOptions { try l.setOption(option, to: value) }
        return l
    }

    private init(localAddress: SocketAddress, configuration: Configuration,
                 handler: @escaping @Sendable (consuming TCPStream) async -> Void, scheduler: Scheduler) {
        self.localAddress = localAddress
        self.configuration = configuration
        self.handler = handler
        self.scheduler = scheduler
        shutdownToken = configuration.shutdownToken ?? ShutdownToken()
        permits = configuration.maxConnections.map { Semaphore(permits: max($0, 1)) }
    }

    /// The port the server listens on.
    public var port: Int { localAddress.port ?? 0 }

    /// Connections open now.
    public var connectionCount: Int { open.load(ordering: .relaxed) }

    /// Whether `shutdown` has begun.
    public var isShuttingDown: Bool { shutdownToken.isTriggered }

    /// Why an accept loop stopped, if one stopped on an error it couldn't
    /// ride out.
    public var acceptError: IOError? { state.value.acceptError }

    /// Return once `shutdown` begins; throws `CancellationError` if the task
    /// is cancelled first.
    public func waitForShutdown() async throws(CancellationError) {
        try await shutdownToken.wait()
    }

    /// Return once the server has stopped: no accept loop running (after
    /// `shutdown`, or an accept error) and no connection open. Throws
    /// `CancellationError` if the task is cancelled first.
    public func wait() async throws(CancellationError) {
        try await waitUntil { $0.acceptorsRunning == 0 && self.open.load(ordering: .sequentiallyConsistent) == 0 }
    }

    /// Stop accepting, give open connections up to `gracePeriod` to finish,
    /// then cancel the ones left and wait for them to end.
    public func shutdown(gracePeriod: Duration) async {
        stopAccepting()
        if gracePeriod > .zero {
            _ = try? await Runtime.timeout(for: gracePeriod) { [self] in
                try? await waitUntil { _ in self.open.load(ordering: .sequentiallyConsistent) == 0 }
            }
        }
        let (idleWaiters, activeTasks) = poolLock.withLock { () -> ([UnsafeContinuation<Bool, Never>], [Task<Void, Never>]) in
            let p = pool.pointer
            p.pointee.cancelling = true
            var waiters: [UnsafeContinuation<Bool, Never>] = []
            waiters.reserveCapacity(p.pointee.idle.count)
            for runner in p.pointee.idle {
                if let w = runner.waiter {
                    runner.waiter = nil
                    waiters.append(w)
                }
            }
            p.pointee.idle.removeAll(keepingCapacity: false)
            var tasks: [Task<Void, Never>] = []
            tasks.reserveCapacity(p.pointee.active.count)
            for runner in p.pointee.active {
                if let t = runner.task { tasks.append(t) }
            }
            return (waiters, tasks)
        }
        for w in idleWaiters { w.resume(returning: false) }
        for task in activeTasks { task.cancel() }
        // A cancelled caller stops waiting; the connections are cancelled
        // already and end on their own.
        try? await wait()
    }

    private func stopAccepting() {
        shuttingDown.store(true, ordering: .sequentiallyConsistent)
        shutdownToken.trigger()
        var acceptors: [Task<Void, Never>] = []
        state.modify { acceptors = $0.acceptorTasks }
        for task in acceptors { task.cancel() }
    }

    private func waitUntil(_ done: (State) -> Bool) async throws(CancellationError) {
        var r = state.subscribe()
        while !done(r.value) {
            do {
                try await r.changed()
            } catch {
                // The server holds the sender: only cancellation gets here.
                throw CancellationError()
            }
        }
    }

    // MARK: - Accepting

    private func startAcceptor(_ listener: consuming TCPListener) {
        let box = Handoff(listener)
        state.modify { $0.acceptorsRunning += 1 }
        let task = scheduler.task { [self] in
            await IOTaskHook.run { await acceptLoop(box.take()) }
            state.modify {
                $0.acceptorsRunning -= 1
                if $0.acceptorsRunning == 0 {
                    self.shuttingDown.store(true, ordering: .sequentiallyConsistent)
                }
            }
        }
        state.modify { $0.acceptorTasks.append(task) }
        // stopAccepting sets the flag before reading the tasks: one of the
        // two sees the other.
        if shutdownToken.isTriggered { task.cancel() }
    }

    private func acceptLoop(_ listener: consuming TCPListener) async {
        while !Task.isCancelled {
            if let permits {
                do {
                    try await permits.acquire()
                } catch {
                    return
                }
            }
            let stream: TCPStream
            do {
                stream = try await listener.accept()
            } catch {
                permits?.release()
                if error == .cancelled || Task.isCancelled { return }
                switch error.code {
                case ECONNABORTED, EPROTO, EINTR, EPERM:
                    // That connection is gone; the next one is fine.
                    continue
                case EMFILE, ENFILE, ENOBUFS, ENOMEM:
                    // Out of fds or memory: wait for connections to close
                    // rather than spin on the error.
                    do {
                        try await Runtime.sleep(for: .milliseconds(10))
                    } catch {
                        return
                    }
                    continue
                default:
                    state.modify { $0.acceptError = error }
                    return
                }
            }
            var configured = true
            for (option, value) in configuration.connectionOptions {
                do {
                    try stream.setOption(option, to: value)
                } catch {
                    configured = false
                    break
                }
            }
            guard configured else {
                permits?.release()
                continue
            }
            start(stream)
        }
    }

    private func start(_ stream: consuming TCPStream) {
        open.add(1, ordering: .sequentiallyConsistent)
        var pending: TCPStream? = stream
        var resumed: UnsafeContinuation<Bool, Never>? = nil
        var created: ConnectionRunner? = nil
        var rejected = false
        poolLock.withLock {
            let p = pool.pointer
            if p.pointee.cancelling {
                rejected = true
                return
            }
            if let runner = p.pointee.idle.popLast() {
                runner.stream = pending.take()
                resumed = runner.waiter
                runner.waiter = nil
                return
            }
            let runner = ConnectionRunner(stream: pending.take()!)
            runner.activeIndex = p.pointee.active.count
            p.pointee.active.append(runner)
            created = runner
        }
        if rejected {
            let remaining = open.subtract(1, ordering: .sequentiallyConsistent).newValue
            permits?.release()
            if remaining == 0 && shuttingDown.load(ordering: .sequentiallyConsistent) {
                state.modify { _ in }
            }
            return
        }
        if let resumed {
            resumed.resume(returning: true)
            return
        }
        guard let runner = created else { return }
        // Detached: the accept loop's task-locals -- its own I/O hook among
        // them -- are nothing the connection's task can use.
        let task = scheduler.detachedTask { [self, runner] in
            await IOTaskHook.run { await self.runConnectionLoop(runner) }
        }
        let cancel = poolLock.withLock { () -> Bool in
            let p = pool.pointer
            guard runner.activeIndex >= 0 else { return false }
            runner.task = task
            return p.pointee.cancelling
        }
        if cancel { task.cancel() }
    }

    private func runConnectionLoop(_ runner: ConnectionRunner) async {
        let handler = handler
        while true {
            if let stream = runner.stream.take() {
                await handler(stream)
                let remaining = open.subtract(1, ordering: .sequentiallyConsistent).newValue
                permits?.release()
                if remaining == 0 && shuttingDown.load(ordering: .sequentiallyConsistent) {
                    state.modify { _ in }
                }
            }
            if Task.isCancelled { break }
            let more = await withUnsafeContinuation { (c: UnsafeContinuation<Bool, Never>) in
                let keep = poolLock.withLock { () -> Bool in
                    let p = pool.pointer
                    if p.pointee.cancelling || p.pointee.idle.count >= Self.maxIdleRunners {
                        return false
                    }
                    runner.waiter = c
                    p.pointee.idle.append(runner)
                    return true
                }
                if !keep { c.resume(returning: false) }
            }
            cv_tsan_acquire(cv_task_current())
            if !more { break }
        }
        poolLock.withLock {
            let p = pool.pointer
            let idx = runner.activeIndex
            if idx >= 0 && idx < p.pointee.active.count {
                let last = p.pointee.active.removeLast()
                if idx < p.pointee.active.count {
                    p.pointee.active[idx] = last
                    last.activeIndex = idx
                }
                runner.activeIndex = -1
            }
            runner.task = nil
        }
    }
}

/// Connection settings for outgoing TCP: NIO's `ClientBootstrap`.
///
/// ```swift
/// let client = TCPClient(connectTimeout: .seconds(5), resolver: .system,
///                        options: [.keepAlive: 1])
/// let stream = try await client.connect(host: "example.com", port: 443)
/// ```
public struct TCPClient: Sendable {
    /// How long a whole connect may take, lookup included; nil for no limit.
    /// Exceeding it throws ETIMEDOUT.
    public var connectTimeout: Duration?
    /// Happy Eyeballs' delay between attempts (see `TCPStream.connect(to:attemptDelay:)`).
    public var attemptDelay: Duration
    /// Looks names up; nil uses `getaddrinfo` on the blocking pool.
    public var resolver: Resolver?
    /// Set on each connection once it's open.
    public var options: [SocketOption: Int]

    public init(connectTimeout: Duration? = .seconds(30), attemptDelay: Duration = .milliseconds(250),
                resolver: Resolver? = nil, options: [SocketOption: Int] = [:]) {
        self.connectTimeout = connectTimeout
        self.attemptDelay = attemptDelay
        self.resolver = resolver
        self.options = options
    }

    /// Connect to `host` (a name or an address) and `port`.
    public func connect(host: String, port: Int) async throws(IOError) -> TCPStream {
        let resolver = resolver, delay = attemptDelay
        return try await connect { () async throws(IOError) -> TCPStream in
            if let resolver {
                try await TCPStream.connect(host: host, port: port, resolver: resolver, attemptDelay: delay)
            } else {
                try await TCPStream.connect(host: host, port: port, attemptDelay: delay)
            }
        }
    }

    /// Connect to the first of `addresses` that answers (Happy Eyeballs).
    public func connect(to addresses: [SocketAddress]) async throws(IOError) -> TCPStream {
        let delay = attemptDelay
        return try await connect { () async throws(IOError) -> TCPStream in
            try await TCPStream.connect(to: addresses, attemptDelay: delay)
        }
    }

    private func connect(
        _ operation: @escaping @Sendable () async throws(IOError) -> TCPStream
    ) async throws(IOError) -> TCPStream {
        #if canImport(Network)
        // Network.framework takes options when the connection is made.
        let operation: @Sendable () async throws(IOError) -> TCPStream = { [options] () async throws(IOError) -> TCPStream in
            do {
                return try await NetworkIO.$connectOptions.withValue(options) { () async throws -> Handoff<TCPStream> in
                    Handoff(try await operation())
                }.take()
            } catch let error as IOError {
                throw error
            } catch {
                throw .cancelled
            }
        }
        #endif
        let stream: TCPStream
        if let connectTimeout {
            do {
                stream = try await Runtime.timeout(for: connectTimeout) { Handoff(try await operation()) }.take()
            } catch let error as IOError {
                throw error
            } catch is TimeoutError {
                throw IOError(code: ETIMEDOUT)
            } catch {
                throw .cancelled
            }
        } else {
            stream = try await operation()
        }
        for (option, value) in options { try stream.setOption(option, to: value) }
        return stream
    }
}
#endif
