#if os(Linux) || canImport(Darwin) || os(Windows)
import CVega
#if canImport(Glibc)
import Glibc
#elseif canImport(Darwin)
import Darwin
#elseif os(Windows)
import ucrt
#endif

// The byte-stream operations TCP and Unix sockets (and their split halves)
// share. The readiness backends try the syscall first and wait only on EAGAIN.
// The uring driver submits reads and accepts on the ring (a read usually has
// to wait anyway); writes still try the syscall first.
/// A read on the current worker's ring by a task with an `IOTaskHook`, set
/// up by `IORegistration.ringRead`: the public reads run it inline, so the
/// caller suspends on the ring's completion directly. An async call into
/// the read would cost an executor hop on the way in and another on the
/// way back, each a look-up of the task's executor preference under its
/// status-record lock.
@usableFromInline
struct RingRead {
    #if os(Linux)
    fileprivate let ring: OpaquePointer
    fileprivate let hook: Unmanaged<IOTaskHook>
    fileprivate let deadline: Unmanaged<IODeadline>?
    fileprivate let base: UnsafeMutableRawPointer
    fileprivate let length: Int
    #endif
}

extension IORegistration {
    /// A read the caller can run inline (see `RingRead`), or nil: then it
    /// calls `readSlow`, which handles every case.
    @usableFromInline
    func ringRead(_ buffer: inout IOBuffer) -> RingRead? {
        #if os(Linux)
        guard buffer.spareCapacity > 0, io.pointee.rx == nil, let ring = URing.current,
              let hook = IOTaskHook.activeUnmanaged else {
            return nil
        }
        return RingRead(ring: ring, hook: hook, deadline: hook._withUnsafeGuaranteedRef { $0.deadlineUnmanaged },
                        base: buffer.base + buffer.count, length: buffer.spareCapacity)
        #else
        return nil
        #endif
    }

    /// Submit `read` and arm its task's hook, from inside the continuation.
    /// With `arrival`, as a recvmsg that says when the bytes arrived.
    @usableFromInline
    func submit(_ read: RingRead, _ c: UnsafeContinuation<Int64, Never>,
                arrival: UnsafeMutablePointer<cv_arrival>? = nil) {
        #if os(Linux)
        var gen: UInt64 = 0
        let waiter = unsafeBitCast(c, to: UInt.self)
        let op: OpaquePointer = if let arrival {
            cv_uring_recv_stamped(read.ring, waiter, fd, read.base, read.length, arrival, &gen)
        } else {
            cv_uring_recv(read.ring, waiter, fd, read.base, read.length, &gen)
        }
        // Cancelled or past the deadline already: cancel it now.
        let cancel = IOInterrupt.uring(op, gen)
        let armed = read.hook._withUnsafeGuaranteedRef { $0.arm(cancel) }
            && (read.deadline?._withUnsafeGuaranteedRef { $0.arm(cancel) } ?? true)
        if !armed { cancel.fire() }
        #endif
    }

    /// Settle `read` with the ring's result `res`: the bytes read, now in
    /// `buffer`, and whether the budget ran out (`yield`); or -1 when the
    /// read must be tried again (`readSlow`).
    @usableFromInline
    func finish(_ read: RingRead, _ res: Int64, _ buffer: inout IOBuffer, _ yield: inout Bool) throws(IOError) -> Int {
        #if os(Linux)
        read.hook._withUnsafeGuaranteedRef { $0.disarm() }
        read.deadline?._withUnsafeGuaranteedRef { $0.disarm() }
        if res >= 0 {
            buffer.readable += Int(res)
            yield = Runtime.spendBudget()
            return Int(res)
        }
        // Given up at the deadline rather than by cancellation: say so.
        if res == -Int64(ECANCELED), !Task.isCancelled,
           read.deadline?._withUnsafeGuaranteedRef({ $0.hasFired }) == true {
            throw .timedOut
        }
        try Self.retryable(res)
        #endif
        return -1
    }

    /// `read(into:)`, out of line: for the public reads when `ringRead`
    /// says no.
    @usableFromInline
    func readSlow(into buffer: inout IOBuffer) async throws(IOError) -> Int {
        try await read(into: &buffer)
    }

    /// Read into `buffer`'s spare capacity: bytes read, 0 at end of stream.
    @inline(__always)
    func read(into buffer: inout IOBuffer) async throws(IOError) -> Int {
        guard buffer.spareCapacity > 0 else { throw IOError.readIntoFullBuffer }
        #if canImport(Network)
        if let nw { return try await nwRead(into: &buffer, nw) }
        #endif
        #if os(Linux)
        if io.pointee.rx != nil, let n = try await readReceived(into: &buffer) { return n }
        #endif
        while let res = await URing.perform(.recv(fd, buffer.base + buffer.count, buffer.spareCapacity),
                                            owner: owner) {
            if res >= 0 {
                buffer.readable += Int(res)
                await Runtime.consumeBudget()
                return Int(res)
            }
            try Self.retryable(res)
        }
        #if os(Windows)
        if overlapped(CV_OVL_RECV) { return try await readOverlapped(into: &buffer) }
        #endif
        if io.pointee.read_drained != 0 {
            // The last read came up short, so the socket was empty: skip the
            // recv that would say EAGAIN and wait for the next event (Tokio
            // does the same). Data that arrived since has left READY. Not
            // once the peer has closed: that edge came already, and the next
            // recv returns end of stream.
            io.pointee.read_drained = 0
            if cv_io_read_closed(io) == 0, cv_io_take_ready(io, CV_IO_READ) == 0 {
                try await wait(CV_IO_READ)
            }
        }
        while true {
            let want = buffer.spareCapacity
            let n = cv_recv(fd, buffer.base + buffer.count, want)
            if n >= 0 {
                buffer.readable += n
                if n > 0 && n < want { io.pointee.read_drained = 1 }
                await Runtime.consumeBudget()
                return n
            }
            let err = Int32(-n)
            switch err {
            case EAGAIN, EWOULDBLOCK: try await wait(CV_IO_READ)
            case EINTR: continue
            default: throw IOError(code: err)
            }
        }
    }

    /// `sendNow`'s status when it has sent everything but the task's budget
    /// ran out, and when the stream isn't a socket it can send on here.
    @usableFromInline static let sendYield: Int32 = -1, sendElsewhere: Int32 = -2

    #if os(Windows)
    /// `read(into:)` under the iocp backend: a recv, and where it finds
    /// nothing, a zero-byte WSARecv whose completion says bytes have come
    /// (or the peer closed), then the recv again, in place of an AFD poll.
    /// After a short read the socket is likely empty, so the WSARecv goes
    /// first.
    ///
    /// Zero bytes, as libuv asks for: a receive into the buffer itself
    /// would lock the buffer's pages for as long as it waits, every idle
    /// connection's (a server with many runs into WSAENOBUFS), and locking
    /// them costs each request: bulk transfers measured 12% slower that
    /// way, and no faster for small messages (docs/PLAN.md).
    private func readOverlapped(into buffer: inout IOBuffer) async throws(IOError) -> Int {
        let want = buffer.spareCapacity, base = buffer.base + buffer.count
        var waited = io.pointee.read_drained != 0
        io.pointee.read_drained = 0
        let io = self.io
        while true {
            if waited {
                let res = await overlapped(CV_IO_READ) { waiter, res in cv_ovl_recv(io, waiter, base, 0, res) }
                if res < 0 {
                    switch Int32(-res) {
                    case EINTR, EAGAIN: continue
                    case ECANCELED: throw .cancelled
                    case ETIMEDOUT: throw .timedOut
                    default: throw IOError(code: Int32(-res))
                    }
                }
            }
            let n = cv_recv(fd, base, want)
            if n >= 0 {
                buffer.readable += n
                if n > 0 && n < want { io.pointee.read_drained = 1 }
                await Runtime.consumeBudget()
                return n
            }
            switch Int32(-n) {
            case EAGAIN: waited = true // nothing yet: (another) zero-byte wait
            case EINTR: continue
            default: throw IOError(code: Int32(-n))
            }
        }
    }

    /// `accept` under the iocp backend: accept, and where nothing waits, an
    /// AcceptEx whose completion brings the connection. `accept` is the
    /// cv_*_accept for the socket's kind; a provider without AcceptEx (an
    /// AF_UNIX one may lack it) waits for readiness instead.
    func acceptOverlapped(_ accept: (Int32, UnsafeMutablePointer<Int32>) -> Int32 = cv_tcp_accept)
        async throws(IOError) -> IORegistration {
        let io = self.io
        while true {
            var err: Int32 = 0
            let fd = accept(self.fd, &err)
            if fd >= 0 {
                await Runtime.consumeBudget()
                return try IORegistration(fd: fd, driver: home)
            }
            switch err {
            case EAGAIN: break
            case EINTR, ECONNABORTED, EPROTO: continue
            default: throw IOError(code: err)
            }
            let res = await overlapped(CV_IO_READ) { waiter, res in cv_ovl_accept(io, waiter, res) }
            if res >= 0 {
                let e = cv_tcp_accept_finish(self.fd, Int32(truncatingIfNeeded: res))
                if e != 0 { continue } // (it's closed) the peer gave up already, say
                await Runtime.consumeBudget()
                return try IORegistration(fd: Int32(truncatingIfNeeded: res), driver: home)
            }
            switch Int32(-res) {
            // The peer gave up before we got to it: wait for the next.
            case EINTR, EAGAIN, ECONNABORTED, ECONNRESET: continue
            case ECANCELED: throw .cancelled
            case ETIMEDOUT: throw .timedOut
            case EOPNOTSUPP, EINVAL, ENOSYS:
                // No AcceptEx for this socket: wait for readiness.
                try await wait(CV_IO_READ)
            default: throw IOError(code: Int32(-res))
            }
        }
    }

    /// The rest of a write that found the socket full, under the iocp
    /// backend: WSASend requests, gathered, each of which completes once
    /// the socket has taken all of it (in place of an AFD poll and another
    /// send). Under `Runtime.withWriteStallTimeout`, and no deadline of its
    /// own, in slices of 64 KiB, each given the limit, so a peer that keeps
    /// taking bytes keeps the write going and one that takes none for the
    /// limit stops it, as a readiness wait does.
    ///
    /// Winsock can't say how much of a cancelled send went, so a write
    /// cancelled or timed out here aborts the connection (ECONNABORTED
    /// after that), as a cancelled `sendFile` does.
    func sendOverlapped(parts count: Int, _ part: (Int) -> UnsafeRawBufferPointer) async throws(IOError) {
        let stall = IODeadline.active == nil ? WriteStall.active : nil
        let slice = stall == nil ? Int.max : 64 * 1024
        let iov = UnsafeMutablePointer<cv_iovec>.allocate(capacity: 64)
        defer { iov.deallocate() }
        let io = self.io
        var index = 0, offset = 0
        while true {
            while index < count && offset == part(index).count {
                index += 1
                offset = 0
            }
            if index == count { break }
            var k: Int32 = 0, offered = 0, i = index
            while k < 64 && i < count && offered < slice {
                let p = part(i)
                let skip = i == index ? offset : 0
                let n = min(p.count - skip, slice - offered)
                if n > 0 {
                    iov[Int(k)] = cv_iovec(base: p.baseAddress! + skip, len: n)
                    offered += n
                    k += 1
                }
                i += 1
            }
            let res: Int64
            if let stall {
                res = try await Runtime.withIOTimeout(for: .nanoseconds(Int64(clamping: stall))) {
                    () async throws(IOError) -> Int64 in
                    await overlapped(CV_IO_WRITE) { waiter, res in cv_ovl_send(io, waiter, iov, k, res) }
                }
            } else {
                res = await overlapped(CV_IO_WRITE) { waiter, res in cv_ovl_send(io, waiter, iov, k, res) }
            }
            if res < 0 {
                switch Int32(-res) {
                case EINTR, EAGAIN: continue
                case ECANCELED: throw .cancelled
                case ETIMEDOUT: throw .timedOut
                default: throw IOError(code: Int32(-res))
                }
            }
            (index, offset) = position(after: Int(res), index, offset, part)
        }
        await Runtime.consumeBudget()
    }

    /// Connect a socket from cv_socket_open to `address` with ConnectEx,
    /// under the iocp backend.
    func connectOverlapped(to address: SocketAddress) async throws(IOError) {
        let addr = UnsafeMutablePointer<cv_sockaddr>.allocate(capacity: 1)
        addr.initialize(to: address.raw)
        defer { addr.deallocate() }
        let io = self.io
        let res = await overlapped(CV_IO_WRITE) { waiter, res in cv_ovl_connect(io, waiter, addr, res) }
        guard res < 0 else { return }
        switch Int32(-res) {
        case ECANCELED: throw .cancelled
        case ETIMEDOUT: throw .timedOut
        default: throw IOError(code: Int32(-res))
        }
    }
    #endif

    /// The synchronous part of a write, for the public writes to inline into
    /// their caller: send what the socket takes of `bytes` and spend a unit
    /// of budget. Returns the bytes sent; `status` is 0 when that was all of
    /// them, else what `writeRest` has to deal with: EAGAIN (wait for room
    /// and go on), `sendYield`, `sendElsewhere`, or the error to throw.
    ///
    /// A write nearly always completes here, and inlined it is no call at
    /// all: an async call costs an executor hop on the way in and another on
    /// the way back, each a look-up of the task's executor preference under
    /// its status-record lock.
    @usableFromInline
    func sendNow(_ bytes: UnsafeRawBufferPointer, _ status: inout Int32) -> Int {
        #if canImport(Network)
        if nw != nil {
            status = Self.sendElsewhere
            return 0
        }
        #endif
        var done = 0
        while done < bytes.count {
            let n = cv_send(fd, bytes.baseAddress! + done, bytes.count - done)
            if n >= 0 {
                done += n
                continue
            }
            let err = Int32(-n)
            if err == EINTR { continue }
            status = err == EWOULDBLOCK ? EAGAIN : err
            return done
        }
        if Runtime.spendBudget() { status = Self.sendYield }
        return done
    }

    /// The rest of a write `sendNow` couldn't finish.
    @usableFromInline
    func writeRest(_ bytes: UnsafeRawBufferPointer, sent: Int, status: Int32) async throws(IOError) {
        switch status {
        case Self.sendYield:
            await Runtime.yieldSpent()
        case Self.sendElsewhere:
            try await write(bytes)
        case EAGAIN:
            #if os(Windows)
            if overlapped(CV_OVL_SEND) {
                return try await sendOverlapped(parts: 1) { _ in UnsafeRawBufferPointer(rebasing: bytes[sent...]) }
            }
            #endif
            try await wait(CV_IO_WRITE)
            try await write(UnsafeRawBufferPointer(rebasing: bytes[sent...]))
        default:
            throw IOError(code: status)
        }
    }

    /// `sendNow` for two buffers, gathered.
    @usableFromInline
    func sendNow(_ a: UnsafeRawBufferPointer, _ b: UnsafeRawBufferPointer, _ status: inout Int32) -> Int {
        sendNow(parts: 2, { $0 == 0 ? a : b }, &status)
    }

    /// `writeRest` for two buffers.
    @usableFromInline
    func writeRest(_ a: UnsafeRawBufferPointer, _ b: UnsafeRawBufferPointer, sent: Int,
                   status: Int32) async throws(IOError) {
        try await writeRest(parts: 2, { $0 == 0 ? a : b }, sent: sent, status: status)
    }

    /// `sendNow` for `parts`, gathered.
    @usableFromInline
    func sendNow(vectored parts: UnsafeBufferPointer<UnsafeRawBufferPointer>, _ status: inout Int32) -> Int {
        sendNow(parts: parts.count, { parts[$0] }, &status)
    }

    /// `writeRest` for `parts`.
    @usableFromInline
    func writeRest(vectored parts: UnsafeBufferPointer<UnsafeRawBufferPointer>, sent: Int,
                   status: Int32) async throws(IOError) {
        try await writeRest(parts: parts.count, { parts[$0] }, sent: sent, status: status)
    }

    /// `sendNow` for `count` buffers: `trySend`, with a full socket, an
    /// error or a spent budget said in `status`.
    @inline(__always)
    private func sendNow(parts count: Int, _ part: (Int) -> UnsafeRawBufferPointer,
                         _ status: inout Int32) -> Int {
        #if canImport(Network)
        if nw != nil {
            status = Self.sendElsewhere
            return 0
        }
        #endif
        var index = 0, offset = 0, sent = 0
        while true {
            while index < count && offset == part(index).count {
                index += 1
                offset = 0
            }
            if index == count { break }
            var offered = 0
            let n = withUnsafeTemporaryAllocation(of: cv_iovec.self, capacity: 64) { iov in
                var k = 0, i = index
                while k < 64 && i < count {
                    let p = part(i)
                    let skip = i == index ? offset : 0
                    if p.count > skip {
                        iov[k] = cv_iovec(base: p.baseAddress! + skip, len: p.count - skip)
                        offered += p.count - skip
                        k += 1
                    }
                    i += 1
                }
                return cv_sendv(fd, iov.baseAddress, Int32(k))
            }
            if n < 0 {
                let err = Int32(-n)
                if err == EINTR { continue }
                status = err == EWOULDBLOCK ? EAGAIN : err
                return sent
            }
            sent += n
            if n < offered {
                // Short: the socket is full, and another call would say so.
                status = EAGAIN
                return sent
            }
            (index, offset) = position(after: n, index, offset, part)
        }
        if Runtime.spendBudget() { status = Self.sendYield }
        return sent
    }

    /// The rest of a write of `count` buffers that `sendNow` couldn't
    /// finish, `sent` bytes in.
    private func writeRest(parts count: Int, _ part: (Int) -> UnsafeRawBufferPointer, sent: Int,
                           status: Int32) async throws(IOError) {
        switch status {
        case Self.sendYield:
            await Runtime.yieldSpent()
        case Self.sendElsewhere:
            try await write(parts: count, part)
        case EAGAIN:
            #if os(Windows)
            if overlapped(CV_OVL_SEND) {
                let (index, offset) = position(after: sent, 0, 0, part)
                return try await sendOverlapped(parts: count - index) { j in
                    j == 0 ? UnsafeRawBufferPointer(rebasing: part(index)[offset...]) : part(index + j)
                }
            }
            #endif
            try await wait(CV_IO_WRITE)
            let (index, offset) = position(after: sent, 0, 0, part)
            try await write(parts: count - index) { j in
                j == 0 ? UnsafeRawBufferPointer(rebasing: part(index)[offset...]) : part(index + j)
            }
        default:
            throw IOError(code: status)
        }
    }

    /// Where a gathered write stands `n` bytes past buffer `index`, `offset`
    /// bytes in: the buffer and the offset in it.
    @inline(__always)
    private func position(after n: Int, _ index: Int, _ offset: Int,
                   _ part: (Int) -> UnsafeRawBufferPointer) -> (index: Int, offset: Int) {
        var left = n, index = index, offset = offset
        while left > 0 {
            let rest = part(index).count - offset
            if left < rest { return (index, offset + left) }
            left -= rest
            index += 1
            offset = 0
        }
        return (index, offset)
    }

    /// Write all of `bytes`.
    @inline(__always)
    func write(_ bytes: UnsafeRawBufferPointer) async throws(IOError) {
        #if canImport(Network)
        if let nw { return try await nwWrite(nw, parts: 1) { _ in bytes } }
        #endif
        // On every driver: the socket almost always has room, and a send
        // through the ring would suspend the task for its completion (one
        // more trip through the scheduler per write). EAGAIN waits on the
        // ring's poll under the uring driver.
        var done = 0
        while done < bytes.count {
            let n = cv_send(fd, bytes.baseAddress! + done, bytes.count - done)
            if n >= 0 {
                done += n
                continue
            }
            let err = Int32(-n)
            switch err {
            case EAGAIN, EWOULDBLOCK:
                #if os(Windows)
                if overlapped(CV_OVL_SEND) {
                    let rest = UnsafeRawBufferPointer(rebasing: bytes[done...])
                    return try await sendOverlapped(parts: 1) { _ in rest }
                }
                #endif
                try await wait(CV_IO_WRITE)
            case EINTR: continue
            default: throw IOError(code: err)
            }
        }
        await Runtime.consumeBudget()
    }

    /// Send up to `count` bytes of the file `file` from `offset`, by the
    /// kernel where it can (sendfile), else read and written here. Returns
    /// the bytes sent: `count`, or fewer when the file ends first.
    func sendFile(_ file: Int32, offset: Int64, count: Int) async throws(IOError) -> Int {
        var sent = 0
        #if canImport(Network)
        if nw != nil { return try await copyFile(file, offset: offset, count: count) }
        #endif
        #if os(Windows)
        // TransmitFile: the kernel sends from the file's cache, as sendfile
        // does, and completes once all of it went (or the file ended).
        let io = self.io
        while sent < count {
            let want = count - sent, at = offset + Int64(sent)
            let res = await overlapped(CV_IO_WRITE) { waiter, res in
                cv_ovl_transmit_file(io, waiter, file, at, want, res)
            }
            if res >= 0 {
                sent += Int(res)
                if res < Int64(min(want, 0x7fff_fffe)) { break } // the file ended
                continue
            }
            switch Int32(-res) {
            case ECANCELED: throw .cancelled
            case ETIMEDOUT: throw .timedOut
            case EINVAL, ENOSYS, EOPNOTSUPP, ENOTSOCK:
                // Not a socket TransmitFile takes (a Unix one), or not a file.
                return sent + (try await copyFile(file, offset: at, count: want))
            default: throw IOError(code: Int32(-res))
            }
        }
        await Runtime.consumeBudget()
        return sent
        #else
        while sent < count {
            let n = cv_sendfile(fd, file, offset + Int64(sent), count - sent)
            if n > 0 {
                sent += n
                continue
            }
            if n == 0 { break } // the file ended
            let err = Int32(-n)
            switch err {
            case EAGAIN, EWOULDBLOCK: try await wait(CV_IO_WRITE)
            case EINTR: continue
            case ENOSYS, EINVAL, EOPNOTSUPP:
                // No sendfile here, or not for this kind of file.
                return sent + (try await copyFile(file, offset: offset + Int64(sent), count: count - sent))
            default: throw IOError(code: err)
            }
        }
        await Runtime.consumeBudget()
        return sent
        #endif
    }

    /// `sendFile` without the kernel's help: positioned reads, then writes.
    private func copyFile(_ file: Int32, offset: Int64, count: Int) async throws(IOError) -> Int {
        let chunk = min(count, 256 * 1024)
        guard chunk > 0 else { return 0 }
        let buffer = UnsafeMutableRawPointer.allocate(byteCount: chunk, alignment: 16)
        defer { buffer.deallocate() }
        var sent = 0
        while sent < count {
            let want = min(chunk, count - sent), at = offset + Int64(sent)
            #if os(Windows)
            let n = cv_file_read(file, buffer, want, at)
            #else
            let r = pread(file, buffer, want, off_t(at))
            let n = r >= 0 ? r : -Int(errno)
            #endif
            if n < 0 {
                if Int32(-n) == EINTR { continue }
                throw IOError(code: Int32(-n))
            }
            if n == 0 { break }
            try await write(UnsafeRawBufferPointer(start: buffer, count: n))
            sent += n
        }
        return sent
    }

    /// Write all of `count` buffers, `part(i)` being the i-th, with as few
    /// sendmsg calls as the kernel allows (up to 64 buffers each).
    @inline(__always)
    func write(parts count: Int, _ part: (Int) -> UnsafeRawBufferPointer) async throws(IOError) {
        #if canImport(Network)
        if let nw { return try await nwWrite(nw, parts: count, part) }
        #endif
        var index = 0, offset = 0 // the first unsent buffer, and how much of it went
        while true {
            while index < count && offset == part(index).count {
                index += 1
                offset = 0
            }
            if index == count { break }
            let n = withUnsafeTemporaryAllocation(of: cv_iovec.self, capacity: 64) { iov in
                var k = 0, i = index
                while k < 64 && i < count {
                    let p = part(i)
                    let skip = i == index ? offset : 0
                    if p.count > skip {
                        iov[k] = cv_iovec(base: p.baseAddress! + skip, len: p.count - skip)
                        k += 1
                    }
                    i += 1
                }
                return cv_sendv(fd, iov.baseAddress, Int32(k))
            }
            if n >= 0 {
                var left = n
                while left > 0 {
                    let rest = part(index).count - offset
                    if left < rest {
                        offset += left
                        break
                    }
                    left -= rest
                    index += 1
                    offset = 0
                }
                continue
            }
            let err = Int32(-n)
            switch err {
            case EAGAIN, EWOULDBLOCK:
                #if os(Windows)
                if overlapped(CV_OVL_SEND) {
                    let (first, skip) = (index, offset)
                    return try await sendOverlapped(parts: count - first) { j in
                        j == 0 ? UnsafeRawBufferPointer(rebasing: part(first)[skip...]) : part(first + j)
                    }
                }
                #endif
                try await wait(CV_IO_WRITE)
            case EINTR: continue
            default: throw IOError(code: err)
            }
        }
        await Runtime.consumeBudget()
    }

    /// Send what the socket takes now of `count` buffers, without waiting:
    /// the bytes sent, 0 if it has no room. Always 0 on Network.framework,
    /// which has no synchronous send.
    func trySend(parts count: Int, _ part: (Int) -> UnsafeRawBufferPointer) throws(IOError) -> Int {
        #if canImport(Network)
        if nw != nil { return 0 }
        #endif
        var index = 0, offset = 0, sent = 0
        while true {
            while index < count && offset == part(index).count {
                index += 1
                offset = 0
            }
            if index == count { return sent }
            var offered = 0
            let n = withUnsafeTemporaryAllocation(of: cv_iovec.self, capacity: 64) { iov in
                var k = 0, i = index
                while k < 64 && i < count {
                    let p = part(i)
                    let skip = i == index ? offset : 0
                    if p.count > skip {
                        iov[k] = cv_iovec(base: p.baseAddress! + skip, len: p.count - skip)
                        offered += p.count - skip
                        k += 1
                    }
                    i += 1
                }
                return cv_sendv(fd, iov.baseAddress, Int32(k))
            }
            if n >= 0 {
                sent += n
                // Short: the socket is full, and another call would say so.
                if n < offered { return sent }
                var left = n
                while left > 0 {
                    let rest = part(index).count - offset
                    if left < rest {
                        offset += left
                        break
                    }
                    left -= rest
                    index += 1
                    offset = 0
                }
                continue
            }
            let err = Int32(-n)
            switch err {
            case EAGAIN, EWOULDBLOCK: return sent
            case EINTR: continue
            default: throw IOError(code: err)
            }
        }
    }

    /// Accept connections with `accept` (a cv_*_accept), registering each.
    @inline(__always)
    func accept(_ accept: (Int32, UnsafeMutablePointer<Int32>) -> Int32) async throws(IOError) -> IORegistration {
        #if canImport(Network)
        if let nw { return try await nwAccept(nw) }
        #endif
        #if os(Linux)
        if let accepted = try await acceptOnRing() {
            cv_tcp_accepted(accepted)
            await Runtime.consumeBudget()
            return try IORegistration(fd: accepted, driver: home)
        }
        #endif
        while let res = await URing.perform(.accept(fd), owner: owner) {
            if res >= 0 {
                // As cv_tcp_accept; on a Unix socket it fails, harmlessly.
                cv_tcp_accepted(Int32(res))
                await Runtime.consumeBudget()
                return try IORegistration(fd: Int32(res), driver: home)
            }
            switch Int32(-res) {
            case ECONNABORTED, EPROTO, EINTR, EAGAIN: continue
            case ECANCELED: throw .cancelled
            default: throw IOError(code: Int32(-res))
            }
        }
        while true {
            var err: Int32 = 0
            let fd = accept(self.fd, &err)
            if fd >= 0 {
                await Runtime.consumeBudget()
                return try IORegistration(fd: fd, driver: home)
            }
            switch err {
            case EAGAIN, EWOULDBLOCK: try await wait(CV_IO_READ)
            // The peer gave up before we got to it, or a signal: try the next.
            case EINTR, ECONNABORTED, EPROTO: continue
            default: throw IOError(code: err)
            }
        }
    }

    /// Finish a non-blocking connect that said `err` (0 or EINPROGRESS).
    func connected(_ err: Int32) async throws(IOError) {
        guard err == EINPROGRESS else { return }
        try await wait(CV_IO_WRITE)
        let e = cv_socket_error(fd)
        if e != 0 { throw IOError(code: e) }
    }

    /// One datagram-style operation: retried on EINTR, waited on EAGAIN.
    @inline(__always)
    func perform(_ direction: Int32, _ op: () -> Int) async throws(IOError) -> Int {
        while true {
            let n = op()
            if n >= 0 {
                await Runtime.consumeBudget()
                return n
            }
            let err = Int32(-n)
            switch err {
            case EAGAIN, EWOULDBLOCK: try await wait(direction)
            case EINTR: continue
            default: throw IOError(code: err)
            }
        }
    }

    #if os(Windows)
    /// `perform` for a datagram socket under the iocp backend: `op` (the
    /// non-blocking call) first, and where it would wait, the overlapped
    /// request `start` makes (WSARecvFrom, WSASendTo), whose completion
    /// brings the result.
    @inline(__always)
    func perform(_ direction: Int32, kind: Int32, _ op: () -> Int,
                 overlapped start: (UInt, UnsafeMutablePointer<Int64>) -> Int32) async throws(IOError) -> Int {
        guard overlapped(kind) else { return try await perform(direction, op) }
        while true {
            let n = op()
            if n >= 0 {
                await Runtime.consumeBudget()
                return n
            }
            switch Int32(-n) {
            case EAGAIN, EWOULDBLOCK: break
            case EINTR: continue
            default: throw IOError(code: Int32(-n))
            }
            let res = await overlapped(direction, start)
            if res >= 0 {
                await Runtime.consumeBudget()
                return Int(res)
            }
            switch Int32(-res) {
            case EINTR, EAGAIN: continue
            case ECANCELED: throw .cancelled
            case ETIMEDOUT: throw .timedOut
            default: throw IOError(code: Int32(-res))
            }
        }
    }
    #endif

    /// A failed ring operation: return to retry (EINTR, EAGAIN), else throw.
    @inline(__always)
    static func retryable(_ res: Int64) throws(IOError) {
        switch Int32(-res) {
        case EINTR, EAGAIN: return
        case ECANCELED: throw .cancelled
        default: throw IOError(code: Int32(-res))
        }
    }

    func shutdownWrite() throws(IOError) {
        #if canImport(Network)
        if let nw { return try nwShutdownWrite(nw) }
        #endif
        #if os(Windows)
        let e = cv_shutdown_write(fd)
        if e != 0 { throw IOError(code: e) }
        #else
        if shutdown(fd, Int32(SHUT_WR)) != 0 { throw IOError(code: errno) }
        #endif
    }

    /// Wait until a read would return at once, without reading: false when
    /// input is waiting, true when the read would end the stream (the peer
    /// closed its side, or reset the connection).
    func waitReadable() async throws(IOError) -> Bool {
        #if canImport(Network)
        if let nw { return try await nwWaitReadable(nw) }
        #endif
        #if os(Linux)
        if io.pointee.rx != nil, let eof = try await waitReceivedReadable() { return eof }
        #endif
        // This wait may take the readiness edge a drained read would wait
        // for: the next read must ask the socket first.
        defer { io.pointee.read_drained = 0 }
        while true {
            let n = cv_peek(fd)
            if n > 0 { return false }
            if n == 0 { return true }
            let err = Int32(-n)
            switch err {
            case EAGAIN, EWOULDBLOCK: try await wait(CV_IO_READ)
            case EINTR: continue
            case ECONNRESET, ECONNABORTED, EPIPE, ENOTCONN: return true
            default: throw IOError(code: err)
            }
        }
    }

    /// Read what has arrived into `buffer`'s spare capacity, without
    /// waiting: the bytes read, 0 at end of stream, or nil when nothing has
    /// arrived (wait with `waitReadable`, or read with `read(into:)`).
    func tryRead(into buffer: inout IOBuffer) throws(IOError) -> Int? {
        guard buffer.spareCapacity > 0 else { throw IOError.readIntoFullBuffer }
        #if canImport(Network)
        if let nw { return try nwTryRead(into: &buffer, nw) }
        #endif
        #if os(Linux)
        if let n = try takeReceived(into: &buffer) { return n < 0 ? nil : n }
        #endif
        while true {
            let want = buffer.spareCapacity
            let n = cv_recv(fd, buffer.base + buffer.count, want)
            if n >= 0 {
                buffer.readable += n
                if n > 0 && n < want { io.pointee.read_drained = 1 }
                return n
            }
            switch Int32(-n) {
            case EAGAIN, EWOULDBLOCK: return nil
            case EINTR: continue
            case let err: throw IOError(code: err)
            }
        }
    }

    /// Wait for bytes and return them in storage lent from the runtime
    /// (`ReceivedBytes`), holding none while nothing arrives. Empty at the
    /// end of the stream.
    func receive() async throws(IOError) -> ReceivedBytes {
        #if canImport(Network)
        if nw != nil { return try await receiveWaitingFirst() }
        #endif
        #if os(Linux)
        if let bytes = try await receiveOnRing() { return bytes }
        #endif
        while true {
            if io.pointee.read_drained != 0 {
                // As `read(into:)`: the last read came up short, so the
                // socket was empty. Wait for the next event, with no block.
                io.pointee.read_drained = 0
                if cv_io_read_closed(io) == 0, cv_io_take_ready(io, CV_IO_READ) == 0 {
                    try await waitForInput()
                }
            }
            let block = ReceiveBlocks.take()
            let n = cv_recv(fd, block, ReceiveBlocks.size)
            if n > 0 {
                if n < ReceiveBlocks.size { io.pointee.read_drained = 1 }
                await Runtime.consumeBudget()
                return ReceivedBytes(storage: block, capacity: ReceiveBlocks.size, count: n)
            }
            ReceiveBlocks.give(block)
            if n == 0 { return ReceivedBytes() }
            switch Int32(-n) {
            case EAGAIN, EWOULDBLOCK: try await waitForInput()
            case EINTR: continue
            case let err: throw IOError(code: err)
            }
        }
    }

    /// `receive()` as `waitReadable` and then `tryRead`: for streams whose
    /// wait holds no buffer of ours already (Network.framework's), and as
    /// the fallback anywhere.
    func receiveWaitingFirst() async throws(IOError) -> ReceivedBytes {
        while true {
            _ = try await waitReadable()
            var buffer = IOBuffer(capacity: ReceiveBlocks.size)
            if let n = try tryRead(into: &buffer) {
                if n > 0 { await Runtime.consumeBudget() }
                return ReceivedBytes(buffer)
            }
        }
    }

    /// Wait for input to arrive, holding no buffer: a readiness wait, or
    /// under the iocp backend a zero-byte WSARecv (see `readOverlapped`).
    private func waitForInput() async throws(IOError) {
        #if os(Windows)
        if overlapped(CV_OVL_RECV) {
            let io = self.io
            while true {
                let res = await overlapped(CV_IO_READ) { waiter, res in
                    cv_ovl_recv(io, waiter, IOBuffer.noStorage, 0, res)
                }
                if res >= 0 { return }
                switch Int32(-res) {
                case EINTR, EAGAIN: continue
                case ECANCELED: throw .cancelled
                case ETIMEDOUT: throw .timedOut
                default: throw IOError(code: Int32(-res))
                }
            }
        }
        #endif
        try await wait(CV_IO_READ)
    }

    /// Whether a read would return at once, without reading or waiting.
    var hasPendingInput: Bool {
        #if canImport(Network)
        if let nw { return nwHasPendingInput(nw) }
        #endif
        #if os(Linux)
        if hasReceived { return true }
        #endif
        return cv_input_waiting(fd) != 0
    }

    var localAddress: SocketAddress {
        get throws(IOError) {
            #if canImport(Network)
            if let nw { return try nwAddress(nw, local: true) }
            #endif
            var raw = cv_sockaddr()
            let e = cv_local_address(fd, &raw)
            if e != 0 { throw IOError(code: e) }
            return SocketAddress(raw: raw)
        }
    }

    var peerAddress: SocketAddress {
        get throws(IOError) {
            #if canImport(Network)
            if let nw { return try nwAddress(nw, local: false) }
            #endif
            var raw = cv_sockaddr()
            let e = cv_peer_address(fd, &raw)
            if e != 0 { throw IOError(code: e) }
            return SocketAddress(raw: raw)
        }
    }
}

/// A stream split into a read half and a write half, for two tasks to use
/// at once: what `split()` returns on TCP, Unix, vsock, TLS and VegaTest's
/// duplex streams (Swift has no tuples of `~Copyable` values). Move the
/// halves out to separate tasks:
///
/// ```swift
/// let halves = stream.split()
/// rt.spawn(with: halves.reader) { reader in ... }
/// let writer = halves.writer
/// ```
@frozen
public struct StreamHalves<Reader: ~Copyable, Writer: ~Copyable>: ~Copyable {
    public var reader: Reader
    public var writer: Writer

    public init(reader: consuming Reader, writer: consuming Writer) {
        self.reader = reader
        self.writer = writer
    }
}

extension StreamHalves: Sendable where Reader: Sendable & ~Copyable, Writer: Sendable & ~Copyable {}

/// The reading half of a split stream. Dropping both halves closes the socket.
public struct ReadHalf: ~Copyable, Sendable {
    @usableFromInline let reg: IORegistration

    init(reg: IORegistration) { self.reg = reg }

    deinit { reg.close() }

    /// Read into `buffer`'s spare capacity. Returns the bytes read: 0 means
    /// the peer closed its side; a full buffer throws `IOError.limitExceeded`.
    @inlinable
    public func read(into buffer: inout IOBuffer) async throws(IOError) -> Int {
        // Inlined, a read on the ring suspends the caller directly: see
        // `RingRead`.
        let reg = reg
        if let ring = reg.ringRead(&buffer) {
            let res = await withUnsafeContinuation { reg.submit(ring, $0) }
            var yield = false
            let n = try reg.finish(ring, res, &buffer, &yield)
            if n >= 0 {
                if yield { await Runtime.yieldSpent() }
                return n
            }
        }
        return try await reg.readSlow(into: &buffer)
    }

    /// Wait until a read would return at once, without reading: for input
    /// to arrive, or for the peer to close its side.
    public func readable() async throws(IOError) {
        _ = try await reg.waitReadable()
    }

    /// Read what has arrived into `buffer`'s spare capacity, without
    /// waiting: the bytes read, 0 at end of stream, or nil when nothing has
    /// arrived yet. Tokio's `try_read`: wait for input with `readable()`.
    public func tryRead(into buffer: inout IOBuffer) throws(IOError) -> Int? {
        try reg.tryRead(into: &buffer)
    }

    /// Wait for bytes and return them in storage lent from the runtime,
    /// holding no buffer while nothing arrives: an idle connection that
    /// waits here costs no read buffer. Empty at the end of the stream.
    /// Under the io_uring driver the kernel picks the buffer from the
    /// worker's pool as the bytes arrive; elsewhere they are read into a
    /// receive block once the socket has them. See `ReceivedBytes`.
    public func receive() async throws(IOError) -> ReceivedBytes {
        try await reg.receive()
    }

    /// Wait until the peer closes its side of the connection, or resets it,
    /// and return true; or return false as soon as input arrives instead,
    /// since a close behind that input can't be seen until it is read. For a
    /// server that wants to stop work a client no longer waits for -- an
    /// HTTP/1 request whose client hung up -- while it reads nothing.
    /// Cancellation and `Runtime.withIOTimeout` end the wait as they end a
    /// read.
    public func peerClosed() async throws(IOError) -> Bool {
        try await reg.waitReadable()
    }
}

/// The writing half of a split stream. Dropping it shuts down the sending
/// side (the peer reads end-of-stream); dropping both closes the socket.
public struct WriteHalf: ~Copyable, Sendable {
    @usableFromInline let reg: IORegistration

    init(reg: IORegistration) { self.reg = reg }

    deinit {
        try? reg.shutdownWrite()
        reg.close()
    }

    // The writes are inlinable so that one the socket takes at once (nearly
    // all of them) costs the caller no async call: see `sendNow`.

    /// Write all of `buffer`'s readable bytes.
    @inlinable
    public func write(_ buffer: borrowing IOBuffer) async throws(IOError) {
        try await write(buffer.withUnsafeBytes { $0 })
    }

    /// Write all of `bytes`. They must stay valid until this returns.
    @inlinable
    public func write(_ bytes: UnsafeRawBufferPointer) async throws(IOError) {
        var status: Int32 = 0
        let sent = reg.sendNow(bytes, &status)
        if status != 0 { try await reg.writeRest(bytes, sent: sent, status: status) }
    }
    /// Write all of `head`, then all of `body`, in one system call where the
    /// socket has room (a header and a payload, say).
    @inlinable
    public func write(_ head: borrowing IOBuffer, _ body: borrowing IOBuffer) async throws(IOError) {
        let a = head.withUnsafeBytes { $0 }, b = body.withUnsafeBytes { $0 }
        var status: Int32 = 0
        let sent = reg.sendNow(a, b, &status)
        if status != 0 { try await reg.writeRest(a, b, sent: sent, status: status) }
    }

    /// Write `first`, then `second`, in one vectored syscall where the socket has room.
    @inlinable
    public func write(_ first: UnsafeRawBufferPointer, _ second: UnsafeRawBufferPointer) async throws(IOError) {
        var status: Int32 = 0
        let sent = reg.sendNow(first, second, &status)
        if status != 0 { try await reg.writeRest(first, second, sent: sent, status: status) }
    }

    /// Write all of `parts` in order, gathered into as few system calls as
    /// possible. They must stay valid until this returns.
    @inlinable
    public func write(vectored parts: UnsafeBufferPointer<UnsafeRawBufferPointer>) async throws(IOError) {
        var status: Int32 = 0
        let sent = reg.sendNow(vectored: parts, &status)
        if status != 0 { try await reg.writeRest(vectored: parts, sent: sent, status: status) }
    }


    /// Send as much of `parts` as the socket takes now, without waiting:
    /// the bytes sent, which may be fewer than offered, or 0 if it is full.
    /// For code that must not suspend (a NIO channel's flush, say); send the
    /// rest with `write(vectored:)`. Always 0 on Network.framework.
    public func tryWrite(vectored parts: UnsafeBufferPointer<UnsafeRawBufferPointer>) throws(IOError) -> Int {
        try reg.trySend(parts: parts.count) { parts[$0] }
    }

    /// `TCPStream.sendFile(_:offset:count:)`, from the writing half.
    public func sendFile(_ file: Int32, offset: Int64 = 0, count: Int) async throws(IOError) -> Int {
        try await reg.sendFile(file, offset: offset, count: count)
    }

    /// Stop sending now rather than when the half is dropped.
    public func shutdownWrite() throws(IOError) { try reg.shutdownWrite() }
}
#endif
