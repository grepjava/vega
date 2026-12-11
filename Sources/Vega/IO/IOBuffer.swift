/// A byte buffer with one owner: no reference counting, no copy-on-write.
/// Bytes `0..<count` are readable; reads append after them. The capacity is
/// fixed unless you call `reserveCapacity(_:)`. An empty buffer can give its
/// storage back while it waits (`releaseStorage()`), and take some again
/// with `reserveCapacity(_:)`.
///
/// ```swift
/// var buf = IOBuffer(capacity: 4096)
/// while try await stream.read(into: &buf) > 0 {
///     try await stream.write(buf)
///     buf.clear()
/// }
/// ```
public struct IOBuffer: ~Copyable, @unchecked Sendable {
    @usableFromInline private(set) var base: UnsafeMutableRawPointer
    public private(set) var capacity: Int
    /// `count`'s storage: set only here and by Vega's own reads, never past
    /// `capacity`.
    @usableFromInline package var readable: Int
    /// Readable bytes, at the start of the buffer. Fill the spare capacity
    /// by hand through `withUnsafeSpareCapacity`.
    @inlinable public var count: Int { readable }

    public init(capacity: Int) {
        precondition(capacity > 0, "IOBuffer capacity must be positive")
        base = Self.allocateStorage(capacity)
        self.capacity = capacity
        readable = 0
    }

    deinit { Self.freeStorage(base, capacity: capacity) }

    /// Make room for at least `capacity` bytes in all, keeping the readable
    /// ones. Moves the storage, so pointers into it from before are invalid.
    public mutating func reserveCapacity(_ capacity: Int) {
        guard capacity > self.capacity else { return }
        let bigger = Self.allocateStorage(capacity)
        if count > 0 { bigger.copyMemory(from: base, byteCount: count) }
        Self.freeStorage(base, capacity: self.capacity)
        base = bigger
        self.capacity = capacity
    }

    /// Give the storage back while the buffer is empty, so it holds no
    /// memory while it waits: a connection between requests, say. The
    /// capacity is then 0; `reserveCapacity(_:)` takes storage again.
    /// Storage of `ReceiveBlocks.size` (16 KiB) goes back to the worker's
    /// receive blocks, for the next buffer of that size to take.
    public mutating func releaseStorage() {
        precondition(count == 0, "releaseStorage on a buffer with readable bytes")
        guard capacity > 0 else { return }
        Self.freeStorage(base, capacity: capacity)
        base = Self.noStorage
        capacity = 0
    }

    /// The storage, readable bytes and all, for `ReceivedBytes` to own.
    consuming func takeStorage() -> (UnsafeMutableRawPointer, capacity: Int, count: Int) {
        let taken = (base, capacity: capacity, count: count)
        discard self
        return taken
    }

    /// Where a buffer with no storage points: never written, never freed.
    nonisolated(unsafe) static let noStorage = UnsafeMutableRawPointer.allocate(byteCount: 16, alignment: 16)

    /// Storage of `capacity` bytes: a receive block at that size.
    static func allocateStorage(_ capacity: Int) -> UnsafeMutableRawPointer {
        capacity == ReceiveBlocks.size ? ReceiveBlocks.take() : .allocate(byteCount: capacity, alignment: 16)
    }

    /// Give back storage from `allocateStorage`.
    static func freeStorage(_ storage: UnsafeMutableRawPointer, capacity: Int) {
        if capacity == ReceiveBlocks.size {
            ReceiveBlocks.give(storage)
        } else if capacity > 0 {
            storage.deallocate()
        }
    }

    /// Where the spare capacity starts, for I/O that fills it across a
    /// suspension (the caller holds the buffer `inout` meanwhile).
    package var spareBytes: UnsafeMutableRawPointer { base + count }

    /// Room left after the readable bytes.
    @inlinable public var spareCapacity: Int { capacity - count }

    @inlinable public var isEmpty: Bool { count == 0 }

    /// Forget the readable bytes.
    @inlinable public mutating func clear() { readable = 0 }

    /// Append `bytes`, growing the buffer if they don't fit.
    public mutating func append(_ bytes: UnsafeRawBufferPointer) {
        if bytes.count > spareCapacity { reserveCapacity(Swift.max(capacity * 2, count + bytes.count)) }
        appendWithinCapacity(bytes)
    }

    /// Append `string`'s UTF-8, growing the buffer if it doesn't fit.
    public mutating func append(_ string: String) {
        var s = string
        s.withUTF8 { append(UnsafeRawBufferPointer($0)) }
    }

    /// Append as much of `bytes` as fits in the spare capacity, without
    /// growing. Returns how many fitted.
    @discardableResult
    public mutating func appendWithinCapacity(_ bytes: UnsafeRawBufferPointer) -> Int {
        let n = min(bytes.count, spareCapacity)
        if n > 0 { (base + count).copyMemory(from: bytes.baseAddress!, byteCount: n) }
        readable += n
        return n
    }

    /// Drop the first `n` readable bytes, moving the rest to the front.
    public mutating func consume(_ n: Int) {
        precondition(n >= 0 && n <= count, "consume past the readable bytes")
        if n < count { base.copyMemory(from: base + n, byteCount: count - n) }
        readable -= n
    }

    /// Drop the last `n` readable bytes.
    public mutating func removeLast(_ n: Int) {
        precondition(n >= 0 && n <= count, "removeLast past the readable bytes")
        readable -= n
    }

    /// Drop `n` readable bytes starting at `offset`, shifting trailing bytes down.
    public mutating func removeSubrange(from offset: Int, count n: Int) {
        precondition(offset >= 0 && n >= 0 && offset + n <= count, "removeSubrange out of bounds")
        guard n > 0 else { return }
        let trailing = count - offset - n
        if trailing > 0 {
            (base + offset).copyMemory(from: base + offset + n, byteCount: trailing)
        }
        readable -= n
    }

    /// The readable bytes.
    @inlinable
    public func withUnsafeBytes<R, E: Error>(_ body: (UnsafeRawBufferPointer) throws(E) -> R) throws(E) -> R {
        try body(UnsafeRawBufferPointer(start: base, count: count))
    }

    /// The spare capacity, to fill by hand; return how many bytes were written.
    @inlinable
    public mutating func withUnsafeSpareCapacity<E: Error>(
        _ body: (UnsafeMutableRawBufferPointer) throws(E) -> Int
    ) throws(E) {
        let n = try body(UnsafeMutableRawBufferPointer(start: base + count, count: spareCapacity))
        precondition(n >= 0 && n <= spareCapacity, "wrote past the spare capacity")
        readable += n
    }

    /// The readable bytes as a string (UTF-8, repaired).
    public var string: String {
        withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
    }
}
