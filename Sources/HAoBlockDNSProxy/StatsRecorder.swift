import Foundation

/// 拦截统计：扩展内内存计数，节流写入共享区。
/// DNS 路径上每查询写一次共享区太贵，所以攒够 50 次或 5 秒才写一次，
/// 扩展停掉时再写一次收尾。
final class StatsRecorder {
    private let lock = NSLock()
    private var blockedDelta = 0
    private var totalDelta = 0
    private var lastBlockedName: String?
    private var lastBlockedAt: Date?
    private var lastFlush = Date.distantPast
    private let flushInterval: TimeInterval = 5
    private let flushThreshold = 50

    func recordQuery() {
        lock.lock()
        totalDelta += 1
        lock.unlock()
        maybeFlush()
    }

    func recordBlocked(name: String) {
        lock.lock()
        blockedDelta += 1
        lastBlockedName = name
        lastBlockedAt = Date()
        let shouldFlush = blockedDelta >= flushThreshold
        lock.unlock()
        if shouldFlush {
            flush()
        } else {
            maybeFlush()
        }
    }

    func flush() {
        lock.lock()
        let blocked = blockedDelta
        let total = totalDelta
        let name = lastBlockedName
        let at = lastBlockedAt
        blockedDelta = 0
        totalDelta = 0
        lastFlush = Date()
        lock.unlock()
        guard blocked > 0 || total > 0 else { return }
        let d = SharedStore.defaults
        d.set(d.integer(forKey: SharedStore.statsBlockedKey) + blocked, forKey: SharedStore.statsBlockedKey)
        d.set(d.integer(forKey: SharedStore.statsTotalKey) + total, forKey: SharedStore.statsTotalKey)
        if let name, let at {
            d.set(name, forKey: SharedStore.statsLastBlockedKey)
            d.set(at, forKey: SharedStore.statsLastBlockedAtKey)
        }
    }

    private func maybeFlush() {
        lock.lock()
        let due = Date().timeIntervalSince(lastFlush) >= flushInterval
        lock.unlock()
        if due { flush() }
    }
}
