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
    /// 本轮攒下的拦截域名计数，flush 时并进共享区日志。
    private var pendingLog: [String: Int] = [:]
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
        pendingLog[name, default: 0] += 1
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
        let logDelta = pendingLog
        pendingLog = [:]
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
        // 每日统计：今天这一桶累加，只留最近 14 天。
        var daily = SharedStore.loadDailyStats()
        let today = SharedStore.dayKey()
        if let index = daily.firstIndex(where: { $0.day == today }) {
            daily[index].blocked += blocked
            daily[index].total += total
        } else {
            daily.append(SharedStore.DailyStat(day: today, blocked: blocked, total: total))
        }
        SharedStore.saveDailyStats(daily)
        // 拦截日志：按域名聚合，最多留 200 个域名。
        if !logDelta.isEmpty {
            var entries = SharedStore.loadBlockLog()
            let now = Date()
            for (domain, count) in logDelta {
                if let index = entries.firstIndex(where: { $0.domain == domain }) {
                    entries[index].count += count
                    entries[index].lastAt = now
                } else {
                    entries.append(SharedStore.BlockLogEntry(domain: domain, count: count, lastAt: now))
                }
            }
            SharedStore.saveBlockLog(entries.sorted { $0.lastAt > $1.lastAt })
        }
    }

    private func maybeFlush() {
        lock.lock()
        let due = Date().timeIntervalSince(lastFlush) >= flushInterval
        lock.unlock()
        if due { flush() }
    }
}
