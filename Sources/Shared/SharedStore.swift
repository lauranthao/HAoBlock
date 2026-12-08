import Foundation

/// App 与扩展之间共享的状态：自定义规则 + 拦截统计。
/// 共享区是 App Group；如果共享区不可用（比如权限没配好），就退到标准区，
/// 保证 App 本身不崩、规则编辑照常工作。
public enum SharedStore {
    public static let groupID = "group.com.haostudio.haoblock"
    public static let customBlockKey = "customBlocklist"
    public static let customAllowKey = "customAllowlist"
    public static let statsBlockedKey = "statsBlockedTotal"
    public static let statsTotalKey = "statsTotalQueries"
    public static let statsLastBlockedKey = "statsLastBlockedDomain"
    public static let statsLastBlockedAtKey = "statsLastBlockedAt"
    public static let upstreamDNSKey = "upstreamDNS"
    public static let defaultUpstreamDNS = "223.5.5.5"

    /// 上游 DNS：App 里可改，扩展启动时从共享区读。默认 223.5.5.5。
    public static func loadUpstreamDNS() -> String {
        let v = defaults.string(forKey: upstreamDNSKey)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return v.isEmpty ? defaultUpstreamDNS : v
    }

    public static func saveUpstreamDNS(_ value: String) {
        defaults.set(value.trimmingCharacters(in: .whitespacesAndNewlines), forKey: upstreamDNSKey)
    }

    public static var defaults: UserDefaults {
        UserDefaults(suiteName: groupID) ?? .standard
    }

    public static func loadCustomLists() -> (block: Set<String>, allow: Set<String>) {
        let d = defaults
        let block = Set((d.stringArray(forKey: customBlockKey) ?? []).map(RuleEngine.normalize).filter { !$0.isEmpty })
        let allow = Set((d.stringArray(forKey: customAllowKey) ?? []).map(RuleEngine.normalize).filter { !$0.isEmpty })
        return (block, allow)
    }

    public static func saveCustomLists(block: Set<String>, allow: Set<String>) {
        let d = defaults
        d.set(Array(block).sorted(), forKey: customBlockKey)
        d.set(Array(allow).sorted(), forKey: customAllowKey)
    }

    public static func loadStats() -> (blocked: Int, total: Int, lastBlocked: String?, lastBlockedAt: Date?) {
        let d = defaults
        return (
            d.integer(forKey: statsBlockedKey),
            d.integer(forKey: statsTotalKey),
            d.string(forKey: statsLastBlockedKey),
            d.object(forKey: statsLastBlockedAtKey) as? Date
        )
    }
}
