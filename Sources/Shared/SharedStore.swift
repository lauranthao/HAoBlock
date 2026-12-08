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

    public static let updatedBlocklistFileName = "updated-blocklist.txt"
    public static let updatedBlocklistMetadataFileName = "updated-blocklist.json"

    /// 一键更新的规则元数据：条数、更新时间、两源版本/日期。
    public struct UpdatedRulesMetadata: Codable {
        public let count: Int
        public let updatedAt: Date
        public let antiADVersion: String
        public let stevenBlackDate: String
        public let storedLocalOnly: Bool

        public init(count: Int, updatedAt: Date, antiADVersion: String, stevenBlackDate: String, storedLocalOnly: Bool) {
            self.count = count
            self.updatedAt = updatedAt
            self.antiADVersion = antiADVersion
            self.stevenBlackDate = stevenBlackDate
            self.storedLocalOnly = storedLocalOnly
        }
    }

    /// App Group 容器是否可用。自签把 App Group 权限剥掉时会返回 nil，
    /// 这时更新文件只能存 App 本地，扩展读不到、仍用内置规则。
    public static var appGroupAvailable: Bool {
        appGroupContainerURL != nil
    }

    public static var appGroupContainerURL: URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: groupID)
    }

    /// 一键更新的规则文件位置：App Group 可用时放共享容器（扩展能读到），
    /// 不可用时只放 App 本地 Documents（扩展读不到）。
    public static func updatedBlocklistURL() -> URL? {
        if let container = appGroupContainerURL {
            return container.appendingPathComponent(updatedBlocklistFileName)
        }
        return FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first?
            .appendingPathComponent(updatedBlocklistFileName)
    }

    private static func updatedBlocklistMetadataURL() -> URL? {
        updatedBlocklistURL()?.deletingLastPathComponent()
            .appendingPathComponent(updatedBlocklistMetadataFileName)
    }

    public static func loadUpdatedMetadata() -> UpdatedRulesMetadata? {
        guard let url = updatedBlocklistMetadataURL(),
              let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(UpdatedRulesMetadata.self, from: data)
    }

    /// 保存一键更新的规则与元数据（原子写）。失败返回 false，调用方保留旧规则。
    @discardableResult
    public static func saveUpdatedRules(domains: Set<String>, metadata: UpdatedRulesMetadata) -> Bool {
        guard let url = updatedBlocklistURL(),
              let metaURL = updatedBlocklistMetadataURL() else { return false }
        let text = domains.sorted().joined(separator: "\n") + "\n"
        guard let data = text.data(using: .utf8) else { return false }
        do {
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try data.write(to: url, options: .atomic)
            try JSONEncoder().encode(metadata).write(to: metaURL, options: .atomic)
            return true
        } catch {
            return false
        }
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
