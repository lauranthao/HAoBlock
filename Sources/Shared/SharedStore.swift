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
    /// 规则版本戳：App 改任何规则/设置都 bump，扩展定期检查，
    /// 变了就热重载，不用重启隧道。应用组被剥时扩展读不到，仍靠重启生效。
    public static let rulesVersionKey = "rulesVersion"

    public static func bumpRulesVersion() {
        defaults.set(Date().timeIntervalSince1970, forKey: rulesVersionKey)
    }

    public static var rulesVersion: Double {
        defaults.double(forKey: rulesVersionKey)
    }
    public static let defaultUpstreamDNS = "223.5.5.5"

    /// 上游 DNS：App 里可改，扩展启动时从共享区读。默认 223.5.5.5。
    public static func loadUpstreamDNS() -> String {
        let v = defaults.string(forKey: upstreamDNSKey)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return v.isEmpty ? defaultUpstreamDNS : v
    }

    public static func saveUpstreamDNS(_ value: String) {
        defaults.set(value.trimmingCharacters(in: .whitespacesAndNewlines), forKey: upstreamDNSKey)
        bumpRulesVersion()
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
            bumpRulesVersion()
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
        bumpRulesVersion()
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

// MARK: - build 4：分类开关 / 拦截日志 / 每日统计 / 设置 / 配置导入导出

extension SharedStore {
    public static let categoryStatesKey = "categoryStates"
    public static let blockLogKey = "blockLog"
    public static let dailyStatsKey = "dailyStats"
    public static let autoUpdateKey = "autoUpdateRules"
    public static let autoUpdateIntervalDaysKey = "autoUpdateIntervalDays"
    public static let onDemandModeKey = "onDemandMode"
    public static let onDemandSSIDsKey = "onDemandSSIDs"
    public static let responseModeKey = "blockResponseMode"

    /// 规则分类开关：key 是分类 id，缺省用分类自己的默认值。
    public static func loadCategoryStates() -> [String: Bool] {
        defaults.dictionary(forKey: categoryStatesKey) as? [String: Bool] ?? [:]
    }

    public static func saveCategoryStates(_ states: [String: Bool]) {
        defaults.set(states, forKey: categoryStatesKey)
        bumpRulesVersion()
    }

    /// 一条拦截日志：按域名聚合次数，最近一次时间。
    public struct BlockLogEntry: Codable, Identifiable {
        public var id: String { domain }
        public let domain: String
        public var count: Int
        public var lastAt: Date
        public init(domain: String, count: Int, lastAt: Date) {
            self.domain = domain
            self.count = count
            self.lastAt = lastAt
        }
    }

    public static func loadBlockLog() -> [BlockLogEntry] {
        guard let data = defaults.data(forKey: blockLogKey),
              let entries = try? JSONDecoder().decode([BlockLogEntry].self, from: data) else { return [] }
        return entries.sorted { $0.lastAt > $1.lastAt }
    }

    public static func saveBlockLog(_ entries: [BlockLogEntry]) {
        if let data = try? JSONEncoder().encode(Array(entries.prefix(200))) {
            defaults.set(data, forKey: blockLogKey)
        }
    }

    public static func clearBlockLog() {
        defaults.removeObject(forKey: blockLogKey)
    }

    /// 每日统计：key 是 yyyy-MM-dd，只留最近 14 天。
    public struct DailyStat: Codable, Identifiable {
        public var id: String { day }
        public let day: String
        public var blocked: Int
        public var total: Int
        public init(day: String, blocked: Int, total: Int) {
            self.day = day
            self.blocked = blocked
            self.total = total
        }
    }

    public static func dayKey(for date: Date = Date()) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd"
        return f.string(from: date)
    }

    public static func loadDailyStats() -> [DailyStat] {
        guard let data = defaults.data(forKey: dailyStatsKey),
              let stats = try? JSONDecoder().decode([DailyStat].self, from: data) else { return [] }
        return stats.sorted { $0.day < $1.day }
    }

    public static func saveDailyStats(_ stats: [DailyStat]) {
        if let data = try? JSONEncoder().encode(Array(stats.sorted { $0.day > $1.day }.prefix(14))) {
            defaults.set(data, forKey: dailyStatsKey)
        }
    }

    // MARK: 设置

    public static var autoUpdateEnabled: Bool {
        get { defaults.object(forKey: autoUpdateKey) as? Bool ?? true }
        set { defaults.set(newValue, forKey: autoUpdateKey) }
    }

    public static var autoUpdateIntervalDays: Int {
        get { max(1, defaults.object(forKey: autoUpdateIntervalDaysKey) as? Int ?? 7) }
        set { defaults.set(max(1, newValue), forKey: autoUpdateIntervalDaysKey) }
    }

    /// 按需开关模式：always / wifiOnly / cellularOnly / ssidOnly。
    public static var onDemandMode: String {
        get { defaults.string(forKey: onDemandModeKey) ?? "always" }
        set { defaults.set(newValue, forKey: onDemandModeKey) }
    }

    public static var onDemandSSIDs: [String] {
        get { defaults.stringArray(forKey: onDemandSSIDsKey) ?? [] }
        set { defaults.set(newValue, forKey: onDemandSSIDsKey) }
    }

    /// 拦截回应方式：nxdomain / zero（回 0.0.0.0 或 ::）。
    public static var responseMode: String {
        get { defaults.string(forKey: responseModeKey) ?? "nxdomain" }
        set { defaults.set(newValue, forKey: responseModeKey); bumpRulesVersion() }
    }

    public static let tunnelModeKey = "tunnelMode"

    /// 隧道模式：dns（只走 DNS 查询，默认）/ full（全流量进隧道，
    /// TCP 按 SNI/Host 过滤、UDP 转发）。切换要重启隧道才生效。
    public static var tunnelMode: String {
        get { defaults.string(forKey: tunnelModeKey) ?? "dns" }
        set { defaults.set(newValue, forKey: tunnelModeKey); bumpRulesVersion() }
    }

    // MARK: 配置导入导出

    public struct ExportedConfig: Codable {
        public var version: Int = 1
        public var customBlock: [String]
        public var customAllow: [String]
        public var categoryStates: [String: Bool]
        public var upstreamDNS: String
        public var autoUpdate: Bool
        public var autoUpdateIntervalDays: Int
        public var onDemandMode: String
        public var onDemandSSIDs: [String]
        public var responseMode: String
    }

    public static func exportConfig() -> ExportedConfig {
        let custom = loadCustomLists()
        return ExportedConfig(
            customBlock: custom.block.sorted(),
            customAllow: custom.allow.sorted(),
            categoryStates: loadCategoryStates(),
            upstreamDNS: loadUpstreamDNS(),
            autoUpdate: autoUpdateEnabled,
            autoUpdateIntervalDays: autoUpdateIntervalDays,
            onDemandMode: onDemandMode,
            onDemandSSIDs: onDemandSSIDs,
            responseMode: responseMode
        )
    }

    /// 导入配置：域名逐条校验，格式不对的丢弃并计数返回。
    @discardableResult
    public static func importConfig(_ config: ExportedConfig) -> Int {
        var dropped = 0
        func clean(_ list: [String]) -> Set<String> {
            var out = Set<String>()
            for raw in list {
                let d = RuleEngine.normalize(raw)
                if RuleEngine.isValidDomain(d) { out.insert(d) } else { dropped += 1 }
            }
            return out
        }
        saveCustomLists(block: clean(config.customBlock), allow: clean(config.customAllow))
        saveCategoryStates(config.categoryStates)
        saveUpstreamDNS(config.upstreamDNS)
        autoUpdateEnabled = config.autoUpdate
        autoUpdateIntervalDays = config.autoUpdateIntervalDays
        onDemandMode = config.onDemandMode
        onDemandSSIDs = config.onDemandSSIDs
        responseMode = config.responseMode
        return dropped
    }
}
