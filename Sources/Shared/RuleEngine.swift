import Foundation

/// 域名拦截规则引擎：纯逻辑，不依赖系统服务，可单元测试。
public struct RuleEngine {
    public var blocked: Set<String>
    public var allowed: Set<String>

    public init(blocked: Set<String> = [], allowed: Set<String> = []) {
        self.blocked = blocked
        self.allowed = allowed
    }

    public enum Decision {
        case allow
        case block
    }

    public func decision(for host: String) -> Decision {
        isBlocked(host) ? .block : .allow
    }

    /// 后缀匹配：拦 example.com 就拦掉 a.example.com。
    /// 白名单优先：命中白名单（本身或任一父域）就放行。
    public func isBlocked(_ host: String) -> Bool {
        let name = Self.normalize(host)
        guard !name.isEmpty else { return false }
        if matches(name, in: allowed) { return false }
        return matches(name, in: blocked)
    }

    private func matches(_ name: String, in set: Set<String>) -> Bool {
        var rest = Substring(name)
        while true {
            if set.contains(String(rest)) { return true }
            guard let dot = rest.firstIndex(of: ".") else { return false }
            rest = rest[rest.index(after: dot)...]
        }
    }

    /// 归一化：去空白、小写、去末尾的点。
    public static func normalize(_ host: String) -> String {
        var s = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while s.hasSuffix(".") { s.removeLast() }
        return s
    }

    /// 安全排除：这些域名及子域绝不能进拦截规则（拦了会坏设备本身）。
    /// tools/update_blocklist.py 里有一份离线镜像，保持一致。
    public static let safetyExcludeSuffixes: [String] = [
        "apple.com", "icloud.com", "mzstatic.com", "aaplimg.com",
        "cdn-apple.com", "apple-dns.net", "apple.com.cn",
    ]
    public static let safetyExactExclusions: Set<String> = [
        "localhost", "localhost.localdomain", "broadcasthost",
    ]

    /// 安全排除判断：命中精确名单、纯数字点分（IP 地址）、或任一
    /// 安全后缀本身及子域，都算排除。
    public static func isExcludedBySafety(_ domain: String) -> Bool {
        let d = normalize(domain)
        guard !d.isEmpty else { return false }
        if safetyExactExclusions.contains(d) { return true }
        let labels = d.split(separator: ".")
        if !labels.isEmpty, labels.allSatisfy({ !$0.isEmpty && $0.allSatisfy({ $0.isNumber }) }) {
            return true
        }
        return safetyExcludeSuffixes.contains { d == $0 || d.hasSuffix("." + $0) }
    }

    /// 域名格式校验，与 tools/update_blocklist.py 的 DOMAIN_RE 等价：
    /// 至少两个标签，每标签 1-63 个字符，只能是小写字母、数字、连字符，
    /// 标签首尾不能是连字符。不用正则，手写判断在各平台表现一致。
    public static func isValidDomain(_ domain: String) -> Bool {
        let d = normalize(domain)
        let labels = d.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return false }
        for label in labels {
            guard label.count >= 1, label.count <= 63 else { return false }
            guard label.first != "-", label.last != "-" else { return false }
            guard label.unicodeScalars.allSatisfy({
                ($0.value >= 97 && $0.value <= 122) // a-z
                    || ($0.value >= 48 && $0.value <= 57) // 0-9
                    || $0.value == 45 // -
            }) else { return false }
        }
        return true
    }

    /// 解析规则文件：每行一个域名；# 开头是注释；空行跳过；
    /// 格式不对、命中安全排除的都跳过。
    /// （内置文件与一键更新的文件都走这里再过滤一次，防止手改的文件坏事。）
    public static func parseRuleFile(_ text: String) -> Set<String> {
        var out = Set<String>()
        for raw in text.components(separatedBy: .newlines) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            var domain = normalize(line)
            if domain.hasPrefix("*.") { domain = String(domain.dropFirst(2)) }
            guard isValidDomain(domain), !isExcludedBySafety(domain) else { continue }
            out.insert(domain)
        }
        return out
    }

    /// 从 Bundle 里读内置规则文件。App 和扩展各自的 Bundle 里都有一份。
    /// 文件运行时不变，解析一次后缓存，省得主页每两秒刷新统计时重解析。
    private static var cachedBundledRules: Set<String>?
    private static let bundledRulesLock = NSLock()

    public static func loadBundledRules(bundle: Bundle = .main) -> Set<String> {
        bundledRulesLock.lock()
        defer { bundledRulesLock.unlock() }
        if let cached = cachedBundledRules { return cached }
        guard let url = bundle.url(forResource: "blocklist", withExtension: "txt"),
              let text = try? String(contentsOf: url, encoding: .utf8) else { return [] }
        let rules = parseRuleFile(text)
        cachedBundledRules = rules
        return rules
    }

    /// 读一键更新的规则文件（App Group 共享容器里，没有就返回 nil）。
    /// 按文件修改时间缓存：文件没变就不重解析。
    private static var cachedUpdatedRules: Set<String>?
    private static var cachedUpdatedRulesMtime: Date?
    private static let updatedRulesLock = NSLock()

    public static func loadUpdatedRules() -> Set<String>? {
        guard let url = SharedStore.updatedBlocklistURL() else { return nil }
        let mtime = (try? FileManager.default.attributesOfItem(atPath: url.path)[.modificationDate] as? Date) ?? nil
        updatedRulesLock.lock()
        defer { updatedRulesLock.unlock() }
        if let cached = cachedUpdatedRules, cachedUpdatedRulesMtime == mtime { return cached }
        guard let text = try? String(contentsOf: url, encoding: .utf8) else {
            cachedUpdatedRules = nil
            cachedUpdatedRulesMtime = nil
            return nil
        }
        let rules = parseRuleFile(text)
        cachedUpdatedRules = rules
        cachedUpdatedRulesMtime = mtime
        return rules
    }

    /// 生效的基础规则：App Group 里有更新文件就用它，没有就用内置文件。
    /// App 和扩展都走这个入口，不许两边各写一套。
    public static func effectiveBaseRules(bundle: Bundle = .main) -> Set<String> {
        if let updated = loadUpdatedRules() { return updated }
        return loadBundledRules(bundle: bundle)
    }

    /// 生效的完整规则引擎：基础规则 + 自定义黑白名单（白名单优先）。
    /// App 和扩展都走这个入口。
    public static func loadEffectiveRules(bundle: Bundle = .main) -> RuleEngine {
        let base = effectiveBaseRules(bundle: bundle)
        let custom = SharedStore.loadCustomLists()
        return RuleEngine(blocked: base.union(custom.block), allowed: custom.allow)
    }
}
