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

    /// 解析规则文件：每行一个域名；# 开头是注释；空行跳过；
    /// 没有点的单标签跳过（顶级域进规则会误拦整片域名）。
    public static func parseRuleFile(_ text: String) -> Set<String> {
        var out = Set<String>()
        for raw in text.components(separatedBy: .newlines) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            let domain = normalize(line)
            guard domain.contains("."), !domain.hasPrefix(".") else { continue }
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
}
