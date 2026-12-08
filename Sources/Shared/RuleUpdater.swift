import Foundation

/// App 内一键更新规则：下载两源、合并去重、安全过滤后写进 App Group
/// 共享容器（扩展下次启动时读到）。任一源失败或结果过少都保留旧规则，
/// 绝不拿半份规则覆盖。App Group 不可用时只存 App 本地，界面会如实说明
/// 扩展仍用内置规则。
enum RuleUpdater {
    /// 国内 raw.githubusercontent.com 常打不开，主站走 jsDelivr，
    /// 失败再回退 raw.githubusercontent.com。
    static let antiADPrimaryURL = URL(string: "https://cdn.jsdelivr.net/gh/privacy-protection-tools/anti-AD@master/anti-ad-domains.txt")!
    static let stevenBlackPrimaryURL = URL(string: "https://cdn.jsdelivr.net/gh/StevenBlack/hosts@master/hosts")!
    static let antiADFallbackURL = URL(string: "https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/master/anti-ad-domains.txt")!
    static let stevenBlackFallbackURL = URL(string: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts")!
    /// 合并结果少于这个数就拒绝覆盖：anti-AD 单源就有 10 万量级，
    /// 过少说明下载到的不是完整列表。
    static let minimumRuleCount = 50_000

    struct SourceResult {
        let domains: Set<String>
        /// anti-AD 是 #VER= 版本，StevenBlack 是 # Date: 日期。
        let version: String
    }

    struct UpdateResult {
        let count: Int
        let antiADVersion: String
        let stevenBlackDate: String
        let updatedAt: Date
        /// true 表示 App Group 不可用，文件只存在 App 本地，扩展仍用内置规则。
        let storedLocalOnly: Bool
    }

    enum UpdateError: LocalizedError {
        case sourceFailed(source: String, underlying: Error?)
        case tooFewRules(count: Int)
        case saveFailed

        var errorDescription: String? {
            switch self {
            case .sourceFailed(let source, let underlying):
                return "下载 \(source) 失败，已保留旧规则" + (underlying.map { "：\($0.localizedDescription)" } ?? "")
            case .tooFewRules(let count):
                return "下载到的规则只有 \(count) 条，少于 \(minimumRuleCount) 条，已保留旧规则"
            case .saveFailed:
                return "保存规则失败，已保留旧规则"
            }
        }
    }

    static func update() async -> Result<UpdateResult, UpdateError> {
        let anti: SourceResult
        do {
            anti = try await fetchAntiAD()
        } catch {
            return .failure(.sourceFailed(source: "anti-AD", underlying: error))
        }
        let sb: SourceResult
        do {
            sb = try await fetchStevenBlack()
        } catch {
            return .failure(.sourceFailed(source: "StevenBlack/hosts", underlying: error))
        }
        let merged = anti.domains.union(sb.domains)
        guard merged.count >= minimumRuleCount else {
            return .failure(.tooFewRules(count: merged.count))
        }
        let storedLocalOnly = !SharedStore.appGroupAvailable
        let metadata = SharedStore.UpdatedRulesMetadata(
            count: merged.count,
            updatedAt: Date(),
            antiADVersion: anti.version,
            stevenBlackDate: sb.version,
            storedLocalOnly: storedLocalOnly
        )
        guard SharedStore.saveUpdatedRules(domains: merged, metadata: metadata) else {
            return .failure(.saveFailed)
        }
        return .success(UpdateResult(
            count: merged.count,
            antiADVersion: anti.version,
            stevenBlackDate: sb.version,
            updatedAt: metadata.updatedAt,
            storedLocalOnly: storedLocalOnly
        ))
    }

    // MARK: - 下载（主站失败自动走镜像）

    private static func fetchText(primary: URL, mirror: URL) async throws -> String {
        do {
            return try await fetchText(primary)
        } catch {
            return try await fetchText(mirror)
        }
    }

    private static func fetchText(_ url: URL) async throws -> String {
        var request = URLRequest(url: url, timeoutInterval: 120)
        request.setValue("HAoBlock-update/1.0", forHTTPHeaderField: "User-Agent")
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw URLError(.badServerResponse)
        }
        guard let text = String(data: data, encoding: .utf8) else {
            throw URLError(.cannotDecodeContentData)
        }
        return text
    }

    private static func fetchAntiAD() async throws -> SourceResult {
        parseAntiAD(try await fetchText(primary: antiADPrimaryURL, mirror: antiADFallbackURL))
    }

    private static func fetchStevenBlack() async throws -> SourceResult {
        parseStevenBlack(try await fetchText(primary: stevenBlackPrimaryURL, mirror: stevenBlackFallbackURL))
    }

    // MARK: - 解析（与 tools/update_blocklist.py 完全一致）

    /// anti-AD：每行一个域名；`#VER=` 行记版本。
    static func parseAntiAD(_ text: String) -> SourceResult {
        var domains = Set<String>()
        var version = ""
        for raw in text.components(separatedBy: .newlines) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("#VER=") { version = String(line.dropFirst(5)) }
            if line.isEmpty || line.hasPrefix("#") { continue }
            let d = norm(line)
            guard RuleEngine.isValidDomain(d), !RuleEngine.isExcludedBySafety(d) else { continue }
            domains.insert(d)
        }
        return SourceResult(domains: domains, version: version)
    }

    /// StevenBlack/hosts：只取 `0.0.0.0 域名` / `127.0.0.1 域名` 行；
    /// `# Date:` 行记日期。
    static func parseStevenBlack(_ text: String) -> SourceResult {
        var domains = Set<String>()
        var date = ""
        for raw in text.components(separatedBy: .newlines) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("# Date:") {
                date = String(line.dropFirst(8)).trimmingCharacters(in: .whitespaces)
            }
            if line.isEmpty || line.hasPrefix("#") { continue }
            let parts = line.split(whereSeparator: { $0.isWhitespace })
            guard parts.count >= 2 else { continue }
            let ip = String(parts[0])
            if ip.hasPrefix("::") || ip.hasPrefix("fe80") { continue }
            guard ip == "0.0.0.0" || ip == "127.0.0.1" else { continue }
            let d = norm(String(parts[1]))
            guard RuleEngine.isValidDomain(d), !RuleEngine.isExcludedBySafety(d) else { continue }
            domains.insert(d)
        }
        return SourceResult(domains: domains, version: date)
    }

    /// 与 update_blocklist.py 的 norm() 一致：去空白、小写、去 `*.` 前缀、去末尾的点。
    static func norm(_ raw: String) -> String {
        var d = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if d.hasPrefix("*.") { d = String(d.dropFirst(2)) }
        while d.hasSuffix(".") { d.removeLast() }
        return d
    }
}
