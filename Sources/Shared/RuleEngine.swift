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

    /// 生效的完整规则引擎：基础规则 + 分类开关 + 自定义黑白名单（白名单优先）。
    /// 分类关掉时把该类域名放进放行集，基础规则里有也真正放行；
    /// 分类打开时把该类域名并入拦截集，基础规则没有也拦。
    /// App 和扩展都走这个入口。
    public static func loadEffectiveRules(bundle: Bundle = .main) -> RuleEngine {
        var blocked = effectiveBaseRules(bundle: bundle)
        let custom = SharedStore.loadCustomLists()
        blocked.formUnion(custom.block)
        var allowed = custom.allow
        let states = SharedStore.loadCategoryStates()
        for category in RuleCategory.all {
            let on = states[category.id] ?? category.defaultOn
            if on {
                blocked.formUnion(category.domains)
            } else {
                allowed.formUnion(category.domains)
            }
        }
        // DoH 上游自己的域名绝不能拦，否则加密查询自己先断。
        allowed.formUnion(dohExemptDomains)
        return RuleEngine(blocked: blocked, allowed: allowed)
    }

    /// DoH 端点域名豁免名单（与设置里的 DoH 预设对应）。
    public static let dohExemptDomains: Set<String> = [
        "dns.alidns.com", "doh.pub", "cloudflare-dns.com", "dns.google",
    ]
}

/// 规则分类：每类一份人工整理的知名域名后缀，开关真生效（见上）。
public struct RuleCategory: Identifiable {
    public let id: String
    public let title: String
    public let detail: String
    public let defaultOn: Bool
    public let domains: Set<String>

    public static let all: [RuleCategory] = [
        RuleCategory(
            id: "adNetworks",
            title: "广告联盟",
            detail: "开屏、插屏、信息流广告的投放域名。关掉后这类广告会回来。",
            defaultOn: true,
            domains: [
                "doubleclick.net", "googlesyndication.com", "googleadservices.com",
                "adnxs.com", "amazon-adsystem.com", "taboola.com", "outbrain.com",
                "criteo.com", "moatads.com", "adsrvr.org", "pangle.io",
                // 穿山甲：基础规则多是精确主机名，新子域会漏，后缀整组拦。
                "pangolin-sdk-toutiao.com", "pangolin-sdk-toutiao1.com",
                "pangolin-sdk-toutiao2.com", "pangolin-sdk-toutiao3.com",
                "pangolin-sdk-toutiao4.com", "pangolin-sdk-toutiao5.com",
                "pangolin-sdk-toutiao-b.com", "pangolin-dsp-toutiao.com",
                "pglstatp-toutiao.com", "ad.toutiao.com", "csjbi.com",
                // 优量汇（广点通）：投放 + 素材域名。
                "gdt.qq.com", "e.qq.com", "ad.qq.com",
                "gdtimg.com", "ugdtimg.com", "pgdt.gtimg.cn",
                // 快手联盟：投放 + 素材域名（不拦 kuaishou.com 本体）。
                "e.kuaishou.com", "e.kuaishou.cn", "adkwai.com",
                "adukwai.com", "adbkwai.com", "kuaishouzt.com",
                "tanx.com", "alimama.com", "union.baidu.com",
                "cpro.baidu.com", "pos.baidu.com", "mobads.baidu.com",
                "afd.baidu.com", "ads.yahoo.com",
                "advertising.com", "smartadserver.com", "openx.net",
                "pubmatic.com", "rubiconproject.com", "casalemedia.com",
            ]
        ),
        RuleCategory(
            id: "neteaseMusicAds",
            title: "网易云广告",
            detail: "网易云音乐自有广告素材域名，并拦它的 HTTPDNS 域名，逼它回系统 DNS 解析（广告素材才拦得住）。开屏配置走音乐接口同域名下发、素材可能已缓存，清网易云缓存后才见效。关掉后恢复 HTTPDNS。",
            defaultOn: true,
            domains: [
                // 自有广告素材（图片/视频）。
                "admusicpic.music.126.net", "iadmusicmat.music.126.net",
                "iadmusicmatvideo.music.126.net", "ads.music.126.net",
                "iadmat.nosdn.127.net", "iadmatvideo.nosdn.127.net",
                "iadmatapk.nosdn.127.net", "yt-adp.nosdn.127.net",
                "yt-adp.ws.126.net", "pg-ad-b1.nosdn.127.net",
                "pg-ad-b1.ws.126.net", "pg-ad-b2.ws.126.net",
                "ad.bn.netease.com", "iad.g.163.com", "adgeo.163.com",
                // HTTPDNS：走它解析就绕开系统 DNS，广告域名拦不到。
                // 拦掉后应用应回落系统 DNS；若它用写死 IP 直连 HTTPDNS，
                // DNS 隧道仍够不到（见 README）。
                "httpdns.n.netease.com", "httpdns.music.163.com",
                "httpdns-sdk.n.netease.com",
            ]
        ),
        RuleCategory(
            id: "tracking",
            title: "追踪统计",
            detail: "行为统计与埋点域名。关掉后应用能正常上报统计。",
            defaultOn: true,
            domains: [
                "umeng.com", "umtrack.com", "sensorsdata.cn", "growingio.com",
                "talkingdata.com", "mixpanel.com", "amplitude.com", "segment.io",
                "hotjar.com", "fullstory.com", "chartbeat.com", "quantserve.com",
                "scorecardresearch.com", "google-analytics.com",
                "analytics.google.com", "bugly.qq.com", "crashlytics.com",
                "app-measurement.com", "firebase-settings.crashlytics.com",
            ]
        ),
        RuleCategory(
            id: "push",
            title: "推送服务",
            detail: "第三方推送通道。打开拦截后，靠这些通道的应用可能收不到推送，默认关。",
            defaultOn: false,
            domains: [
                "igexin.com", "getui.com", "jpush.cn", "jiguang.cn",
                "umengpush.com", "push.baidu.com", "xmpush.xiaomi.com",
            ]
        ),
    ]
}
