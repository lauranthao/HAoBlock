import XCTest
@testable import HAoBlock

final class RuleEngineTests: XCTestCase {
    func testExactMatchBlocked() {
        let engine = RuleEngine(blocked: ["ads.example.com"])
        XCTAssertTrue(engine.isBlocked("ads.example.com"))
    }

    func testSubdomainOfBlockedIsBlocked() {
        // 拦 example.com 就拦掉 a.example.com。
        let engine = RuleEngine(blocked: ["example.com"])
        XCTAssertTrue(engine.isBlocked("a.example.com"))
        XCTAssertTrue(engine.isBlocked("a.b.example.com"))
    }

    func testUnrelatedNotBlocked() {
        let engine = RuleEngine(blocked: ["example.com"])
        XCTAssertFalse(engine.isBlocked("example.org"))
        XCTAssertFalse(engine.isBlocked("notexample.com"))
        XCTAssertFalse(engine.isBlocked("example.com.evil.com"))
    }

    func testAllowlistWinsOverBlocklist() {
        let engine = RuleEngine(blocked: ["example.com"], allowed: ["example.com"])
        XCTAssertFalse(engine.isBlocked("example.com"))
        XCTAssertFalse(engine.isBlocked("a.example.com"))
    }

    func testAllowlistParentWinsOverBlockedSubdomain() {
        let engine = RuleEngine(blocked: ["a.example.com"], allowed: ["example.com"])
        XCTAssertFalse(engine.isBlocked("a.example.com"))
    }

    func testNormalize() {
        XCTAssertEqual(RuleEngine.normalize("  ADS.Example.COM. "), "ads.example.com")
        XCTAssertEqual(RuleEngine.normalize("example.com."), "example.com")
    }

    func testEmptyHostNotBlocked() {
        let engine = RuleEngine(blocked: ["example.com"])
        XCTAssertFalse(engine.isBlocked(""))
        XCTAssertFalse(engine.isBlocked("   "))
    }

    func testParseRuleFile() {
        let text = """
        # 注释
        ads.example.com

        TRACKER.EXAMPLE.ORG
        com
        .leading.example.com
        ads.example.com
        """
        let rules = RuleEngine.parseRuleFile(text)
        XCTAssertEqual(rules, ["ads.example.com", "tracker.example.org"])
    }

    func testBundledRulesLoad() {
        // 内置规则随应用打包，必须能读出来，而且量级要够。
        let rules = RuleEngine.loadBundledRules()
        XCTAssertGreaterThan(rules.count, 50_000)
        XCTAssertTrue(rules.contains("doubleclick.net"))
        // 安全排除：苹果系统域名绝不能进规则。
        XCTAssertFalse(rules.contains("apple.com"))
        XCTAssertFalse(rules.contains("www.apple.com"))
    }

    func testIsValidDomainMatchesPythonDomainRE() {
        XCTAssertTrue(RuleEngine.isValidDomain("ads.example.com"))
        XCTAssertTrue(RuleEngine.isValidDomain("a-b.example-1.com"))
        XCTAssertTrue(RuleEngine.isValidDomain("0.example.com"))
        XCTAssertFalse(RuleEngine.isValidDomain("example"))
        XCTAssertFalse(RuleEngine.isValidDomain("bad-.example.com"))
        XCTAssertFalse(RuleEngine.isValidDomain("-bad.example.com"))
        XCTAssertFalse(RuleEngine.isValidDomain("a..b.com"))
        XCTAssertFalse(RuleEngine.isValidDomain(".example.com"))
        XCTAssertFalse(RuleEngine.isValidDomain("bad_char.example.com"))
        XCTAssertFalse(RuleEngine.isValidDomain(String(repeating: "a", count: 64) + ".example.com"))
    }

    func testSafetyExclusions() {
        // 苹果系统后缀本身及子域都排除，普通域名不排除。
        XCTAssertTrue(RuleEngine.isExcludedBySafety("apple.com"))
        XCTAssertTrue(RuleEngine.isExcludedBySafety("www.apple.com"))
        XCTAssertTrue(RuleEngine.isExcludedBySafety("a.b.icloud.com"))
        XCTAssertTrue(RuleEngine.isExcludedBySafety("mzstatic.com"))
        XCTAssertTrue(RuleEngine.isExcludedBySafety("apple.com.cn"))
        XCTAssertTrue(RuleEngine.isExcludedBySafety("localhost"))
        XCTAssertTrue(RuleEngine.isExcludedBySafety("localhost.localdomain"))
        XCTAssertTrue(RuleEngine.isExcludedBySafety("1.2.3.4"))
        XCTAssertFalse(RuleEngine.isExcludedBySafety("example.com"))
        XCTAssertFalse(RuleEngine.isExcludedBySafety("notapple.com"))
        XCTAssertFalse(RuleEngine.isExcludedBySafety("apple.com.evil.com"))
    }

    func testCategoriesExistAndPushDefaultsOff() {
        XCTAssertEqual(RuleCategory.all.count, 6)
        let netease = RuleCategory.all.first { $0.id == "neteaseMusicAds" }
        XCTAssertEqual(netease?.defaultOn, true)
        XCTAssertTrue(netease?.domains.contains("iadmusicmat.music.126.net") ?? false)
        XCTAssertTrue(netease?.domains.contains("httpdns.n.netease.com") ?? false)
        let adNetworks = RuleCategory.all.first { $0.id == "adNetworks" }
        XCTAssertTrue(adNetworks?.domains.contains("pangolin-sdk-toutiao1.com") ?? false)
        XCTAssertTrue(adNetworks?.domains.contains("e.kuaishou.com") ?? false)
        XCTAssertTrue(adNetworks?.domains.contains("gdtimg.com") ?? false)
        let push = RuleCategory.all.first { $0.id == "push" }
        XCTAssertEqual(push?.defaultOn, false)
        for category in RuleCategory.all {
            XCTAssertFalse(category.domains.isEmpty)
            for domain in category.domains {
                XCTAssertTrue(RuleEngine.isValidDomain(domain), domain)
            }
        }
    }

    func testTrackingCategoryNewDomains() {
        let tracking = RuleCategory.all.first { $0.id == "tracking" }
        XCTAssertEqual(tracking?.defaultOn, true)
        for domain in ["ads.microsoft.com", "assets.adobedtm.com", "pendo.io",
                       "piwik.pro", "app.link", "bnc.lt", "ravenjs.com",
                       "honeybadger.io", "raygun.io", "trackjs.com",
                       "cpu.js.org", "d.reddit.com", "st-widget.s3.amazonaws.com"] {
            XCTAssertTrue(tracking?.domains.contains(domain) ?? false, domain)
        }
        // 后缀匹配：pendo.io 覆盖 cdn.pendo.io 等子域。
        let engine = RuleEngine(blocked: tracking?.domains ?? [])
        XCTAssertTrue(engine.isBlocked("cdn.pendo.io"))
        XCTAssertTrue(engine.isBlocked("app.pendo.io"))
        XCTAssertTrue(engine.isBlocked("x.y.piwik.pro"))
    }

    func testStrongBlockDefaultsOffAndCoversBreakageDomains() {
        let strong = RuleCategory.all.first { $0.id == "strongBlock" }
        XCTAssertEqual(strong?.defaultOn, false)
        for domain in ["graph.facebook.com", "connect.facebook.net",
                       "www.facebook.com", "t.co", "platform.twitter.com",
                       "platform.instagram.com", "i.ys7.com", "api.ys7.com"] {
            XCTAssertTrue(strong?.domains.contains(domain) ?? false, domain)
        }
        // 默认关的语义：关掉进放行集，基础规则里有也放行；
        // 打开进拦截集才拦。这里按 loadEffectiveRules 的组装方式验。
        let base: Set<String> = ["t.co", "graph.facebook.com"]
        let offEngine = RuleEngine(blocked: base, allowed: strong?.domains ?? [])
        XCTAssertFalse(offEngine.isBlocked("t.co"))
        XCTAssertFalse(offEngine.isBlocked("graph.facebook.com"))
        let onEngine = RuleEngine(blocked: base.union(strong?.domains ?? []))
        XCTAssertTrue(onEngine.isBlocked("t.co"))
        XCTAssertTrue(onEngine.isBlocked("www.facebook.com"))
    }

    func testEzvizAdsCategoryDefaultsOnAndSparesVideoDomains() {
        let ezviz = RuleCategory.all.first { $0.id == "ezvizAds" }
        XCTAssertEqual(ezviz?.defaultOn, true)
        XCTAssertTrue(ezviz?.domains.contains("ad-material.ys7.com") ?? false)
        // 视频流/登录/开放平台域名绝不能进默认开的分类。
        for domain in ["open.ys7.com", "api.ys7.com", "i.ys7.com", "ys7.com"] {
            XCTAssertFalse(ezviz?.domains.contains(domain) ?? true, domain)
        }
        // 萤石接入的第三方广告 SDK 缺口并入广告联盟，默认开。
        let adNetworks = RuleCategory.all.first { $0.id == "adNetworks" }
        for domain in ["ubixioe.com", "ubixai.com", "atdplus.cn", "adbiding.cn",
                       "yunxish.com", "leadmoad.com", "kepler.jd.com",
                       "admaster.com.cn", "csjplatform.com"] {
            XCTAssertTrue(adNetworks?.domains.contains(domain) ?? false, domain)
        }
        // 广告联盟不拦京东本体。
        XCTAssertFalse(adNetworks?.domains.contains("jd.com") ?? true)
    }

    func testDoHExemptDomainsValid() {
        for domain in RuleEngine.dohExemptDomains {
            XCTAssertTrue(RuleEngine.isValidDomain(domain), domain)
        }
    }
}
