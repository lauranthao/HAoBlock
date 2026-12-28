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
        XCTAssertEqual(RuleCategory.all.count, 4)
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

    func testDoHExemptDomainsValid() {
        for domain in RuleEngine.dohExemptDomains {
            XCTAssertTrue(RuleEngine.isValidDomain(domain), domain)
        }
    }
}
