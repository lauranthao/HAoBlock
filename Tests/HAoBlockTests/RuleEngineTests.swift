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
}
