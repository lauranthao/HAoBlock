import XCTest
@testable import HAoBlock

final class RuleUpdaterTests: XCTestCase {
    func testParseAntiAD() {
        let text = """
        #VER=20261208
        # 这是注释
        ads.example.com

        TRACKER.EXAMPLE.ORG.
        *.wildcard.example.com
        apple.com
        www.apple.com
        sub.icloud.com
        localhost
        1.2.3.4
        singlelabel
        bad-.example.com
        -bad.example.com
        a..b.com
        """
        let result = RuleUpdater.parseAntiAD(text)
        XCTAssertEqual(result.version, "20261208")
        XCTAssertEqual(result.domains, [
            "ads.example.com",
            "tracker.example.org",
            "wildcard.example.com",
        ])
    }

    func testParseAntiADKeepsNormalSubdomains() {
        // 只有苹果系统后缀与本地/非法项被排除，普通子域照常保留。
        let result = RuleUpdater.parseAntiAD("a.apple.com.cn\nb.example.com\n")
        XCTAssertFalse(result.domains.contains("a.apple.com.cn"))
        XCTAssertTrue(result.domains.contains("b.example.com"))
    }

    func testParseStevenBlack() {
        let text = """
        # StevenBlack/hosts
        # Date: 3 December 2026
        0.0.0.0 ads.example.com
        127.0.0.1 tracker.example.org
        0.0.0.0 0.0.0.0
        0.0.0.0 apple.com
        0.0.0.0 www.mzstatic.com
        ::1 localhost
        fe80::1 link-local.example.com
        8.8.8.8 dns.example.com
        0.0.0.0
        # 注释行
        """
        let result = RuleUpdater.parseStevenBlack(text)
        XCTAssertEqual(result.version, "3 December 2026")
        XCTAssertEqual(result.domains, [
            "ads.example.com",
            "tracker.example.org",
        ])
    }

    func testParseStevenBlackIgnoresIPv6AndOtherIPs() {
        // IPv6 行、非 0.0.0.0/127.0.0.1 行都不取域名。
        let result = RuleUpdater.parseStevenBlack(
            "0.0.0.0 ok.example.com\n::1 localhost\n192.168.1.1 lan.example.com\n"
        )
        XCTAssertEqual(result.domains, ["ok.example.com"])
    }

    func testNormStripsWildcardAndTrailingDot() {
        XCTAssertEqual(RuleUpdater.norm("*.ADS.Example.COM."), "ads.example.com")
        XCTAssertEqual(RuleUpdater.norm("  example.com  "), "example.com")
    }
}
