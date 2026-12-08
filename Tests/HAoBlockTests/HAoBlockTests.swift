import XCTest

final class HAoBlockTests: XCTestCase {
    func testAppVersionIsSet() {
        let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String
        XCTAssertNotNil(version)
        XCTAssertFalse(version?.isEmpty ?? true)
    }
}
