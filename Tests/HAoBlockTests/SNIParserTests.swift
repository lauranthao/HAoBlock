import XCTest
@testable import HAoBlock

final class SNIParserTests: XCTestCase {
    /// 拼一个最小 TLS ClientHello（只带 server_name 扩展）。
    private func clientHello(host: String) -> Data {
        let name = [UInt8](host.utf8)
        var sni: [UInt8] = []
        let listLength = 1 + 2 + name.count
        sni += [UInt8(listLength >> 8), UInt8(listLength & 0xFF)]
        sni += [0, UInt8(name.count >> 8), UInt8(name.count & 0xFF)] + name
        var ext: [UInt8] = [0, 0, UInt8(sni.count >> 8), UInt8(sni.count & 0xFF)] + sni
        var body: [UInt8] = [0x03, 0x03] + [UInt8](repeating: 0xAB, count: 32)
        body += [0] // session id 空
        body += [0, 2, 0x13, 0x01] // cipher suites
        body += [1, 0] // compression
        body += [UInt8(ext.count >> 8), UInt8(ext.count & 0xFF)] + ext
        var handshake: [UInt8] = [1, UInt8((body.count >> 16) & 0xFF),
                                  UInt8((body.count >> 8) & 0xFF), UInt8(body.count & 0xFF)] + body
        var record: [UInt8] = [22, 0x03, 0x01,
                               UInt8(handshake.count >> 8), UInt8(handshake.count & 0xFF)]
        record += handshake
        return Data(record)
    }

    func testTLSServerName() {
        XCTAssertEqual(SNIParser.tlsServerName(clientHello(host: "iadmusicmat.music.126.net")),
                       .host("iadmusicmat.music.126.net"))
    }

    func testTLSNeedMore() {
        let full = clientHello(host: "example.com")
        XCTAssertEqual(SNIParser.tlsServerName(full.prefix(10)), .needMore)
    }

    func testTLSNoHostForGarbage() {
        XCTAssertEqual(SNIParser.tlsServerName(Data("hello world hello".utf8)), .noHost)
    }

    func testHTTPHost() {
        let request = "GET /eapi/ad HTTP/1.1\r\nHost: interface.music.163.com\r\n\r\n"
        XCTAssertEqual(SNIParser.httpHost(Data(request.utf8)), .host("interface.music.163.com"))
    }

    func testHTTPHostWithPort() {
        let request = "POST / HTTP/1.1\r\nHost: ads.example.com:8080\r\nContent-Length: 0\r\n\r\n"
        XCTAssertEqual(SNIParser.httpHost(Data(request.utf8)), .host("ads.example.com"))
    }

    func testHTTPNeedMore() {
        XCTAssertEqual(SNIParser.httpHost(Data("GET / HTTP/1.1\r\n".utf8)), .needMore)
    }
}
