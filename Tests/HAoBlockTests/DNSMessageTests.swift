import XCTest
@testable import HAoBlock

final class DNSMessageTests: XCTestCase {
    private func makeQuery(id: UInt16, name: String, qtype: UInt16 = 1) -> Data {
        var data = Data()
        data.append(contentsOf: [UInt8(id >> 8), UInt8(id & 0xFF)])
        data.append(contentsOf: [0x01, 0x00]) // RD=1
        data.append(contentsOf: [0x00, 0x01]) // QDCOUNT=1
        data.append(contentsOf: [0x00, 0x00, 0x00, 0x00, 0x00, 0x00]) // AN/NS/AR=0
        for label in name.split(separator: ".") {
            data.append(UInt8(label.count))
            data.append(contentsOf: label.utf8)
        }
        data.append(0x00)
        data.append(contentsOf: [UInt8(qtype >> 8), UInt8(qtype & 0xFF)])
        data.append(contentsOf: [0x00, 0x01]) // QCLASS IN
        return data
    }

    func testParseSimpleQuery() {
        let query = makeQuery(id: 0x1234, name: "ads.example.com")
        let question = DNSMessage.parseQuestion(query)
        XCTAssertNotNil(question)
        XCTAssertEqual(question?.id, 0x1234)
        XCTAssertEqual(question?.name, "ads.example.com")
        XCTAssertEqual(question?.qtype, 1)
        XCTAssertEqual(question?.qclass, 1)
        XCTAssertEqual(question?.length, query.count - 12)
    }

    func testParseLowercasesName() {
        let query = makeQuery(id: 1, name: "ADS.Example.COM")
        XCTAssertEqual(DNSMessage.parseQuestion(query)?.name, "ads.example.com")
    }

    func testParseTooShortReturnsNil() {
        XCTAssertNil(DNSMessage.parseQuestion(Data([0x00, 0x01, 0x02])))
        XCTAssertNil(DNSMessage.parseQuestion(Data()))
    }

    func testParseZeroQuestionsReturnsNil() {
        var query = makeQuery(id: 1, name: "example.com")
        query[4] = 0x00
        query[5] = 0x00
        XCTAssertNil(DNSMessage.parseQuestion(query))
    }

    func testParseTwoQuestionsReturnsNil() {
        var query = makeQuery(id: 1, name: "example.com")
        query[4] = 0x00
        query[5] = 0x02
        XCTAssertNil(DNSMessage.parseQuestion(query))
    }

    func testParseCompressionPointerReturnsNil() {
        // 问题段以压缩指针开头（高两位是 11）：查询里不该出现，拒解析。
        var query = Data([0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        query.append(contentsOf: [0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01])
        XCTAssertNil(DNSMessage.parseQuestion(query))
    }

    func testParseTruncatedLabelReturnsNil() {
        var query = makeQuery(id: 1, name: "example.com")
        query.removeLast(6)
        XCTAssertNil(DNSMessage.parseQuestion(query))
    }

    func testNXDOMAINResponse() {
        let query = makeQuery(id: 0xABCD, name: "ads.example.com")
        let question = DNSMessage.parseQuestion(query)!
        let response = DNSMessage.buildNXDOMAINResponse(for: query, question: question)!
        XCTAssertEqual(response.count, 12 + question.length)
        // ID 原样回拷
        XCTAssertEqual(response[0], 0xAB)
        XCTAssertEqual(response[1], 0xCD)
        // QR=1, RD=1, RA=1, RCODE=3
        let flags = (UInt16(response[2]) << 8) | UInt16(response[3])
        XCTAssertEqual(flags & 0x8000, 0x8000)
        XCTAssertEqual(flags & 0x0100, 0x0100)
        XCTAssertEqual(flags & 0x0080, 0x0080)
        XCTAssertEqual(flags & 0x000F, 3)
        // QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
        XCTAssertEqual(response[4], 0x00)
        XCTAssertEqual(response[5], 0x01)
        XCTAssertEqual(response[6], 0x00)
        XCTAssertEqual(response[7], 0x00)
        XCTAssertEqual(response[8], 0x00)
        XCTAssertEqual(response[9], 0x00)
        XCTAssertEqual(response[10], 0x00)
        XCTAssertEqual(response[11], 0x00)
        // 问题段原样回拷
        XCTAssertEqual(response[12...], query[12...])
    }

    func testSERVFAILResponse() {
        let query = makeQuery(id: 7, name: "example.com")
        let question = DNSMessage.parseQuestion(query)!
        let response = DNSMessage.buildSERVFAILResponse(for: query, question: question)!
        let flags = (UInt16(response[2]) << 8) | UInt16(response[3])
        XCTAssertEqual(flags & 0x000F, 2)
        XCTAssertEqual(response[0], 0x00)
        XCTAssertEqual(response[1], 0x07)
    }

    func testResponseForShortQueryReturnsNil() {
        let short = Data([0x00, 0x01, 0x02])
        let question = DNSQuestion(id: 1, name: "example.com", qtype: 1, qclass: 1, length: 0)
        XCTAssertNil(DNSMessage.buildNXDOMAINResponse(for: short, question: question))
        XCTAssertNil(DNSMessage.buildSERVFAILResponse(for: short, question: question))
    }

    func testZeroResponseA() {
        let query = makeQuery(id: 9, name: "ads.example.com", qtype: 1)
        let question = DNSMessage.parseQuestion(query)!
        let response = DNSMessage.buildZeroResponse(for: query, question: question)!
        // ANCOUNT = 1，末尾 4 字节是 0.0.0.0
        XCTAssertEqual(response[6], 0x00)
        XCTAssertEqual(response[7], 0x01)
        XCTAssertEqual(Array(response.suffix(4)), [0, 0, 0, 0])
    }

    func testZeroResponseAAAA() {
        let query = makeQuery(id: 10, name: "ads.example.com", qtype: 28)
        let question = DNSMessage.parseQuestion(query)!
        let response = DNSMessage.buildZeroResponse(for: query, question: question)!
        XCTAssertEqual(Array(response.suffix(16)), [UInt8](repeating: 0, count: 16))
    }

    func testZeroResponseOtherTypeFallsBackToNXDOMAIN() {
        let query = makeQuery(id: 11, name: "ads.example.com", qtype: 16)
        let question = DNSMessage.parseQuestion(query)!
        let response = DNSMessage.buildZeroResponse(for: query, question: question)!
        let flags = (UInt16(response[2]) << 8) | UInt16(response[3])
        XCTAssertEqual(flags & 0x000F, 3)
    }
}
