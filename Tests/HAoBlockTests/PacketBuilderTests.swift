import XCTest
@testable import HAoBlock

final class PacketBuilderTests: XCTestCase {
    // MARK: - 校验和向量

    func testChecksumRFC1071Vector() {
        // RFC 1071 的例子：00 01 f2 03 f4 f5 f6 f7 的校验和是 0x220d。
        XCTAssertEqual(PacketBuilder.checksum(Data([0x00, 0x01, 0xF2, 0x03, 0xF4, 0xF5, 0xF6, 0xF7])), 0x220D)
    }

    func testChecksumASCII() {
        // "abcd"：0x6162 + 0x6364 = 0xC4C6，反码 0x3B39。
        XCTAssertEqual(PacketBuilder.checksum(Data("abcd".utf8)), 0x3B39)
    }

    func testChecksumOddLengthPadsZero() {
        // 奇数长度：末尾补一个 0 字节再算。
        XCTAssertEqual(PacketBuilder.checksum(Data([0x00, 0x01, 0xF2])), 0x0DFE)
    }

    func testChecksumAllZeroIsFFFF() {
        XCTAssertEqual(PacketBuilder.checksum(Data([0x00, 0x00])), 0xFFFF)
        XCTAssertEqual(PacketBuilder.checksum(Data()), 0xFFFF)
    }

    // MARK: - 地址

    func testIPv4AddressRoundTrip() {
        XCTAssertEqual(PacketBuilder.ipv4Address(from: "10.8.0.1"), 0x0A08_0001)
        XCTAssertEqual(PacketBuilder.ipv4AddressString(0x0A08_0001), "10.8.0.1")
        XCTAssertEqual(PacketBuilder.ipv4AddressString(PacketBuilder.tunnelDNSAddress), "10.8.0.1")
        XCTAssertEqual(PacketBuilder.ipv4AddressString(PacketBuilder.tunnelClientAddress), "10.8.0.2")
        XCTAssertNil(PacketBuilder.ipv4Address(from: "10.8.0.256"))
        XCTAssertNil(PacketBuilder.ipv4Address(from: "10.8.0"))
        XCTAssertNil(PacketBuilder.ipv4Address(from: "not-an-ip"))
    }

    // MARK: - 解析拒绝

    func testParseIPv4RejectsNonIPv4AndTruncated() {
        var request = makeUDPRequest()
        // 版本改成 6：拒解析。
        request[0] = 0x65
        XCTAssertNil(PacketBuilder.parseIPv4(request))
        // 截断：拒解析。
        XCTAssertNil(PacketBuilder.parseIPv4(Data(request.prefix(10))))
        XCTAssertNil(PacketBuilder.parseIPv4(Data()))
    }

    func testParseUDPRejectsShortSegment() {
        XCTAssertNil(PacketBuilder.parseUDP(Data([0x00, 0x01, 0x02])))
        XCTAssertNil(PacketBuilder.parseUDP(Data()))
    }

    // MARK: - 构造与往返

    func testBuildUDPRequestRoundTrip() {
        let payload = Data([0x01, 0x02, 0x03, 0x04])
        let packet = PacketBuilder.buildIPv4UDPPacket(
            sourceAddress: 0x0A08_0002, destinationAddress: 0x0A08_0001,
            sourcePort: 12345, destinationPort: 53, payload: payload
        )
        let ip = PacketBuilder.parseIPv4(packet)
        XCTAssertNotNil(ip)
        XCTAssertEqual(ip?.sourceAddress, 0x0A08_0002)
        XCTAssertEqual(ip?.destinationAddress, 0x0A08_0001)
        XCTAssertEqual(ip?.protocolNumber, 17)
        let udp = PacketBuilder.parseUDP(ip!.payload)
        XCTAssertEqual(udp?.sourcePort, 12345)
        XCTAssertEqual(udp?.destinationPort, 53)
        XCTAssertEqual(udp?.payload, payload)
        // 校验和自洽：带校验和字段的头/段再算一次应为 0；
        // udpChecksum 把验证出的 0 按发送规则映射为 0xFFFF。
        XCTAssertEqual(PacketBuilder.checksum(Data(packet.prefix(20))), 0)
        XCTAssertEqual(PacketBuilder.udpChecksum(
            sourceAddress: 0x0A08_0002, destinationAddress: 0x0A08_0001,
            udpSegment: ip!.payload
        ), 0xFFFF)
    }

    func testBuildUDPResponseSwapsAddressesAndPorts() {
        let request = makeUDPRequest()
        let dnsResponse = Data([0x12, 0x34, 0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        let reply = PacketBuilder.buildUDPResponse(requestPacket: request, dnsPayload: dnsResponse)
        XCTAssertNotNil(reply)
        let ip = PacketBuilder.parseIPv4(reply!)
        XCTAssertEqual(ip?.sourceAddress, 0x0A08_0001)
        XCTAssertEqual(ip?.destinationAddress, 0x0A08_0002)
        XCTAssertEqual(ip?.protocolNumber, 17)
        let udp = PacketBuilder.parseUDP(ip!.payload)
        XCTAssertEqual(udp?.sourcePort, 53)
        XCTAssertEqual(udp?.destinationPort, 12345)
        XCTAssertEqual(udp?.payload, dnsResponse)
        // 校验和自洽（验证出的 0 按发送规则映射为 0xFFFF，见上）。
        XCTAssertEqual(PacketBuilder.checksum(Data(reply!.prefix(20))), 0)
        XCTAssertEqual(PacketBuilder.udpChecksum(
            sourceAddress: 0x0A08_0001, destinationAddress: 0x0A08_0002,
            udpSegment: ip!.payload
        ), 0xFFFF)
    }

    func testBuildUDPResponseKnownVector() {
        // 与 Python 独立算出的整包逐字节对照。
        let request = makeUDPRequest()
        let dnsResponse = makeNXDOMAINPayload()
        let reply = PacketBuilder.buildUDPResponse(requestPacket: request, dnsPayload: dnsResponse)!
        XCTAssertEqual(reply.map { String(format: "%02x", $0) }.joined(),
                       "4500003d000000004011669e0a0800010a080002003530390029f12112348183000100000000000003616473076578616d706c6503636f6d0000010001")
    }

    func testBuildUDPResponseRejectsNonUDP() {
        // TCP 包造 UDP 应答：返回 nil。
        XCTAssertNil(PacketBuilder.buildUDPResponse(requestPacket: makeTCPSYN(), dnsPayload: Data([0x00])))
        XCTAssertNil(PacketBuilder.buildUDPResponse(requestPacket: Data([0x01, 0x02]), dnsPayload: Data([0x00])))
    }

    func testNXDOMAINPacketReparsesAsQuestion() {
        // 应答包里的 DNS 载荷能再被 parseQuestion 解析，ID 与域名与查询一致。
        let request = makeUDPRequest()
        let query = PacketBuilder.parseUDP(PacketBuilder.parseIPv4(request)!.payload)!.payload
        let question = DNSMessage.parseQuestion(query)!
        let nxdomain = DNSMessage.buildNXDOMAINResponse(for: query, question: question)!
        let reply = PacketBuilder.buildUDPResponse(requestPacket: request, dnsPayload: nxdomain)!
        let replyPayload = PacketBuilder.parseUDP(PacketBuilder.parseIPv4(reply)!.payload)!.payload
        let reparsed = DNSMessage.parseQuestion(replyPayload)
        XCTAssertNotNil(reparsed)
        XCTAssertEqual(reparsed?.id, 0x1234)
        XCTAssertEqual(reparsed?.name, "ads.example.com")
    }

    // MARK: - TCP RST

    func testBuildTCPRSTForSYN() {
        let syn = makeTCPSYN()
        let rst = PacketBuilder.buildTCPRST(requestPacket: syn)
        XCTAssertNotNil(rst)
        let ip = PacketBuilder.parseIPv4(rst!)
        XCTAssertEqual(ip?.sourceAddress, 0x0A08_0001)
        XCTAssertEqual(ip?.destinationAddress, 0x0A08_0002)
        XCTAssertEqual(ip?.protocolNumber, 6)
        let tcp = PacketBuilder.parseTCP(ip!.payload)
        XCTAssertEqual(tcp?.sourcePort, 53)
        XCTAssertEqual(tcp?.destinationPort, 40000)
        XCTAssertEqual(tcp?.sequenceNumber, 0)
        XCTAssertEqual(tcp?.acknowledgmentNumber, 1001)
        XCTAssertEqual(tcp?.flags, 0x14) // RST + ACK
        // 校验和字段里存的值与 Python 独立算出的 0xFB5F 一致；
        // 带校验和字段的段再算一次应为 0。
        let segment = ip!.payload
        XCTAssertEqual(segment[16], 0xFB)
        XCTAssertEqual(segment[17], 0x5F)
        XCTAssertEqual(PacketBuilder.tcpChecksum(
            sourceAddress: 0x0A08_0001, destinationAddress: 0x0A08_0002,
            tcpSegment: segment
        ), 0)
    }

    func testBuildTCPRSTRejectsNonTCP() {
        XCTAssertNil(PacketBuilder.buildTCPRST(requestPacket: makeUDPRequest()))
    }

    // MARK: - IPv6

    func testBuildUDPResponseIPv6SwapsAddressesAndPorts() {
        let request = PacketBuilder.buildIPv6UDPPacket(
            sourceAddress: PacketBuilder.tunnelClientAddress6,
            destinationAddress: PacketBuilder.tunnelDNSAddress6,
            sourcePort: 12345, destinationPort: 53, payload: makeDNSQuery()
        )
        let parsed = PacketBuilder.parseIPv6(request)
        XCTAssertEqual(parsed?.destinationAddress, PacketBuilder.tunnelDNSAddress6)
        XCTAssertEqual(parsed?.nextHeader, 17)
        let reply = PacketBuilder.buildUDPResponse(requestPacket: request, dnsPayload: makeNXDOMAINPayload())
        XCTAssertNotNil(reply)
        let ip = PacketBuilder.parseIPv6(reply!)
        XCTAssertEqual(ip?.sourceAddress, PacketBuilder.tunnelDNSAddress6)
        XCTAssertEqual(ip?.destinationAddress, PacketBuilder.tunnelClientAddress6)
        let udp = PacketBuilder.parseUDP(ip!.payload)
        XCTAssertEqual(udp?.sourcePort, 53)
        XCTAssertEqual(udp?.destinationPort, 12345)
        // 校验和自洽：带校验和字段的段再算，UDP 发送规则把 0 映射为 0xFFFF。
        XCTAssertEqual(PacketBuilder.transportChecksum6(
            sourceAddress: PacketBuilder.tunnelDNSAddress6,
            destinationAddress: PacketBuilder.tunnelClientAddress6,
            protocolNumber: 17, segment: ip!.payload
        ), 0xFFFF)
    }

    // MARK: - 辅助

    /// 10.8.0.2:12345 -> 10.8.0.1:53 的 UDP DNS 查询包
    /// （查询 ads.example.com，ID 0x1234）。
    private func makeUDPRequest() -> Data {
        let query = makeDNSQuery()
        return PacketBuilder.buildIPv4UDPPacket(
            sourceAddress: 0x0A08_0002, destinationAddress: 0x0A08_0001,
            sourcePort: 12345, destinationPort: 53, payload: query
        )
    }

    private func makeDNSQuery() -> Data {
        var data = Data()
        data.append(contentsOf: [0x12, 0x34]) // ID
        data.append(contentsOf: [0x01, 0x00]) // RD=1
        data.append(contentsOf: [0x00, 0x01]) // QDCOUNT=1
        data.append(contentsOf: [0x00, 0x00, 0x00, 0x00, 0x00, 0x00]) // AN/NS/AR=0
        for label in ["ads", "example", "com"] {
            data.append(UInt8(label.count))
            data.append(contentsOf: label.utf8)
        }
        data.append(0x00)
        data.append(contentsOf: [0x00, 0x01]) // QTYPE A
        data.append(contentsOf: [0x00, 0x01]) // QCLASS IN
        return data
    }

    private func makeNXDOMAINPayload() -> Data {
        let query = makeDNSQuery()
        let question = DNSMessage.parseQuestion(query)!
        return DNSMessage.buildNXDOMAINResponse(for: query, question: question)!
    }

    /// 10.8.0.2:40000 -> 10.8.0.1:53 的 TCP SYN 包（seq 1000）。
    private func makeTCPSYN() -> Data {
        var segment = Data()
        segment.append(contentsOf: [UInt8(40000 >> 8), UInt8(40000 & 0xFF)]) // 源端口
        segment.append(contentsOf: [0x00, 0x35]) // 目的端口 53
        segment.append(contentsOf: [0x00, 0x00, 0x03, 0xE8]) // seq 1000
        segment.append(contentsOf: [0x00, 0x00, 0x00, 0x00]) // ack 0
        segment.append(0x50) // 头长 5 个字
        segment.append(0x02) // SYN
        segment.append(contentsOf: [0x00, 0x00]) // 窗口
        segment.append(contentsOf: [0x00, 0x00]) // 校验和占位
        segment.append(contentsOf: [0x00, 0x00]) // 紧急指针
        return PacketBuilder.buildIPv4Packet(
            sourceAddress: 0x0A08_0002, destinationAddress: 0x0A08_0001,
            protocolNumber: 6, payload: segment
        )
    }
}
