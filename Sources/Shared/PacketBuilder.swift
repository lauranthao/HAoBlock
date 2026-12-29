import Foundation

/// IPv4/UDP/TCP 封包构造与解析（纯逻辑，不依赖系统服务，可单元测试）。
/// 隧道扩展用它在进出隧道的 DNS 包上交换源/目的地址与端口，
/// 并重算 IPv4 头校验和与 UDP 校验和（伪首部）。
public enum PacketBuilder {
    /// 隧道里的假 DNS 地址：系统只把发往它的 DNS 查询送进隧道。
    public static let tunnelDNSAddress: UInt32 = 0x0A08_0001 // 10.8.0.1
    /// 隧道客户端地址（本机在隧道里的地址）。
    public static let tunnelClientAddress: UInt32 = 0x0A08_0002 // 10.8.0.2
    public static let dnsPort: UInt16 = 53

    public static let ipProtocolUDP: UInt8 = 17
    public static let ipProtocolTCP: UInt8 = 6

    // MARK: - 解析结果

    public struct IPv4Info {
        public let sourceAddress: UInt32
        public let destinationAddress: UInt32
        public let protocolNumber: UInt8
        public let headerLength: Int
        public let totalLength: Int
        /// IP 载荷（去掉 IPv4 头之后的部分）。
        public let payload: Data
    }

    public struct UDPInfo {
        public let sourcePort: UInt16
        public let destinationPort: UInt16
        public let payload: Data
    }

    public struct TCPInfo {
        public let sourcePort: UInt16
        public let destinationPort: UInt16
        public let sequenceNumber: UInt32
        public let acknowledgmentNumber: UInt32
        public let flags: UInt8
        public let window: UInt16
        public let options: Data
        public let payload: Data
    }

    public static let tcpFlagFIN: UInt8 = 0x01
    public static let tcpFlagSYN: UInt8 = 0x02
    public static let tcpFlagRST: UInt8 = 0x04
    public static let tcpFlagPSH: UInt8 = 0x08
    public static let tcpFlagACK: UInt8 = 0x10

    // MARK: - 解析

    /// 解析 IPv4 包：版本号不是 4、头长或总长越界都算解析失败。
    public static func parseIPv4(_ packet: Data) -> IPv4Info? {
        let bytes = [UInt8](packet)
        guard bytes.count >= 20 else { return nil }
        guard bytes[0] >> 4 == 4 else { return nil }
        let headerLength = Int(bytes[0] & 0x0F) * 4
        guard headerLength >= 20, headerLength <= bytes.count else { return nil }
        let totalLength = Int(u16(bytes, 2))
        guard totalLength >= headerLength, totalLength <= bytes.count else { return nil }
        return IPv4Info(
            sourceAddress: u32(bytes, 12),
            destinationAddress: u32(bytes, 16),
            protocolNumber: bytes[9],
            headerLength: headerLength,
            totalLength: totalLength,
            payload: Data(bytes[headerLength..<totalLength])
        )
    }

    /// 解析 UDP 段：长度字段小于 8 或超出段长都算解析失败。
    public static func parseUDP(_ segment: Data) -> UDPInfo? {
        let bytes = [UInt8](segment)
        guard bytes.count >= 8 else { return nil }
        let length = Int(u16(bytes, 4))
        guard length >= 8, length <= bytes.count else { return nil }
        return UDPInfo(
            sourcePort: u16(bytes, 0),
            destinationPort: u16(bytes, 2),
            payload: Data(bytes[8..<length])
        )
    }

    /// 解析 TCP 段：头长小于 20 或超出段长都算解析失败。
    public static func parseTCP(_ segment: Data) -> TCPInfo? {
        let bytes = [UInt8](segment)
        guard bytes.count >= 20 else { return nil }
        let dataOffset = Int(bytes[12] >> 4) * 4
        guard dataOffset >= 20, dataOffset <= bytes.count else { return nil }
        return TCPInfo(
            sourcePort: u16(bytes, 0),
            destinationPort: u16(bytes, 2),
            sequenceNumber: u32(bytes, 4),
            acknowledgmentNumber: u32(bytes, 8),
            flags: bytes[13],
            window: u16(bytes, 14),
            options: dataOffset > 20 ? Data(bytes[20..<dataOffset]) : Data(),
            payload: Data(bytes[dataOffset...])
        )
    }

    // MARK: - 校验和

    /// 16 位反码和：IPv4 头校验和与 UDP/TCP 校验和（伪首部）都用它。
    /// 奇数长度末尾补一个 0 字节。
    public static func checksum(_ data: Data) -> UInt16 {
        let bytes = [UInt8](data)
        var sum: UInt32 = 0
        var i = 0
        while i + 1 < bytes.count {
            sum += (UInt32(bytes[i]) << 8) | UInt32(bytes[i + 1])
            i += 2
        }
        if i < bytes.count {
            sum += UInt32(bytes[i]) << 8
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return UInt16(~sum & 0xFFFF)
    }

    /// UDP 校验和：伪首部（源、目的、0、协议 17、UDP 长度）+ UDP 段
    /// （校验和字段先置 0）。算出来是 0 时按规定发 0xFFFF
    /// （UDP 里 0 表示“没算校验和”）。
    public static func udpChecksum(sourceAddress: UInt32, destinationAddress: UInt32, udpSegment: Data) -> UInt16 {
        var pseudo = Data()
        pseudo.append(contentsOf: u32Bytes(sourceAddress))
        pseudo.append(contentsOf: u32Bytes(destinationAddress))
        pseudo.append(0x00)
        pseudo.append(ipProtocolUDP)
        pseudo.append(contentsOf: u16Bytes(UInt16(udpSegment.count)))
        var combined = pseudo
        combined.append(udpSegment)
        let result = checksum(combined)
        return result == 0 ? 0xFFFF : result
    }

    /// TCP 校验和：伪首部（源、目的、0、协议 6、TCP 长度）+ TCP 段
    /// （校验和字段先置 0）。TCP 的 0 是合法值，不替换。
    public static func tcpChecksum(sourceAddress: UInt32, destinationAddress: UInt32, tcpSegment: Data) -> UInt16 {
        var pseudo = Data()
        pseudo.append(contentsOf: u32Bytes(sourceAddress))
        pseudo.append(contentsOf: u32Bytes(destinationAddress))
        pseudo.append(0x00)
        pseudo.append(ipProtocolTCP)
        pseudo.append(contentsOf: u16Bytes(UInt16(tcpSegment.count)))
        var combined = pseudo
        combined.append(tcpSegment)
        return checksum(combined)
    }

    // MARK: - 构造

    /// 构造一个 IPv4 包：20 字节头（无选项）+ 载荷，头校验和已算好。
    public static func buildIPv4Packet(sourceAddress: UInt32, destinationAddress: UInt32, protocolNumber: UInt8, payload: Data) -> Data {
        var header = Data()
        header.append(0x45) // 版本 4，头长 5 个字
        header.append(0x00) // TOS
        header.append(contentsOf: u16Bytes(UInt16(20 + payload.count)))
        header.append(contentsOf: [0x00, 0x00]) // 标识
        header.append(contentsOf: [0x00, 0x00]) // 标志 + 片偏移
        header.append(64) // TTL
        header.append(protocolNumber)
        header.append(contentsOf: [0x00, 0x00]) // 校验和占位
        header.append(contentsOf: u32Bytes(sourceAddress))
        header.append(contentsOf: u32Bytes(destinationAddress))
        let sum = checksum(header)
        header[10] = UInt8(sum >> 8)
        header[11] = UInt8(sum & 0xFF)
        var packet = header
        packet.append(payload)
        return packet
    }

    /// 构造一个 IPv4/UDP 包：两个校验和都已算好。
    public static func buildIPv4UDPPacket(sourceAddress: UInt32, destinationAddress: UInt32, sourcePort: UInt16, destinationPort: UInt16, payload: Data) -> Data {
        var segment = Data()
        segment.append(contentsOf: u16Bytes(sourcePort))
        segment.append(contentsOf: u16Bytes(destinationPort))
        segment.append(contentsOf: u16Bytes(UInt16(8 + payload.count)))
        segment.append(contentsOf: [0x00, 0x00]) // 校验和占位
        segment.append(payload)
        let sum = udpChecksum(sourceAddress: sourceAddress, destinationAddress: destinationAddress, udpSegment: segment)
        segment[6] = UInt8(sum >> 8)
        segment[7] = UInt8(sum & 0xFF)
        return buildIPv4Packet(sourceAddress: sourceAddress, destinationAddress: destinationAddress, protocolNumber: ipProtocolUDP, payload: segment)
    }

    /// 给一个进隧道的 UDP 请求包造应答包：源/目的 IP 与端口互换，
    /// 载荷换成给定的 DNS 报文，长度与两个校验和重算。
    /// 请求包不是 IPv4/UDP 时返回 nil。
    public static func buildUDPResponse(requestPacket: Data, dnsPayload: Data) -> Data? {
        if let first = requestPacket.first, first >> 4 == 6 {
            return buildUDPResponse6(requestPacket: requestPacket, dnsPayload: dnsPayload)
        }
        guard let ip = parseIPv4(requestPacket), ip.protocolNumber == ipProtocolUDP,
              let udp = parseUDP(ip.payload) else { return nil }
        var segment = Data()
        segment.append(contentsOf: u16Bytes(udp.destinationPort))
        segment.append(contentsOf: u16Bytes(udp.sourcePort))
        segment.append(contentsOf: u16Bytes(UInt16(8 + dnsPayload.count)))
        segment.append(contentsOf: [0x00, 0x00]) // 校验和占位
        segment.append(dnsPayload)
        let sum = udpChecksum(sourceAddress: ip.destinationAddress, destinationAddress: ip.sourceAddress, udpSegment: segment)
        segment[6] = UInt8(sum >> 8)
        segment[7] = UInt8(sum & 0xFF)
        return buildIPv4Packet(sourceAddress: ip.destinationAddress, destinationAddress: ip.sourceAddress, protocolNumber: ipProtocolUDP, payload: segment)
    }

    /// 给一个进隧道的 TCP DNS 包造 RST 包，让客户端快速失败回落 UDP。
    /// SYN 包：ack = seq + 1、seq = 0；已建连的包：ack = seq + 载荷长度、
    /// seq = 对方 ack。请求包不是 IPv4/TCP 时返回 nil。
    public static func buildTCPRST(requestPacket: Data) -> Data? {
        if let first = requestPacket.first, first >> 4 == 6 {
            return buildTCPRST6(requestPacket: requestPacket)
        }
        guard let ip = parseIPv4(requestPacket), ip.protocolNumber == ipProtocolTCP,
              let tcp = parseTCP(ip.payload) else { return nil }
        let isSYN = (tcp.flags & 0x02) != 0
        let sequenceNumber: UInt32 = isSYN ? 0 : tcp.acknowledgmentNumber
        let acknowledgmentNumber: UInt32 = isSYN
            ? tcp.sequenceNumber &+ 1
            : tcp.sequenceNumber &+ UInt32(tcp.payload.count)
        var segment = Data()
        segment.append(contentsOf: u16Bytes(tcp.destinationPort))
        segment.append(contentsOf: u16Bytes(tcp.sourcePort))
        segment.append(contentsOf: u32Bytes(sequenceNumber))
        segment.append(contentsOf: u32Bytes(acknowledgmentNumber))
        segment.append(0x50) // 头长 5 个字
        segment.append(0x14) // RST + ACK
        segment.append(contentsOf: [0x00, 0x00]) // 窗口
        segment.append(contentsOf: [0x00, 0x00]) // 校验和占位
        segment.append(contentsOf: [0x00, 0x00]) // 紧急指针
        let sum = tcpChecksum(sourceAddress: ip.destinationAddress, destinationAddress: ip.sourceAddress, tcpSegment: segment)
        segment[16] = UInt8(sum >> 8)
        segment[17] = UInt8(sum & 0xFF)
        return buildIPv4Packet(sourceAddress: ip.destinationAddress, destinationAddress: ip.sourceAddress, protocolNumber: ipProtocolTCP, payload: segment)
    }


    /// 构造任意 IPv4/TCP 包（全流量模式转发用）：校验和已算好。
    public static func buildIPv4TCPPacket(sourceAddress: UInt32, destinationAddress: UInt32,
                                          sourcePort: UInt16, destinationPort: UInt16,
                                          sequenceNumber: UInt32, acknowledgmentNumber: UInt32,
                                          flags: UInt8, window: UInt16,
                                          options: Data = Data(), payload: Data = Data()) -> Data {
        var segment = tcpSegment(sourcePort: sourcePort, destinationPort: destinationPort,
                                 sequenceNumber: sequenceNumber, acknowledgmentNumber: acknowledgmentNumber,
                                 flags: flags, window: window, options: options, payload: payload)
        let sum = tcpChecksum(sourceAddress: sourceAddress, destinationAddress: destinationAddress, tcpSegment: segment)
        segment[16] = UInt8(sum >> 8)
        segment[17] = UInt8(sum & 0xFF)
        return buildIPv4Packet(sourceAddress: sourceAddress, destinationAddress: destinationAddress,
                               protocolNumber: ipProtocolTCP, payload: segment)
    }

    /// 构造任意 IPv6/TCP 包（全流量模式转发用）：校验和已算好。
    public static func buildIPv6TCPPacket(sourceAddress: [UInt8], destinationAddress: [UInt8],
                                          sourcePort: UInt16, destinationPort: UInt16,
                                          sequenceNumber: UInt32, acknowledgmentNumber: UInt32,
                                          flags: UInt8, window: UInt16,
                                          options: Data = Data(), payload: Data = Data()) -> Data {
        var segment = tcpSegment(sourcePort: sourcePort, destinationPort: destinationPort,
                                 sequenceNumber: sequenceNumber, acknowledgmentNumber: acknowledgmentNumber,
                                 flags: flags, window: window, options: options, payload: payload)
        let sum = transportChecksum6(sourceAddress: sourceAddress, destinationAddress: destinationAddress,
                                     protocolNumber: ipProtocolTCP, segment: segment)
        segment[16] = UInt8(sum >> 8)
        segment[17] = UInt8(sum & 0xFF)
        return buildIPv6Packet(sourceAddress: sourceAddress, destinationAddress: destinationAddress,
                               protocolNumber: ipProtocolTCP, payload: segment)
    }

    /// 构造任意 IPv6/UDP 包已在下方；这里是 TCP 段本体（校验和占位 0）。
    static func tcpSegment(sourcePort: UInt16, destinationPort: UInt16,
                           sequenceNumber: UInt32, acknowledgmentNumber: UInt32,
                           flags: UInt8, window: UInt16,
                           options: Data, payload: Data) -> Data {
        var opts = options
        while opts.count % 4 != 0 { opts.append(0) } // 选项按 4 字节对齐
        var segment = Data()
        segment.append(contentsOf: u16Bytes(sourcePort))
        segment.append(contentsOf: u16Bytes(destinationPort))
        segment.append(contentsOf: u32Bytes(sequenceNumber))
        segment.append(contentsOf: u32Bytes(acknowledgmentNumber))
        segment.append(UInt8((20 + opts.count) / 4) << 4)
        segment.append(flags)
        segment.append(contentsOf: u16Bytes(window))
        segment.append(contentsOf: [0x00, 0x00]) // 校验和占位
        segment.append(contentsOf: [0x00, 0x00]) // 紧急指针
        segment.append(opts)
        segment.append(payload)
        return segment
    }

    /// 解析 TCP SYN 选项里的 MSS 与窗口缩放；没有返回 nil。
    public static func tcpOptionMSS(_ options: Data) -> UInt16? {
        let b = [UInt8](options)
        var p = 0
        while p < b.count {
            switch b[p] {
            case 0: return nil
            case 1: p += 1
            default:
                guard p + 1 < b.count else { return nil }
                let length = Int(b[p + 1])
                guard length >= 2, p + length <= b.count else { return nil }
                if b[p] == 2, length == 4 {
                    return (UInt16(b[p + 2]) << 8) | UInt16(b[p + 3])
                }
                p += length
            }
        }
        return nil
    }

    // MARK: - IPv6

    /// 隧道里的假 DNS IPv6 地址 fd00:8808::1 / 客户端 fd00:8808::2。
    /// 只把发往 ::1 的 DNS 查询送进隧道，防 IPv6 网络下系统改用
    /// 路由器下发的 IPv6 DNS 绕开拦截。
    public static let tunnelDNSAddress6: [UInt8] =
        [0xFD, 0x00, 0x88, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
    public static let tunnelClientAddress6: [UInt8] =
        [0xFD, 0x00, 0x88, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]

    public struct IPv6Info {
        public let sourceAddress: [UInt8]
        public let destinationAddress: [UInt8]
        /// 下一首部（17=UDP，6=TCP；扩展头不解析，原样报出由调用方丢弃）。
        public let nextHeader: UInt8
        public let payload: Data
    }

    /// 解析 IPv6 包：版本号不是 6、载荷长度越界都算解析失败。
    public static func parseIPv6(_ packet: Data) -> IPv6Info? {
        let bytes = [UInt8](packet)
        guard bytes.count >= 40, bytes[0] >> 4 == 6 else { return nil }
        let payloadLength = Int(u16(bytes, 4))
        guard payloadLength >= 0, 40 + payloadLength <= bytes.count else { return nil }
        return IPv6Info(
            sourceAddress: Array(bytes[8..<24]),
            destinationAddress: Array(bytes[24..<40]),
            nextHeader: bytes[6],
            payload: Data(bytes[40..<(40 + payloadLength)])
        )
    }

    /// IPv6 UDP/TCP 校验和：伪首部（源、目的、载荷长度、下一首部）+ 段。
    public static func transportChecksum6(sourceAddress: [UInt8], destinationAddress: [UInt8],
                                          protocolNumber: UInt8, segment: Data) -> UInt16 {
        var pseudo = Data(sourceAddress)
        pseudo.append(contentsOf: destinationAddress)
        pseudo.append(contentsOf: u32Bytes(UInt32(segment.count)))
        pseudo.append(contentsOf: [0x00, 0x00, 0x00, protocolNumber])
        pseudo.append(segment)
        let result = checksum(pseudo)
        // UDP 里 0 表示没算校验和，算出 0 时发 0xFFFF；TCP 的 0 合法。
        return (result == 0 && protocolNumber == ipProtocolUDP) ? 0xFFFF : result
    }

    /// 构造一个 IPv6 包：40 字节头（无扩展头）+ 载荷。
    public static func buildIPv6Packet(sourceAddress: [UInt8], destinationAddress: [UInt8],
                                       protocolNumber: UInt8, payload: Data) -> Data {
        var packet = Data()
        packet.append(contentsOf: [0x60, 0x00, 0x00, 0x00]) // 版本 6
        packet.append(contentsOf: u16Bytes(UInt16(payload.count)))
        packet.append(protocolNumber)
        packet.append(64) // 跳数限制
        packet.append(contentsOf: sourceAddress)
        packet.append(contentsOf: destinationAddress)
        packet.append(payload)
        return packet
    }

    /// 构造一个 IPv6/UDP 包：校验和已算好。
    public static func buildIPv6UDPPacket(sourceAddress: [UInt8], destinationAddress: [UInt8],
                                          sourcePort: UInt16, destinationPort: UInt16, payload: Data) -> Data {
        var segment = Data()
        segment.append(contentsOf: u16Bytes(sourcePort))
        segment.append(contentsOf: u16Bytes(destinationPort))
        segment.append(contentsOf: u16Bytes(UInt16(8 + payload.count)))
        segment.append(contentsOf: [0x00, 0x00])
        segment.append(payload)
        let sum = transportChecksum6(sourceAddress: sourceAddress, destinationAddress: destinationAddress,
                                     protocolNumber: ipProtocolUDP, segment: segment)
        segment[6] = UInt8(sum >> 8)
        segment[7] = UInt8(sum & 0xFF)
        return buildIPv6Packet(sourceAddress: sourceAddress, destinationAddress: destinationAddress,
                               protocolNumber: ipProtocolUDP, payload: segment)
    }

    private static func buildUDPResponse6(requestPacket: Data, dnsPayload: Data) -> Data? {
        guard let ip = parseIPv6(requestPacket), ip.nextHeader == ipProtocolUDP,
              let udp = parseUDP(ip.payload) else { return nil }
        var segment = Data()
        segment.append(contentsOf: u16Bytes(udp.destinationPort))
        segment.append(contentsOf: u16Bytes(udp.sourcePort))
        segment.append(contentsOf: u16Bytes(UInt16(8 + dnsPayload.count)))
        segment.append(contentsOf: [0x00, 0x00])
        segment.append(dnsPayload)
        let sum = transportChecksum6(sourceAddress: ip.destinationAddress, destinationAddress: ip.sourceAddress,
                                     protocolNumber: ipProtocolUDP, segment: segment)
        segment[6] = UInt8(sum >> 8)
        segment[7] = UInt8(sum & 0xFF)
        return buildIPv6Packet(sourceAddress: ip.destinationAddress, destinationAddress: ip.sourceAddress,
                               protocolNumber: ipProtocolUDP, payload: segment)
    }

    private static func buildTCPRST6(requestPacket: Data) -> Data? {
        guard let ip = parseIPv6(requestPacket), ip.nextHeader == ipProtocolTCP,
              let tcp = parseTCP(ip.payload) else { return nil }
        let isSYN = (tcp.flags & 0x02) != 0
        var segment = Data()
        segment.append(contentsOf: u16Bytes(tcp.destinationPort))
        segment.append(contentsOf: u16Bytes(tcp.sourcePort))
        segment.append(contentsOf: u32Bytes(isSYN ? 0 : tcp.acknowledgmentNumber))
        segment.append(contentsOf: u32Bytes(isSYN ? tcp.sequenceNumber &+ 1
                                                  : tcp.sequenceNumber &+ UInt32(tcp.payload.count)))
        segment.append(0x50)
        segment.append(0x14) // RST + ACK
        segment.append(contentsOf: [0x00, 0x00])
        segment.append(contentsOf: [0x00, 0x00])
        segment.append(contentsOf: [0x00, 0x00])
        let sum = transportChecksum6(sourceAddress: ip.destinationAddress, destinationAddress: ip.sourceAddress,
                                     protocolNumber: ipProtocolTCP, segment: segment)
        segment[16] = UInt8(sum >> 8)
        segment[17] = UInt8(sum & 0xFF)
        return buildIPv6Packet(sourceAddress: ip.destinationAddress, destinationAddress: ip.sourceAddress,
                               protocolNumber: ipProtocolTCP, payload: segment)
    }

    // MARK: - 地址

    /// "10.8.0.1" 形式的点分地址转 UInt32（网络字节序数值）；格式不对返回 nil。
    public static func ipv4Address(from string: String) -> UInt32? {
        let parts = string.split(separator: ".")
        guard parts.count == 4 else { return nil }
        var value: UInt32 = 0
        for part in parts {
            guard let octet = UInt32(part), octet <= 255 else { return nil }
            value = (value << 8) | octet
        }
        return value
    }

    public static func ipv4AddressString(_ address: UInt32) -> String {
        "\((address >> 24) & 0xFF).\((address >> 16) & 0xFF).\((address >> 8) & 0xFF).\(address & 0xFF)"
    }

    // MARK: - 读写辅助

    private static func u16(_ bytes: [UInt8], _ offset: Int) -> UInt16 {
        (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
    }

    private static func u32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 24) | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8) | UInt32(bytes[offset + 3])
    }

    private static func u16Bytes(_ value: UInt16) -> [UInt8] {
        [UInt8(value >> 8), UInt8(value & 0xFF)]
    }

    private static func u32Bytes(_ value: UInt32) -> [UInt8] {
        [UInt8(value >> 24), UInt8((value >> 16) & 0xFF), UInt8((value >> 8) & 0xFF), UInt8(value & 0xFF)]
    }
}
