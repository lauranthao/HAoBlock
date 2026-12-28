import Foundation

/// DNS 查询的问题段。
public struct DNSQuestion {
    public let id: UInt16
    public let name: String
    public let qtype: UInt16
    public let qclass: UInt16
    /// 问题段长度（字节），从报文偏移 12 起算。
    public let length: Int
}

/// DNS 报文的解析与构造（只做查询和空应答，不做完整解析器）。
/// 解析不了的报文一律返回 nil，调用方按原样转发，别断网。
public enum DNSMessage {
    /// 解析 DNS 查询的问题段。只接受 QDCOUNT == 1 的标准查询；
    /// 问题里出现压缩指针、标签越界、长度不足都算解析失败。
    public static func parseQuestion(_ data: Data) -> DNSQuestion? {
        guard data.count >= 12 else { return nil }
        guard u16(data, 4) == 1 else { return nil }
        let id = u16(data, 0)
        var offset = 12
        var labels: [String] = []
        while true {
            guard offset < data.count else { return nil }
            let len = Int(data[offset])
            if len == 0 {
                offset += 1
                break
            }
            // 压缩指针（高两位是 11）只可能出现在应答里，查询里出现就拒解析。
            if len & 0xC0 != 0 { return nil }
            guard len <= 63, offset + 1 + len <= data.count else { return nil }
            let labelData = data[(offset + 1)..<(offset + 1 + len)]
            labels.append(String(decoding: labelData, as: UTF8.self))
            offset += 1 + len
        }
        guard offset + 4 <= data.count else { return nil }
        let qtype = u16(data, offset)
        let qclass = u16(data, offset + 2)
        let length = (offset + 4) - 12
        let name = labels.joined(separator: ".").lowercased()
        guard !name.isEmpty else { return nil }
        return DNSQuestion(id: id, name: name, qtype: qtype, qclass: qclass, length: length)
    }

    /// 构造 NXDOMAIN 应答：ID 和问题段原样回拷，RCODE=3，无记录。
    public static func buildNXDOMAINResponse(for query: Data, question: DNSQuestion) -> Data? {
        buildResponse(for: query, question: question, rcode: 3)
    }

    /// 构造 SERVFAIL 应答：上游失败时用，RCODE=2，无记录。
    public static func buildSERVFAILResponse(for query: Data, question: DNSQuestion) -> Data? {
        buildResponse(for: query, question: question, rcode: 2)
    }

    /// 构造空地址应答：A 回 0.0.0.0、AAAA 回 ::，TTL 60 秒。
    /// 有些应用对 NXDOMAIN 反复重试，空地址能让它更快放弃。
    /// 其它查询类型没有空地址可回，退回 NXDOMAIN。
    public static func buildZeroResponse(for query: Data, question: DNSQuestion) -> Data? {
        let rdata: [UInt8]
        switch question.qtype {
        case 1: rdata = [0, 0, 0, 0]
        case 28: rdata = [UInt8](repeating: 0, count: 16)
        default: return buildNXDOMAINResponse(for: query, question: question)
        }
        guard query.count >= 12, 12 + question.length <= query.count else { return nil }
        var out = Data()
        out.append(contentsOf: [UInt8(question.id >> 8), UInt8(question.id & 0xFF)])
        let queryFlags = u16(query, 2)
        let flags: UInt16 = 0x8000 | (queryFlags & 0x0100) | 0x0080
        out.append(contentsOf: [UInt8(flags >> 8), UInt8(flags & 0xFF)])
        out.append(contentsOf: [0x00, 0x01]) // QDCOUNT = 1
        out.append(contentsOf: [0x00, 0x01]) // ANCOUNT = 1
        out.append(contentsOf: [0x00, 0x00])
        out.append(contentsOf: [0x00, 0x00])
        out.append(query[12..<(12 + question.length)])
        out.append(contentsOf: [0xC0, 0x0C]) // 名字压缩指针指回问题段
        out.append(contentsOf: [UInt8(question.qtype >> 8), UInt8(question.qtype & 0xFF)])
        out.append(contentsOf: [UInt8(question.qclass >> 8), UInt8(question.qclass & 0xFF)])
        out.append(contentsOf: [0x00, 0x00, 0x00, 0x3C]) // TTL 60
        out.append(contentsOf: [UInt8(rdata.count >> 8), UInt8(rdata.count & 0xFF)])
        out.append(contentsOf: rdata)
        return out
    }

    private static func buildResponse(for query: Data, question: DNSQuestion, rcode: UInt16) -> Data? {
        guard query.count >= 12, 12 + question.length <= query.count else { return nil }
        var out = Data()
        out.append(contentsOf: [UInt8(question.id >> 8), UInt8(question.id & 0xFF)])
        // QR=1，RD 与查询一致，RA=1，RCODE 按参数。
        let queryFlags = u16(query, 2)
        let flags: UInt16 = 0x8000 | (queryFlags & 0x0100) | 0x0080 | rcode
        out.append(contentsOf: [UInt8(flags >> 8), UInt8(flags & 0xFF)])
        out.append(contentsOf: [0x00, 0x01]) // QDCOUNT = 1
        out.append(contentsOf: [0x00, 0x00]) // ANCOUNT = 0
        out.append(contentsOf: [0x00, 0x00]) // NSCOUNT = 0
        out.append(contentsOf: [0x00, 0x00]) // ARCOUNT = 0
        out.append(query[12..<(12 + question.length)])
        return out
    }

    private static func u16(_ data: Data, _ offset: Int) -> UInt16 {
        (UInt16(data[offset]) << 8) | UInt16(data[offset + 1])
    }
}
