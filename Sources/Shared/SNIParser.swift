import Foundation

/// 全流量模式的域名窥探：只看 TLS ClientHello 的 SNI 与 HTTP 的 Host 头，
/// 不解密。纯逻辑，可单元测试。
public enum SNIParser {
    public enum Verdict: Equatable {
        /// 还需要更多字节才能判断。
        case needMore
        /// 拿到了域名（小写）。
        case host(String)
        /// 不是 TLS/HTTP 或没有域名信息，按无域名处理。
        case noHost
    }

    /// 解析 TLS ClientHello 的 server_name。data 是 TCP 载荷从头累计的字节。
    public static func tlsServerName(_ data: Data) -> Verdict {
        let b = [UInt8](data)
        guard b.count >= 5 else { return .needMore }
        // TLS 记录层：handshake(22)，版本 0x03xx
        guard b[0] == 22, b[1] == 0x03 else { return .noHost }
        let recordLength = Int(b[3]) << 8 | Int(b[4])
        guard recordLength > 0, recordLength <= 65535 else { return .noHost }
        guard b.count >= 5 + recordLength else { return .needMore }
        var p = 5
        let end = 5 + recordLength
        // Handshake 头：ClientHello(1) + 3 字节长度
        guard p + 4 <= end, b[p] == 1 else { return .noHost }
        let hsLength = Int(b[p + 1]) << 16 | Int(b[p + 2]) << 8 | Int(b[p + 3])
        p += 4
        guard p + hsLength <= end + 0 else { return .noHost }
        let hsEnd = min(end, p + hsLength)
        // client_version(2) + random(32)
        guard p + 34 <= hsEnd else { return .noHost }
        p += 34
        // session_id
        guard p < hsEnd else { return .noHost }
        let sessionLength = Int(b[p]); p += 1 + sessionLength
        // cipher_suites
        guard p + 2 <= hsEnd else { return .noHost }
        let cipherLength = Int(b[p]) << 8 | Int(b[p + 1]); p += 2 + cipherLength
        // compression_methods
        guard p < hsEnd else { return .noHost }
        let compressionLength = Int(b[p]); p += 1 + compressionLength
        // extensions
        guard p + 2 <= hsEnd else { return .noHost }
        let extensionsLength = Int(b[p]) << 8 | Int(b[p + 1]); p += 2
        let extensionsEnd = min(hsEnd, p + extensionsLength)
        while p + 4 <= extensionsEnd {
            let type = Int(b[p]) << 8 | Int(b[p + 1])
            let length = Int(b[p + 2]) << 8 | Int(b[p + 3])
            p += 4
            guard p + length <= extensionsEnd else { return .noHost }
            if type == 0 { // server_name
                return parseServerNameExtension(Array(b[p..<(p + length)]))
            }
            p += length
        }
        return .noHost
    }

    private static func parseServerNameExtension(_ b: [UInt8]) -> Verdict {
        // ServerNameList: 2 字节总长，然后每条 name_type(1)+2 字节长+名字
        guard b.count >= 2 else { return .noHost }
        var p = 2
        while p + 3 <= b.count {
            let nameType = b[p]
            let length = Int(b[p + 1]) << 8 | Int(b[p + 2])
            p += 3
            guard p + length <= b.count else { return .noHost }
            if nameType == 0, length > 0 {
                let name = String(bytes: b[p..<(p + length)], encoding: .utf8)?
                    .lowercased().trimmingCharacters(in: .whitespaces)
                if let name, !name.isEmpty { return .host(name) }
                return .noHost
            }
            p += length
        }
        return .noHost
    }

    private static let httpMethods = ["GET ", "POST ", "PUT ", "DELETE ", "HEAD ",
                                      "OPTIONS ", "PATCH ", "CONNECT "]

    /// 解析 HTTP/1.x 请求的 Host 头。data 是 TCP 载荷从头累计的字节。
    public static func httpHost(_ data: Data) -> Verdict {
        guard let text = String(data: data.prefix(8192), encoding: .utf8) else {
            return data.count >= 8192 ? .noHost : .needMore
        }
        guard httpMethods.contains(where: { text.hasPrefix($0) }) else {
            // 方法还没收全时等一等，明显不是 HTTP 就放弃。
            return text.count < 8 ? .needMore : .noHost
        }
        guard let headerEnd = text.range(of: "\r\n\r\n") else {
            return data.count >= 8192 ? .noHost : .needMore
        }
        let headers = text[..<headerEnd.lowerBound]
        for line in headers.split(separator: "\r\n").dropFirst() {
            let parts = line.split(separator: ":", maxSplits: 1)
            guard parts.count == 2,
                  parts[0].trimmingCharacters(in: .whitespaces).lowercased() == "host" else { continue }
            var host = parts[1].trimmingCharacters(in: .whitespaces).lowercased()
            if let colon = host.lastIndex(of: ":"), !host.hasSuffix("]") {
                host = String(host[..<colon])
            }
            return host.isEmpty ? .noHost : .host(host)
        }
        return .noHost
    }

    /// 按端口选解析方式：443 看 SNI，80 看 Host，其余不窥探。
    public static func verdict(port: UInt16, data: Data) -> Verdict {
        switch port {
        case 443: return tlsServerName(data)
        case 80: return httpHost(data)
        default: return .noHost
        }
    }
}
