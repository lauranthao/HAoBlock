import Foundation
import Network

/// 全流量模式引擎：所有流量进隧道后在本机终结 TCP/UDP，再用扩展自己的
/// 连接转发出去（扩展自身的连接不进隧道）。TCP 443 看 TLS SNI、80 看
/// Host 头，命中广告规则直接 RST 断开；其余原样转发，不解密。
/// UDP 443（QUIC）直接丢弃，逼应用回落 TCP，SNI 才看得见；
/// UDP DNS 不走这里，由 PacketTunnelProvider 先行拦截回答。
///
/// 这是用户态 TCP 终结的简化实现：无窗口缩放（通告 65535）、
/// 无 SACK、重传靠超时与重复 ACK。够日常刷应用，测速类大流量
/// 可能不如直连。ICMP 不转发（ping 不通）。
final class FullTunnelEngine {
    typealias WritePacket = (Data, NSNumber) -> Void

    private let queue: DispatchQueue
    private let writePacket: WritePacket
    private let rulesProvider: () -> RuleEngine
    private let onBlocked: (String) -> Void
    private var tcpFlows: [FlowKey: TCPFlow] = [:]
    private var udpFlows: [FlowKey: UDPFlow] = [:]
    private var timer: DispatchSourceTimer?
    private(set) var stopped = false

    private static let maxTCPFlows = 512
    private static let maxUDPFlows = 256
    private static let mss = 1200

    init(queue: DispatchQueue, writePacket: @escaping WritePacket,
         rulesProvider: @escaping () -> RuleEngine,
         onBlocked: @escaping (String) -> Void) {
        self.queue = queue
        self.writePacket = writePacket
        self.rulesProvider = rulesProvider
        self.onBlocked = onBlocked
    }

    func start() {
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + 1, repeating: 1)
        t.setEventHandler { [weak self] in self?.tick() }
        t.resume()
        timer = t
    }

    func stop() {
        stopped = true
        timer?.cancel()
        timer = nil
        tcpFlows.values.forEach { $0.connection?.cancel() }
        udpFlows.values.forEach { $0.connection.cancel() }
        tcpFlows.removeAll()
        udpFlows.removeAll()
    }

    // MARK: - 入口（调用方已处理 DNS，其余包都到这里）

    func handle(packet: Data, protocolNumber: NSNumber) {
        guard !stopped else { return }
        if let first = packet.first, first >> 4 == 6 {
            handle6(packet, protocolNumber: protocolNumber)
        } else {
            handle4(packet, protocolNumber: protocolNumber)
        }
    }

    private func handle4(_ packet: Data, protocolNumber: NSNumber) {
        guard let ip = PacketBuilder.parseIPv4(packet) else { return }
        let src = PacketBuilder.ipv4AddressString(ip.sourceAddress)
        let dst = PacketBuilder.ipv4AddressString(ip.destinationAddress)
        if ip.protocolNumber == PacketBuilder.ipProtocolTCP,
           let tcp = PacketBuilder.parseTCP(ip.payload) {
            let key = FlowKey(v6: false, src: src, dst: dst,
                              srcPort: tcp.sourcePort, dstPort: tcp.destinationPort, proto: 6)
            handleTCP(key: key, tcp: tcp, protocolNumber: protocolNumber,
                      addr4: (ip.sourceAddress, ip.destinationAddress), addr6: nil)
        } else if ip.protocolNumber == PacketBuilder.ipProtocolUDP,
                  let udp = PacketBuilder.parseUDP(ip.payload) {
            let key = FlowKey(v6: false, src: src, dst: dst,
                              srcPort: udp.sourcePort, dstPort: udp.destinationPort, proto: 17)
            handleUDP(key: key, udp: udp, protocolNumber: protocolNumber,
                      addr4: (ip.sourceAddress, ip.destinationAddress), addr6: nil)
        }
        // ICMP 等其余协议丢弃。
    }

    private func handle6(_ packet: Data, protocolNumber: NSNumber) {
        guard let ip = PacketBuilder.parseIPv6(packet) else { return }
        let src = Self.ipv6String(ip.sourceAddress)
        let dst = Self.ipv6String(ip.destinationAddress)
        if ip.nextHeader == PacketBuilder.ipProtocolTCP,
           let tcp = PacketBuilder.parseTCP(ip.payload) {
            let key = FlowKey(v6: true, src: src, dst: dst,
                              srcPort: tcp.sourcePort, dstPort: tcp.destinationPort, proto: 6)
            handleTCP(key: key, tcp: tcp, protocolNumber: protocolNumber,
                      addr4: nil, addr6: (ip.sourceAddress, ip.destinationAddress))
        } else if ip.nextHeader == PacketBuilder.ipProtocolUDP,
                  let udp = PacketBuilder.parseUDP(ip.payload) {
            let key = FlowKey(v6: true, src: src, dst: dst,
                              srcPort: udp.sourcePort, dstPort: udp.destinationPort, proto: 17)
            handleUDP(key: key, udp: udp, protocolNumber: protocolNumber,
                      addr4: nil, addr6: (ip.sourceAddress, ip.destinationAddress))
        }
    }

    static func ipv6String(_ bytes: [UInt8]) -> String {
        guard bytes.count == 16 else { return "::" }
        var groups: [String] = []
        for i in stride(from: 0, to: 16, by: 2) {
            groups.append(String(format: "%x", (UInt16(bytes[i]) << 8) | UInt16(bytes[i + 1])))
        }
        return groups.joined(separator: ":")
    }

    // MARK: - UDP 转发（NAT）

    private func handleUDP(key: FlowKey, udp: PacketBuilder.UDPInfo, protocolNumber: NSNumber,
                           addr4: (UInt32, UInt32)?, addr6: ([UInt8], [UInt8])?) {
        // QUIC 丢弃，逼应用回落 TCP 走 SNI 过滤。
        if key.dstPort == 443 { return }
        if let flow = udpFlows[key] {
            flow.lastActivity = Date()
            flow.connection.send(content: udp.payload, completion: .contentProcessed { _ in })
            return
        }
        guard udpFlows.count < Self.maxUDPFlows else { return }
        let connection = NWConnection(host: NWEndpoint.Host(key.dst),
                                      port: NWEndpoint.Port(rawValue: key.dstPort) ?? 53,
                                      using: .udp)
        let flow = UDPFlow(key: key, connection: connection, protocolNumber: protocolNumber,
                           addr4: addr4, addr6: addr6)
        udpFlows[key] = flow
        connection.stateUpdateHandler = { [weak self, weak flow] state in
            guard let self, let flow else { return }
            switch state {
            case .ready:
                connection.send(content: udp.payload, completion: .contentProcessed { _ in })
                self.udpReceive(flow)
            case .failed, .cancelled:
                self.udpFlows[key] = nil
            default:
                break
            }
        }
        connection.start(queue: queue)
    }

    private func udpReceive(_ flow: UDPFlow) {
        flow.connection.receiveMessage { [weak self, weak flow] content, _, _, error in
            guard let self, let flow, !self.stopped else { return }
            if let content, !content.isEmpty {
                flow.lastActivity = Date()
                let packet: Data
                if let (client, server) = flow.addr4 {
                    packet = PacketBuilder.buildIPv4UDPPacket(
                        sourceAddress: server, destinationAddress: client,
                        sourcePort: flow.key.dstPort, destinationPort: flow.key.srcPort,
                        payload: content)
                } else if let (client, server) = flow.addr6 {
                    packet = PacketBuilder.buildIPv6UDPPacket(
                        sourceAddress: server, destinationAddress: client,
                        sourcePort: flow.key.dstPort, destinationPort: flow.key.srcPort,
                        payload: content)
                } else {
                    return
                }
                self.writePacket(packet, flow.protocolNumber)
            }
            if error == nil {
                self.udpReceive(flow)
            } else {
                flow.connection.cancel()
                self.udpFlows[flow.key] = nil
            }
        }
    }

    // MARK: - TCP 终结与转发

    private func handleTCP(key: FlowKey, tcp: PacketBuilder.TCPInfo, protocolNumber: NSNumber,
                           addr4: (UInt32, UInt32)?, addr6: ([UInt8], [UInt8])?) {
        let isSYN = tcp.flags & PacketBuilder.tcpFlagSYN != 0
        let isACK = tcp.flags & PacketBuilder.tcpFlagACK != 0
        if isSYN && !isACK {
            guard tcpFlows[key] == nil, tcpFlows.count < Self.maxTCPFlows else {
                if tcpFlows[key] != nil { sendSynAck(tcpFlows[key]!) }
                return
            }
            let flow = TCPFlow(key: key, protocolNumber: protocolNumber, addr4: addr4, addr6: addr6,
                               clientISN: tcp.sequenceNumber)
            flow.clientWindow = tcp.window
            tcpFlows[key] = flow
            sendSynAck(flow)
            return
        }
        guard let flow = tcpFlows[key] else {
            // 没有状态的包（隧道重启后旧连接等）：回 RST 让应用重连。
            sendRST(key: key, tcp: tcp, protocolNumber: protocolNumber, addr4: addr4, addr6: addr6)
            return
        }
        flow.lastActivity = Date()
        flow.clientWindow = tcp.window
        if tcp.flags & PacketBuilder.tcpFlagRST != 0 {
            closeFlow(flow, rst: false)
            return
        }
        if isACK {
            let ack = tcp.acknowledgmentNumber
            if Self.seqAfter(ack, flow.clientAcked) && !Self.seqAfter(ack, flow.serverNext) {
                let advanced = Int(ack &- flow.clientAcked)
                flow.clientAcked = ack
                flow.dupAckCount = 0
                if advanced > 0, flow.unacked.count >= advanced {
                    flow.unacked.removeFirst(advanced)
                }
                flushToClient(flow)
            } else if ack == flow.clientAcked, !flow.unacked.isEmpty {
                flow.dupAckCount += 1
                if flow.dupAckCount >= 3 {
                    flow.dupAckCount = 0
                    retransmit(flow)
                }
            }
        }
        if !flow.established {
            // SYN-ACK 的 ACK 到达即建连完成。
            if isACK, tcp.acknowledgmentNumber == flow.serverISN &+ 1 {
                flow.established = true
                if key.dstPort != 80 && key.dstPort != 443 {
                    startRelay(flow)
                }
            } else {
                return
            }
        }
        // 客户端数据：按序拼流，乱序先缓存。
        if !tcp.payload.isEmpty {
            ingestClientData(flow, seq: tcp.sequenceNumber, payload: tcp.payload)
        }
        if tcp.flags & PacketBuilder.tcpFlagFIN != 0 {
            let finSeq = tcp.sequenceNumber &+ UInt32(tcp.payload.count)
            if finSeq == flow.clientNext {
                flow.clientNext = finSeq &+ 1
                flow.finFromClient = true
                sendAck(flow)
                if flow.relaying, let connection = flow.connection {
                    connection.send(content: nil, contentContext: .finalMessage,
                                    isComplete: true, completion: .contentProcessed { _ in })
                }
                maybeFinish(flow)
            }
        }
    }

    private func ingestClientData(_ flow: TCPFlow, seq: UInt32, payload: Data) {
        var seq = seq
        var payload = payload
        if Self.seqAfter(flow.clientNext, seq) {
            // 全部或部分是重传：切掉已收到的部分。
            let overlap = Int(flow.clientNext &- seq)
            guard overlap < payload.count else {
                sendAck(flow)
                return
            }
            payload = payload.dropFirst(overlap)
            seq = flow.clientNext
        }
        if seq == flow.clientNext {
            flow.clientNext = seq &+ UInt32(payload.count)
            acceptClientStream(flow, payload)
            // 拼上之前乱序缓存的段。
            while let next = flow.outOfOrder.removeValue(forKey: flow.clientNext) {
                flow.clientNext = flow.clientNext &+ UInt32(next.count)
                acceptClientStream(flow, next)
            }
            sendAck(flow)
        } else if flow.outOfOrder.count < 64 {
            flow.outOfOrder[seq] = payload
            sendAck(flow) // 重复 ACK 催重传
        }
    }

    /// 收到一段按序的客户端字节流：未决断时先攒着看 SNI/Host。
    private func acceptClientStream(_ flow: TCPFlow, _ data: Data) {
        if flow.relaying {
            flow.connection?.send(content: data, completion: .contentProcessed { _ in })
            return
        }
        flow.pending.append(data)
        if flow.key.dstPort == 80 || flow.key.dstPort == 443 {
            switch SNIParser.verdict(port: flow.key.dstPort, data: flow.pending) {
            case .needMore:
                if flow.pending.count > 16384 { startRelay(flow) }
            case .host(let host):
                flow.host = host
                if rulesProvider().isBlocked(host) {
                    onBlocked(host)
                    closeFlow(flow, rst: true)
                } else {
                    startRelay(flow)
                }
            case .noHost:
                startRelay(flow)
            }
        }
    }

    private func startRelay(_ flow: TCPFlow) {
        guard !flow.relaying, !flow.closed else { return }
        flow.relaying = true
        let connection = NWConnection(host: NWEndpoint.Host(flow.key.dst),
                                      port: NWEndpoint.Port(rawValue: flow.key.dstPort) ?? 443,
                                      using: .tcp)
        flow.connection = connection
        connection.stateUpdateHandler = { [weak self, weak flow] state in
            guard let self, let flow, !flow.closed else { return }
            switch state {
            case .ready:
                if !flow.pending.isEmpty {
                    connection.send(content: flow.pending, completion: .contentProcessed { _ in })
                    flow.pending = Data()
                }
                if flow.finFromClient {
                    connection.send(content: nil, contentContext: .finalMessage,
                                    isComplete: true, completion: .contentProcessed { _ in })
                }
                self.tcpReceive(flow)
            case .failed:
                self.closeFlow(flow, rst: true)
            default:
                break
            }
        }
        connection.start(queue: queue)
    }

    private func tcpReceive(_ flow: TCPFlow) {
        flow.connection?.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self, weak flow] content, _, isComplete, error in
            guard let self, let flow, !flow.closed else { return }
            if let content, !content.isEmpty {
                flow.lastActivity = Date()
                flow.sendBuffer.append(content)
                self.flushToClient(flow)
            }
            if isComplete || error != nil {
                flow.finFromServer = true
                self.flushToClient(flow)
                self.maybeFinish(flow)
            } else {
                self.tcpReceive(flow)
            }
        }
    }

    /// 把服务器数据按 MSS 切段发给客户端，受客户端窗口约束。
    private func flushToClient(_ flow: TCPFlow) {
        guard !flow.closed else { return }
        while !flow.sendBuffer.isEmpty {
            let inFlight = Int(flow.serverNext &- flow.clientAcked)
            let window = max(0, Int(flow.clientWindow) - inFlight)
            guard window > 0 else { return }
            let chunk = min(Self.mss, window, flow.sendBuffer.count)
            let data = flow.sendBuffer.prefix(chunk)
            sendToClient(flow, flags: PacketBuilder.tcpFlagACK | PacketBuilder.tcpFlagPSH,
                         seq: flow.serverNext, payload: Data(data))
            flow.unacked.append(data)
            flow.serverNext = flow.serverNext &+ UInt32(chunk)
            flow.sendBuffer.removeFirst(chunk)
            flow.lastSentAt = Date()
        }
        if flow.finFromServer && !flow.finSent {
            flow.finSent = true
            sendToClient(flow, flags: PacketBuilder.tcpFlagFIN | PacketBuilder.tcpFlagACK,
                         seq: flow.serverNext, payload: Data())
            flow.serverNext = flow.serverNext &+ 1
            maybeFinish(flow)
        }
    }

    private func retransmit(_ flow: TCPFlow) {
        guard !flow.unacked.isEmpty else { return }
        var seq = flow.clientAcked
        var rest = flow.unacked
        while !rest.isEmpty {
            let chunk = min(Self.mss, rest.count)
            sendToClient(flow, flags: PacketBuilder.tcpFlagACK | PacketBuilder.tcpFlagPSH,
                         seq: seq, payload: Data(rest.prefix(chunk)))
            seq = seq &+ UInt32(chunk)
            rest.removeFirst(chunk)
        }
        flow.lastSentAt = Date()
    }

    private func maybeFinish(_ flow: TCPFlow) {
        if flow.finFromClient && flow.finSent {
            closeFlow(flow, rst: false)
        }
    }

    private func closeFlow(_ flow: TCPFlow, rst: Bool) {
        guard !flow.closed else { return }
        flow.closed = true
        if rst {
            sendToClient(flow, flags: PacketBuilder.tcpFlagRST | PacketBuilder.tcpFlagACK,
                         seq: flow.serverNext, payload: Data())
        }
        flow.connection?.cancel()
        tcpFlows[flow.key] = nil
    }

    // MARK: - 发包

    private func sendSynAck(_ flow: TCPFlow) {
        var options = Data([2, 4, UInt8(Self.mss >> 8), UInt8(Self.mss & 0xFF)])
        options.append(contentsOf: [1, 1, 1, 0]) // NOP 填充对齐
        sendToClient(flow, flags: PacketBuilder.tcpFlagSYN | PacketBuilder.tcpFlagACK,
                     seq: flow.serverISN, options: options, payload: Data())
    }

    private func sendAck(_ flow: TCPFlow) {
        sendToClient(flow, flags: PacketBuilder.tcpFlagACK, seq: flow.serverNext, payload: Data())
    }

    private func sendToClient(_ flow: TCPFlow, flags: UInt8, seq: UInt32,
                              options: Data = Data(), payload: Data) {
        let packet: Data
        if let (client, server) = flow.addr4 {
            packet = PacketBuilder.buildIPv4TCPPacket(
                sourceAddress: server, destinationAddress: client,
                sourcePort: flow.key.dstPort, destinationPort: flow.key.srcPort,
                sequenceNumber: seq, acknowledgmentNumber: flow.clientNext,
                flags: flags, window: 65535, options: options, payload: payload)
        } else if let (client, server) = flow.addr6 {
            packet = PacketBuilder.buildIPv6TCPPacket(
                sourceAddress: server, destinationAddress: client,
                sourcePort: flow.key.dstPort, destinationPort: flow.key.srcPort,
                sequenceNumber: seq, acknowledgmentNumber: flow.clientNext,
                flags: flags, window: 65535, options: options, payload: payload)
        } else {
            return
        }
        writePacket(packet, flow.protocolNumber)
    }

    private func sendRST(key: FlowKey, tcp: PacketBuilder.TCPInfo, protocolNumber: NSNumber,
                         addr4: (UInt32, UInt32)?, addr6: ([UInt8], [UInt8])?) {
        let seq = tcp.flags & PacketBuilder.tcpFlagACK != 0 ? tcp.acknowledgmentNumber : 0
        let ack = tcp.sequenceNumber &+ UInt32(tcp.payload.count)
            &+ (tcp.flags & PacketBuilder.tcpFlagSYN != 0 ? 1 : 0)
        let packet: Data
        if let (client, server) = addr4 {
            packet = PacketBuilder.buildIPv4TCPPacket(
                sourceAddress: server, destinationAddress: client,
                sourcePort: key.dstPort, destinationPort: key.srcPort,
                sequenceNumber: seq, acknowledgmentNumber: ack,
                flags: PacketBuilder.tcpFlagRST | PacketBuilder.tcpFlagACK,
                window: 0, payload: Data())
        } else if let (client, server) = addr6 {
            packet = PacketBuilder.buildIPv6TCPPacket(
                sourceAddress: server, destinationAddress: client,
                sourcePort: key.dstPort, destinationPort: key.srcPort,
                sequenceNumber: seq, acknowledgmentNumber: ack,
                flags: PacketBuilder.tcpFlagRST | PacketBuilder.tcpFlagACK,
                window: 0, payload: Data())
        } else {
            return
        }
        writePacket(packet, protocolNumber)
    }

    // MARK: - 定时清理与重传

    private func tick() {
        guard !stopped else { return }
        let now = Date()
        for flow in Array(tcpFlows.values) {
            if now.timeIntervalSince(flow.lastActivity) > 300 {
                closeFlow(flow, rst: true)
                continue
            }
            // SNI 一直凑不齐：1.5 秒后按无域名转发，别把连接晾死。
            if flow.established, !flow.relaying, !flow.pending.isEmpty,
               now.timeIntervalSince(flow.createdAt) > 1.5 {
                startRelay(flow)
            }
            if !flow.unacked.isEmpty, now.timeIntervalSince(flow.lastSentAt) > 1 {
                retransmit(flow)
            }
        }
        for flow in Array(udpFlows.values) where now.timeIntervalSince(flow.lastActivity) > 60 {
            flow.connection.cancel()
            udpFlows[flow.key] = nil
        }
    }

    /// 序号回绕比较：a 是否在 b 之后。
    static func seqAfter(_ a: UInt32, _ b: UInt32) -> Bool {
        Int32(bitPattern: a &- b) > 0
    }

    struct FlowKey: Hashable {
        let v6: Bool
        let src: String
        let dst: String
        let srcPort: UInt16
        let dstPort: UInt16
        let proto: UInt8
    }

    final class TCPFlow {
        let key: FlowKey
        let protocolNumber: NSNumber
        let addr4: (UInt32, UInt32)?
        let addr6: ([UInt8], [UInt8])?
        let serverISN: UInt32
        var clientNext: UInt32
        var serverNext: UInt32
        var clientAcked: UInt32
        var clientWindow: UInt16 = 65535
        var established = false
        var relaying = false
        var closed = false
        var host: String?
        var pending = Data()
        var outOfOrder: [UInt32: Data] = [:]
        var sendBuffer = Data()
        var unacked = Data()
        var dupAckCount = 0
        var finFromClient = false
        var finFromServer = false
        var finSent = false
        var connection: NWConnection?
        let createdAt = Date()
        var lastActivity = Date()
        var lastSentAt = Date()

        init(key: FlowKey, protocolNumber: NSNumber,
             addr4: (UInt32, UInt32)?, addr6: ([UInt8], [UInt8])?, clientISN: UInt32) {
            self.key = key
            self.protocolNumber = protocolNumber
            self.addr4 = addr4
            self.addr6 = addr6
            self.serverISN = UInt32.random(in: 0...UInt32.max)
            self.clientNext = clientISN &+ 1
            self.serverNext = serverISN &+ 1
            self.clientAcked = serverISN &+ 1
        }
    }

    final class UDPFlow {
        let key: FlowKey
        let connection: NWConnection
        let protocolNumber: NSNumber
        let addr4: (UInt32, UInt32)?
        let addr6: ([UInt8], [UInt8])?
        var lastActivity = Date()

        init(key: FlowKey, connection: NWConnection, protocolNumber: NSNumber,
             addr4: (UInt32, UInt32)?, addr6: ([UInt8], [UInt8])?) {
            self.key = key
            self.connection = connection
            self.protocolNumber = protocolNumber
            self.addr4 = addr4
            self.addr6 = addr6
        }
    }
}
