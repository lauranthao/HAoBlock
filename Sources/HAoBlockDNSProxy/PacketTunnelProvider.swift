import Foundation
import Network
import NetworkExtension
import os

/// 本机 VPN 隧道里的 DNS 拦截：系统只把发往隧道 DNS 地址（10.8.0.1）
/// 的查询送进隧道，其余流量直连，不经过任何服务器。
/// 命中规则的域名直接回 NXDOMAIN；其余原样转发到上游 DNS；
/// 转发失败回 SERVFAIL，不让客户端一直等。
/// TCP 53 的包回 RST，让解析器快速失败回落 UDP。
/// 不解密、不改写任何 HTTPS 内容，不读请求体。
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let log = Logger(subsystem: "com.haostudio.haoblock", category: "tunnel")
    private let workQueue = DispatchQueue(label: "com.haostudio.haoblock.tunnel", qos: .userInitiated)
    private var rules = RuleEngine()
    private var upstream = SharedStore.defaultUpstreamDNS
    private var stats = StatsRecorder()
    private var stopped = false

    override func startTunnel(options: [String: NEVPNProtocol]?, completionHandler: @escaping (Error?) -> Void) {
        stopped = false
        // 上游 DNS：App 下发的配置优先，读不到就读共享区（默认 223.5.5.5）。
        if let proto = protocolConfiguration as? NETunnelProviderProtocol,
           let dns = proto.providerConfiguration?["upstreamDNS"] as? String,
           !dns.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            upstream = dns
        } else {
            upstream = SharedStore.loadUpstreamDNS()
        }
        rules = RuleEngine.loadEffectiveRules()
        if rules.blocked.isEmpty {
            log.error("Effective blocklist is empty; only custom rules apply")
        }
        // 隧道只接 DNS：假 DNS 地址 10.8.0.1，本机地址 10.8.0.2/32，
        // 只加一条去往 10.8.0.1/32 的路由，其余流量直连。
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "10.8.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["10.8.0.2"], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [NEIPv4Route(destinationAddress: "10.8.0.1", subnetMask: "255.255.255.255")]
        settings.ipv4Settings = ipv4
        let dns = NEDNSSettings(servers: ["10.8.0.1"])
        dns.matchDomains = [""]
        settings.dnsSettings = dns
        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self else { return }
            if let error {
                self.log.error("setTunnelNetworkSettings failed: \(error.localizedDescription)")
                completionHandler(error)
                return
            }
            self.log.info("Packet tunnel started: \(self.rules.blocked.count) blocked, \(self.rules.allowed.count) allowed, upstream \(self.upstream)")
            self.readLoop()
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        stopped = true
        stats.flush()
        completionHandler()
    }

    // MARK: - 读包循环

    private func readLoop() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self, !self.stopped else { return }
            for (packet, proto) in zip(packets, protocols) {
                self.handlePacket(packet, protocolNumber: proto)
            }
            self.readLoop()
        }
    }

    private func handlePacket(_ packet: Data, protocolNumber: NSNumber) {
        guard let ip = PacketBuilder.parseIPv4(packet) else { return }
        // 隧道里只应有发往本机 DNS 地址的包；别的地址一律丢弃，绝不转发用户流量。
        guard ip.destinationAddress == PacketBuilder.tunnelDNSAddress else { return }
        if ip.protocolNumber == PacketBuilder.ipProtocolUDP,
           let udp = PacketBuilder.parseUDP(ip.payload),
           udp.destinationPort == PacketBuilder.dnsPort {
            answerUDPQuery(packet: packet, udp: udp, protocolNumber: protocolNumber)
        } else if ip.protocolNumber == PacketBuilder.ipProtocolTCP,
                  let tcp = PacketBuilder.parseTCP(ip.payload),
                  tcp.destinationPort == PacketBuilder.dnsPort {
            // TCP DNS：回 RST 让解析器快速失败回落 UDP；构造不出来就直接丢弃。
            if let rst = PacketBuilder.buildTCPRST(requestPacket: packet) {
                writePacket(rst, protocolNumber: protocolNumber)
            }
        }
        // 其余进隧道的包一律丢弃。
    }

    private func writePacket(_ packet: Data, protocolNumber: NSNumber) {
        guard !stopped else { return }
        _ = packetFlow.writePackets([packet], withProtocols: [protocolNumber])
    }

    // MARK: - UDP DNS

    private func answerUDPQuery(packet: Data, udp: PacketBuilder.UDPInfo, protocolNumber: NSNumber) {
        stats.recordQuery()
        guard let question = DNSMessage.parseQuestion(udp.payload) else {
            // 解析不了：原样转发，别断网。
            forwardUDP(packet: packet, query: udp.payload, question: nil, protocolNumber: protocolNumber)
            return
        }
        if rules.isBlocked(question.name) {
            stats.recordBlocked(name: question.name)
            if let response = DNSMessage.buildNXDOMAINResponse(for: udp.payload, question: question),
               let reply = PacketBuilder.buildUDPResponse(requestPacket: packet, dnsPayload: response) {
                writePacket(reply, protocolNumber: protocolNumber)
            }
            return
        }
        forwardUDP(packet: packet, query: udp.payload, question: question, protocolNumber: protocolNumber)
    }

    /// 每个查询一个独立的上游 UDP 连接，用完即弃；DNS 无状态，不需要复用。
    private func forwardUDP(packet: Data, query: Data, question: DNSQuestion?, protocolNumber: NSNumber) {
        let connection = NWConnection(host: NWEndpoint.Host(upstream), port: 53, using: .udp)
        // 两个回调（上游应答、超时）都在 workQueue 上跑，串行队列本身就是互斥。
        var responded = false
        let timeout = DispatchWorkItem { [weak self] in
            guard let self else { return }
            guard !responded else { return }
            responded = true
            if let question, let servfail = DNSMessage.buildSERVFAILResponse(for: query, question: question),
               let reply = PacketBuilder.buildUDPResponse(requestPacket: packet, dnsPayload: servfail) {
                self.writePacket(reply, protocolNumber: protocolNumber)
            }
            connection.cancel()
        }
        workQueue.asyncAfter(deadline: .now() + 5, execute: timeout)
        connection.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                connection.send(content: query, completion: .contentProcessed { _ in })
                connection.receiveMessage { content, _, _, _ in
                    timeout.cancel()
                    guard !responded else { return }
                    responded = true
                    if let content,
                       let reply = PacketBuilder.buildUDPResponse(requestPacket: packet, dnsPayload: content) {
                        self.writePacket(reply, protocolNumber: protocolNumber)
                    }
                    connection.cancel()
                }
            case .failed:
                timeout.cancel()
                guard !responded else { return }
                responded = true
                if let question, let servfail = DNSMessage.buildSERVFAILResponse(for: query, question: question),
                   let reply = PacketBuilder.buildUDPResponse(requestPacket: packet, dnsPayload: servfail) {
                    self.writePacket(reply, protocolNumber: protocolNumber)
                }
                connection.cancel()
            default:
                break
            }
        }
        connection.start(queue: workQueue)
    }
}
