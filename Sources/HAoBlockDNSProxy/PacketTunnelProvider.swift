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
    private var responseMode = "nxdomain"
    private var loadedRulesVersion: Double = 0
    /// 全流量模式引擎；dns 模式为 nil。
    private var fullTunnel: FullTunnelEngine?
    private var tunnelMode = "dns"
    private var lastReloadCheck = Date.distantPast
    /// 普通 DNS 竞速的备用上游：主上游慢/挂时谁先答用谁。
    private static let backupUpstream = "119.29.29.29"
    /// DoH 主机名解析的兜底明文上游，防查询绕回隧道死循环。
    private static let bootstrapUpstream = "223.5.5.5"

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        stopped = false
        // 上游 DNS：App 下发的配置优先，读不到就读共享区（默认 223.5.5.5）。
        if let proto = protocolConfiguration as? NETunnelProviderProtocol,
           let dns = proto.providerConfiguration?["upstreamDNS"] as? String,
           !dns.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            upstream = dns
        } else {
            upstream = SharedStore.loadUpstreamDNS()
        }
        if let proto = protocolConfiguration as? NETunnelProviderProtocol,
           let mode = proto.providerConfiguration?["responseMode"] as? String {
            responseMode = mode
        } else {
            responseMode = SharedStore.responseMode
        }
        if let proto = protocolConfiguration as? NETunnelProviderProtocol,
           let mode = proto.providerConfiguration?["tunnelMode"] as? String {
            tunnelMode = mode
        } else {
            tunnelMode = SharedStore.tunnelMode
        }
        loadedRulesVersion = SharedStore.rulesVersion
        rules = RuleEngine.loadEffectiveRules()
        if rules.blocked.isEmpty {
            log.error("Effective blocklist is empty; only custom rules apply")
        }
        let full = tunnelMode == "full"
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "10.8.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["10.8.0.2"], subnetMasks: ["255.255.255.255"])
        if full {
            // 全流量：默认路由进隧道，TCP 按 SNI/Host 过滤、UDP 转发。
            ipv4.includedRoutes = [NEIPv4Route.default()]
            settings.mtu = 1400
        } else {
            // 只接 DNS：只加一条去往假 DNS 地址的路由，其余流量直连。
            ipv4.includedRoutes = [NEIPv4Route(destinationAddress: "10.8.0.1", subnetMask: "255.255.255.255")]
        }
        settings.ipv4Settings = ipv4
        // IPv6 同理：dns 模式只接假 DNS 地址一条路由（防 IPv6 网络下
        // 系统改用路由器下发的 IPv6 DNS 绕开拦截）；full 模式默认路由。
        let ipv6 = NEIPv6Settings(addresses: ["fd00:8808::2"], networkPrefixLengths: [128])
        ipv6.includedRoutes = full
            ? [NEIPv6Route.default()]
            : [NEIPv6Route(destinationAddress: "fd00:8808::1", networkPrefixLength: 128)]
        settings.ipv6Settings = ipv6
        let dns = NEDNSSettings(servers: ["10.8.0.1", "fd00:8808::1"])
        dns.matchDomains = [""]
        settings.dnsSettings = dns
        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self else { return }
            if let error {
                self.log.error("setTunnelNetworkSettings failed: \(error.localizedDescription)")
                completionHandler(error)
                return
            }
            self.log.info("Packet tunnel started: \(self.rules.blocked.count) blocked, \(self.rules.allowed.count) allowed, upstream \(self.upstream), mode \(self.tunnelMode)")
            if self.tunnelMode == "full" {
                let engine = FullTunnelEngine(
                    queue: self.workQueue,
                    writePacket: { [weak self] packet, proto in self?.writePacket(packet, protocolNumber: proto) },
                    rulesProvider: { [weak self] in self?.rules ?? RuleEngine() },
                    onBlocked: { [weak self] host in
                        self?.stats.recordQuery()
                        self?.stats.recordBlocked(name: host)
                    })
                self.fullTunnel = engine
                engine.start()
            }
            self.readLoop()
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        stopped = true
        fullTunnel?.stop()
        fullTunnel = nil
        stats.flush()
        completionHandler()
    }

    // MARK: - 读包循环

    private func readLoop() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self, !self.stopped else { return }
            self.maybeReloadRules()
            for (packet, proto) in zip(packets, protocols) {
                if self.fullTunnel != nil {
                    // 全流量引擎的状态只在 workQueue 上动，避免竞态。
                    self.workQueue.async { self.handlePacket(packet, protocolNumber: proto) }
                } else {
                    self.handlePacket(packet, protocolNumber: proto)
                }
            }
            self.readLoop()
        }
    }

    private func handlePacket(_ packet: Data, protocolNumber: NSNumber) {
        if let first = packet.first, first >> 4 == 6 {
            handlePacket6(packet, protocolNumber: protocolNumber)
            return
        }
        guard let ip = PacketBuilder.parseIPv4(packet) else { return }
        if fullTunnel == nil {
            // dns 模式：隧道里只应有发往本机 DNS 地址的包，别的丢弃。
            guard ip.destinationAddress == PacketBuilder.tunnelDNSAddress else { return }
        }
        if ip.protocolNumber == PacketBuilder.ipProtocolUDP,
           let udp = PacketBuilder.parseUDP(ip.payload),
           udp.destinationPort == PacketBuilder.dnsPort {
            // 全流量模式下应用自带 DNS（发往 8.8.8.8 等）也一并拦截回答。
            answerUDPQuery(packet: packet, udp: udp, protocolNumber: protocolNumber)
        } else if ip.protocolNumber == PacketBuilder.ipProtocolTCP,
                  let tcp = PacketBuilder.parseTCP(ip.payload),
                  tcp.destinationPort == PacketBuilder.dnsPort {
            // TCP DNS：回 RST 让解析器快速失败回落 UDP；构造不出来就直接丢弃。
            if let rst = PacketBuilder.buildTCPRST(requestPacket: packet) {
                writePacket(rst, protocolNumber: protocolNumber)
            }
        } else if let fullTunnel {
            fullTunnel.handle(packet: packet, protocolNumber: protocolNumber)
        }
        // dns 模式其余进隧道的包一律丢弃。
    }

    /// IPv6 版同上：只处理发往假 DNS 地址的 UDP/TCP 53，其余丢弃。
    private func handlePacket6(_ packet: Data, protocolNumber: NSNumber) {
        guard let ip = PacketBuilder.parseIPv6(packet) else { return }
        if fullTunnel == nil {
            guard ip.destinationAddress == PacketBuilder.tunnelDNSAddress6 else { return }
        }
        if ip.nextHeader == PacketBuilder.ipProtocolUDP,
           let udp = PacketBuilder.parseUDP(ip.payload),
           udp.destinationPort == PacketBuilder.dnsPort {
            answerUDPQuery(packet: packet, udp: udp, protocolNumber: protocolNumber)
        } else if ip.nextHeader == PacketBuilder.ipProtocolTCP,
                  let tcp = PacketBuilder.parseTCP(ip.payload),
                  tcp.destinationPort == PacketBuilder.dnsPort {
            if let rst = PacketBuilder.buildTCPRST(requestPacket: packet) {
                writePacket(rst, protocolNumber: protocolNumber)
            }
        } else if let fullTunnel {
            fullTunnel.handle(packet: packet, protocolNumber: protocolNumber)
        }
    }

    private func writePacket(_ packet: Data, protocolNumber: NSNumber) {
        guard !stopped else { return }
        _ = packetFlow.writePackets([packet], withProtocols: [protocolNumber])
    }

    /// App 改了规则/设置会 bump 版本戳；每 15 秒查一次，变了热重载，
    /// 不用重启隧道。应用组被剥时版本戳读不到（恒为 0），不误触发。
    private func maybeReloadRules() {
        let now = Date()
        guard now.timeIntervalSince(lastReloadCheck) >= 15 else { return }
        lastReloadCheck = now
        let version = SharedStore.rulesVersion
        guard version != 0, version != loadedRulesVersion else { return }
        loadedRulesVersion = version
        rules = RuleEngine.loadEffectiveRules()
        upstream = SharedStore.loadUpstreamDNS()
        responseMode = SharedStore.responseMode
        log.info("Rules hot-reloaded: \(self.rules.blocked.count) blocked, upstream \(self.upstream)")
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
            let blockedResponse = responseMode == "zero"
                ? DNSMessage.buildZeroResponse(for: udp.payload, question: question)
                : DNSMessage.buildNXDOMAINResponse(for: udp.payload, question: question)
            if let response = blockedResponse,
               let reply = PacketBuilder.buildUDPResponse(requestPacket: packet, dnsPayload: response) {
                writePacket(reply, protocolNumber: protocolNumber)
            }
            return
        }
        forwardUDP(packet: packet, query: udp.payload, question: question, protocolNumber: protocolNumber)
    }

    /// 转发入口：上游是 https 地址走 DoH；是 IP 走明文 UDP 竞速
    /// （主上游 + 备用上游谁先答用谁）。DoH 主机名本身的查询走
    /// 明文兜底，防止解析 DoH 地址时绕回隧道死循环。
    private func forwardUDP(packet: Data, query: Data, question: DNSQuestion?, protocolNumber: NSNumber) {
        let isDoHHost = question.map { RuleEngine.dohExemptDomains.contains($0.name) } ?? false
        if upstream.hasPrefix("https://"), !isDoHHost, let url = URL(string: upstream) {
            forwardDoH(url: url, packet: packet, query: query, question: question, protocolNumber: protocolNumber)
            return
        }
        let primary = upstream.hasPrefix("https://") ? Self.bootstrapUpstream : upstream
        var servers = [primary]
        if primary != Self.backupUpstream { servers.append(Self.backupUpstream) }
        forwardPlain(servers: servers, packet: packet, query: query, question: question, protocolNumber: protocolNumber)
    }

    /// DoH（RFC 8484）：POST application/dns-message。失败回 SERVFAIL，
    /// 不悄悄降级明文——选了加密就不该被偷偷改回明文。
    private func forwardDoH(url: URL, packet: Data, query: Data, question: DNSQuestion?, protocolNumber: NSNumber) {
        var request = URLRequest(url: url, timeoutInterval: 5)
        request.httpMethod = "POST"
        request.httpBody = query
        request.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
        request.setValue("application/dns-message", forHTTPHeaderField: "Accept")
        let task = URLSession.shared.dataTask(with: request) { [weak self] data, response, _ in
            guard let self, !self.stopped else { return }
            let ok = (response as? HTTPURLResponse).map { (200..<300).contains($0.statusCode) } ?? false
            if ok, let data, !data.isEmpty,
               let reply = PacketBuilder.buildUDPResponse(requestPacket: packet, dnsPayload: data) {
                self.writePacket(reply, protocolNumber: protocolNumber)
            } else if let question,
                      let servfail = DNSMessage.buildSERVFAILResponse(for: query, question: question),
                      let reply = PacketBuilder.buildUDPResponse(requestPacket: packet, dnsPayload: servfail) {
                self.writePacket(reply, protocolNumber: protocolNumber)
            }
        }
        task.resume()
    }

    /// 明文转发：每个上游一个独立 UDP 连接竞速，第一个应答生效，
    /// 其余取消；5 秒都没答回 SERVFAIL。
    private func forwardPlain(servers: [String], packet: Data, query: Data, question: DNSQuestion?, protocolNumber: NSNumber) {
        var responded = false
        var connections: [NWConnection] = []
        func finish(_ payload: Data?) {
            guard !responded else { return }
            responded = true
            if let payload,
               let reply = PacketBuilder.buildUDPResponse(requestPacket: packet, dnsPayload: payload) {
                writePacket(reply, protocolNumber: protocolNumber)
            } else if payload == nil, let question,
                      let servfail = DNSMessage.buildSERVFAILResponse(for: query, question: question),
                      let reply = PacketBuilder.buildUDPResponse(requestPacket: packet, dnsPayload: servfail) {
                writePacket(reply, protocolNumber: protocolNumber)
            }
            connections.forEach { $0.cancel() }
        }
        let timeout = DispatchWorkItem { finish(nil) }
        workQueue.asyncAfter(deadline: .now() + 5, execute: timeout)
        for server in servers {
            let connection = NWConnection(host: NWEndpoint.Host(server), port: 53, using: .udp)
            connections.append(connection)
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    connection.send(content: query, completion: .contentProcessed { _ in })
                    connection.receiveMessage { content, _, _, _ in
                        if let content {
                            timeout.cancel()
                            finish(content)
                        }
                    }
                case .failed:
                    // 一个上游挂了不算全挂，等另一个或超时。
                    break
                default:
                    break
                }
            }
            connection.start(queue: workQueue)
        }
    }
}
