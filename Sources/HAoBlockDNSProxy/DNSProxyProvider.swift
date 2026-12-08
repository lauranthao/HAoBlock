import Foundation
import Network
import NetworkExtension
import os

/// DNS 拦截扩展：接管全系统 DNS 查询（UDP 53 / TCP 53）。
/// 命中规则的域名直接回 NXDOMAIN；其余原样转发到客户端原本要用的
/// DNS 服务器；转发失败回 SERVFAIL，不让客户端一直等。
/// 不解密、不改写任何 HTTPS 内容，不读请求体。
final class DNSProxyProvider: NEDNSProxyProvider {
    private let log = Logger(subsystem: "com.haostudio.haoblock", category: "dnsproxy")
    private let workQueue = DispatchQueue(label: "com.haostudio.haoblock.dns", qos: .userInitiated)
    private var rules = RuleEngine()
    private var fallbackUpstream = "223.5.5.5"
    private var stats = StatsRecorder()
    private var stopped = false
    private var tcpHandlers: [ObjectIdentifier: TCPFlowHandler] = [:]

    override func startProxy(options: [String: Any]?, completionHandler: @escaping (Error?) -> Void) {
        stopped = false
        if let proto = protocolConfiguration as? NEDNSProxyProviderProtocol,
           let upstreams = proto.providerConfiguration?["upstreamDNS"] as? [String],
           let first = upstreams.first, !first.isEmpty {
            fallbackUpstream = first
        }
        let bundled = RuleEngine.loadBundledRules()
        let custom = SharedStore.loadCustomLists()
        rules = RuleEngine(blocked: bundled.union(custom.block), allowed: custom.allow)
        if bundled.isEmpty {
            log.error("Bundled blocklist is empty; only custom rules apply")
        }
        log.info("DNS proxy started: \(self.rules.blocked.count) blocked, \(self.rules.allowed.count) allowed")
        completionHandler(nil)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        stopped = true
        stats.flush()
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        if let udp = flow as? NEAppProxyUDPFlow {
            openUDP(udp) { [weak self] error in
                guard let self, error == nil else { return }
                self.readUDP(udp)
            }
            return true
        }
        if let tcp = flow as? NEAppProxyTCPFlow {
            tcp.open(withLocalEndpoint: nil) { [weak self] error in
                guard let self, error == nil else { return }
                let handler = TCPFlowHandler(
                    flow: tcp,
                    upstream: self.upstreamEndpoint(for: tcp),
                    rules: self.rules,
                    stats: self.stats
                )
                let id = ObjectIdentifier(handler)
                handler.onClose = { [weak self] in self?.tcpHandlers.removeValue(forKey: id) }
                self.tcpHandlers[id] = handler
                handler.start()
            }
            return true
        }
        return false
    }

    // MARK: - 打开流

    private func openUDP(_ flow: NEAppProxyUDPFlow, completion: @escaping (Error?) -> Void) {
        if let endpoint = flow.localFlowEndpoint {
            flow.open(withLocalFlowEndpoint: endpoint, completionHandler: completion)
        } else {
            flow.open(withLocalEndpoint: nil, completionHandler: completion)
        }
    }

    // MARK: - UDP

    private func readUDP(_ flow: NEAppProxyUDPFlow) {
        flow.readDatagrams { [weak self] datagrams, error in
            guard let self, !self.stopped else { return }
            if error != nil { return }
            guard let datagrams else { return }
            for (data, endpoint) in datagrams {
                self.answerUDPQuery(data, from: endpoint, flow: flow)
            }
            self.readUDP(flow)
        }
    }

    private func answerUDPQuery(_ data: Data, from endpoint: Network.NWEndpoint, flow: NEAppProxyUDPFlow) {
        stats.recordQuery()
        guard let question = DNSMessage.parseQuestion(data) else {
            // 解析不了：原样转发，别断网。
            forwardUDP(data, to: endpoint, flow: flow, question: nil)
            return
        }
        if rules.isBlocked(question.name) {
            stats.recordBlocked(name: question.name)
            if let response = DNSMessage.buildNXDOMAINResponse(for: data, question: question) {
                flow.writeDatagrams([(response, endpoint)]) { _ in }
            }
            return
        }
        forwardUDP(data, to: endpoint, flow: flow, question: question)
    }

    /// 每个查询一个独立的上游 UDP 连接，用完即弃；DNS 无状态，不需要复用。
    private func forwardUDP(_ data: Data, to endpoint: Network.NWEndpoint, flow: NEAppProxyUDPFlow, question: DNSQuestion?) {
        let (host, port) = upstreamEndpoint(for: endpoint)
        let connection = NWConnection(host: host, port: port, using: .udp)
        // 两个回调（上游应答、超时）都在 workQueue 上跑，串行队列本身就是互斥。
        var responded = false
        let timeout = DispatchWorkItem { [weak self] in
            guard let self else { return }
            guard !responded else { return }
            responded = true
            if let question, let servfail = DNSMessage.buildSERVFAILResponse(for: data, question: question) {
                flow.writeDatagrams([(servfail, endpoint)]) { _ in }
            }
            connection.cancel()
        }
        workQueue.asyncAfter(deadline: .now() + 5, execute: timeout)
        connection.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                connection.send(content: data, completion: .contentProcessed { _ in })
                connection.receiveMessage { content, _, _, _ in
                    timeout.cancel()
                    guard !responded else { return }
                    responded = true
                    if let content {
                        flow.writeDatagrams([(content, endpoint)]) { _ in }
                    }
                    connection.cancel()
                }
            case .failed:
                timeout.cancel()
                guard !responded else { return }
                responded = true
                if let question, let servfail = DNSMessage.buildSERVFAILResponse(for: data, question: question) {
                    flow.writeDatagrams([(servfail, endpoint)]) { _ in }
                }
                connection.cancel()
            default:
                break
            }
        }
        connection.start(queue: workQueue)
    }

    // MARK: - 上游选择

    /// 优先用客户端原本要用的 DNS 服务器（尊重用户网络配置）；
    /// 读不到就用内置上游。
    private func upstreamEndpoint(for endpoint: Network.NWEndpoint) -> (Network.NWEndpoint.Host, Network.NWEndpoint.Port) {
        if case let .hostPort(host, port) = endpoint {
            return (host, port)
        }
        return (Network.NWEndpoint.Host(fallbackUpstream), 53)
    }

    private func upstreamEndpoint(for flow: NEAppProxyTCPFlow) -> (Network.NWEndpoint.Host, Network.NWEndpoint.Port) {
        if let endpoint = flow.remoteFlowEndpoint {
            return upstreamEndpoint(for: endpoint)
        }
        return (Network.NWEndpoint.Host(fallbackUpstream), 53)
    }
}

/// DNS over TCP：一根流上是 2 字节长度前缀 + 报文的连续消息。
/// 命中规则的本地回 NXDOMAIN；其余走一根复用的上游 TCP 连接转发。
/// 出错就关流（客户端会重试，一般走 UDP），不断网。
private final class TCPFlowHandler {
    private let flow: NEAppProxyTCPFlow
    private let upstreamHost: Network.NWEndpoint.Host
    private let upstreamPort: Network.NWEndpoint.Port
    private let rules: RuleEngine
    private let stats: StatsRecorder
    private let queue = DispatchQueue(label: "com.haostudio.haoblock.tcp")
    private var readBuffer = Data()
    private var upstreamBuffer = Data()
    private var upstream: NWConnection?
    private var pendingMessages = 0
    private var flowReadClosed = false
    private var closed = false
    var onClose: (() -> Void)?

    init(flow: NEAppProxyTCPFlow, upstream: (Network.NWEndpoint.Host, Network.NWEndpoint.Port), rules: RuleEngine, stats: StatsRecorder) {
        self.flow = flow
        self.upstreamHost = upstream.0
        self.upstreamPort = upstream.1
        self.rules = rules
        self.stats = stats
    }

    func start() {
        readFromFlow()
    }

    private func readFromFlow() {
        flow.readData { [weak self] data, error in
            guard let self, !self.closed else { return }
            if error != nil {
                self.closeAll()
                return
            }
            guard let data, !data.isEmpty else {
                // 客户端关了写方向：不再读，等未答的查询答完再关。
                self.flowReadClosed = true
                self.closeIfDone()
                return
            }
            self.readBuffer.append(data)
            self.drainFlowBuffer()
            self.readFromFlow()
        }
    }

    private func drainFlowBuffer() {
        while true {
            guard readBuffer.count >= 2 else { return }
            let len = Int(readBuffer[0]) << 8 | Int(readBuffer[1])
            guard readBuffer.count >= 2 + len else { return }
            let message = Data(readBuffer[2..<(2 + len)])
            readBuffer.removeFirst(2 + len)
            answerTCPMessage(message)
        }
    }

    private func answerTCPMessage(_ message: Data) {
        stats.recordQuery()
        guard let question = DNSMessage.parseQuestion(message) else {
            forwardTCP(message)
            return
        }
        if rules.isBlocked(question.name) {
            stats.recordBlocked(name: question.name)
            if let response = DNSMessage.buildNXDOMAINResponse(for: message, question: question) {
                writeToFlow(response)
            }
            return
        }
        forwardTCP(message)
    }

    private func forwardTCP(_ message: Data) {
        connectUpstreamIfNeeded()
        guard let conn = upstream else { return }
        var framed = Data()
        framed.append(UInt8(message.count >> 8))
        framed.append(UInt8(message.count & 0xFF))
        framed.append(message)
        pendingMessages += 1
        conn.send(content: framed, completion: .contentProcessed { [weak self] error in
            if error != nil { self?.closeAll() }
        })
    }

    private func connectUpstreamIfNeeded() {
        guard upstream == nil else { return }
        let conn = NWConnection(host: upstreamHost, port: upstreamPort, using: .tcp)
        upstream = conn
        conn.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                self.receiveFromUpstream()
            case .failed:
                self.closeAll()
            default:
                break
            }
        }
        conn.start(queue: queue)
    }

    private func receiveFromUpstream() {
        guard let conn = upstream else { return }
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65535) { [weak self] data, _, isComplete, error in
            guard let self, !self.closed else { return }
            if let data, !data.isEmpty {
                self.upstreamBuffer.append(data)
                self.drainUpstreamBuffer()
            }
            if error != nil || isComplete {
                self.closeAll()
                return
            }
            self.receiveFromUpstream()
        }
    }

    private func drainUpstreamBuffer() {
        while true {
            guard upstreamBuffer.count >= 2 else { return }
            let len = Int(upstreamBuffer[0]) << 8 | Int(upstreamBuffer[1])
            guard upstreamBuffer.count >= 2 + len else { return }
            let message = Data(upstreamBuffer[2..<(2 + len)])
            upstreamBuffer.removeFirst(2 + len)
            pendingMessages = max(pendingMessages - 1, 0)
            writeToFlow(message)
            closeIfDone()
        }
    }

    private func writeToFlow(_ message: Data) {
        var framed = Data()
        framed.append(UInt8(message.count >> 8))
        framed.append(UInt8(message.count & 0xFF))
        framed.append(message)
        flow.write(framed) { [weak self] error in
            if error != nil { self?.closeAll() }
        }
    }

    private func closeIfDone() {
        if flowReadClosed && pendingMessages == 0 {
            closeAll()
        }
    }

    private func closeAll() {
        guard !closed else { return }
        closed = true
        upstream?.cancel()
        upstream = nil
        flow.closeReadWithError(nil)
        flow.closeWriteWithError(nil)
        onClose?()
    }
}
