import Foundation
import NetworkExtension

/// 管理 NETunnelProviderManager：一键开关、状态、错误。
/// 开关就是 startVPNTunnel / stopVPNTunnel；状态读
/// manager.connection.status，监听 NEVPNStatusDidChange 通知刷新。
/// 只有 connected 才算“已开启”：保存失败或启动失败时 isOn 必须回到
/// false，绝不显示“已开启”。
@MainActor
final class ProxyController: ObservableObject {
    @Published private(set) var isOn = false
    @Published private(set) var isBusy = false
    @Published private(set) var loaded = false
    @Published var errorMessage: String?

    private var manager = NETunnelProviderManager()
    private var statusObserver: NSObjectProtocol?
    /// 用户想要开着。重启隧道（规则改了）时用它守卫：
    /// 用户中途关了就不重开。
    private var wantsOn = false

    static let providerBundleIdentifier = "com.haostudio.haoblock.dnsproxy"

    /// 系统报错原文是英文的，界面只显示中文。NEVPNErrorDomain 的常见码
    /// 逐条翻译；没见过的只给中文通告加错误码，不贴英文原文。
    static func chineseMessage(for error: Error) -> String {
        let ns = error as NSError
        if ns.domain == "NEVPNErrorDomain" {
            switch ns.code {
            case 1: return "VPN 配置无效，启动失败"
            case 2: return "VPN 配置已被停用"
            case 3: return "VPN 连接失败，请检查网络后重试"
            case 4: return "VPN 配置已过期，请重新打开开关"
            case 5: return "VPN 配置读写失败，请重试"
            default: return "VPN 出现未知错误（错误码 \(ns.code)），请重试"
            }
        }
        let text = ns.localizedDescription
        if text.localizedCaseInsensitiveContains("denied")
            || text.localizedCaseInsensitiveContains("permission") {
            return "没有 VPN 权限，请在系统设置里允许 HAoBlock 添加 VPN 配置"
        }
        return "操作失败，请重试（错误码 \(ns.code)）"
    }

    func load() {
        // 隧道配置可能有多个（别的 App 也能建）：全读出来，按扩展
        // bundle ID 找我们自己的，找不到就新建一个。
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
            Task { @MainActor in
                guard let self else { return }
                self.loaded = true
                if let error {
                    self.errorMessage = ProxyController.chineseMessage(for: error)
                    return
                }
                if let existing = managers?.first(where: {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.providerBundleIdentifier
                }) {
                    self.manager = existing
                }
                // build 1 留下的旧配置（DNS 代理协议）要换成隧道协议再保存。
                if self.ensureTunnelProtocol() {
                    self.manager.saveToPreferences { [weak self] error in
                        Task { @MainActor in
                            if let error {
                                self?.errorMessage = ProxyController.chineseMessage(for: error)
                            }
                            self?.refreshStatus()
                        }
                    }
                }
                self.wantsOn = self.manager.connection.status == .connected
                    || self.manager.connection.status == .connecting
                    || self.manager.connection.status == .reasserting
                self.refreshStatus()
                if self.statusObserver == nil {
                    self.statusObserver = NotificationCenter.default.addObserver(
                        forName: NSNotification.Name.NEVPNStatusDidChange,
                        object: self.manager.connection,
                        queue: .main
                    ) { [weak self] _ in
                        Task { @MainActor in
                            self?.refreshStatus()
                        }
                    }
                }
            }
        }
    }

    /// 状态行文案。
    var statusText: String {
        switch manager.connection.status {
        case .connected:
            return "已开启"
        case .connecting, .reasserting:
            return "正在连接…"
        case .disconnecting:
            return "正在关闭…"
        case .disconnected, .invalid:
            return "已关闭"
        @unknown default:
            return "已关闭"
        }
    }

    func setOn(_ on: Bool) {
        guard loaded, !isBusy else { return }
        errorMessage = nil
        wantsOn = on
        _ = ensureTunnelProtocol()
        manager.isEnabled = on
        manager.saveToPreferences { [weak self] error in
            Task { @MainActor in
                guard let self else { return }
                if let error {
                    // 首次开启会在系统弹窗里问要不要允许添加 VPN 配置；
                    // 点“不允许”就会到这里。isOn 绝不提前置 true，
                    // refreshStatus 按真实连接状态回填。
                    self.errorMessage = ProxyController.chineseMessage(for: error)
                    self.wantsOn = false
                    self.refreshStatus()
                    return
                }
                if on {
                    self.startTunnel()
                } else {
                    self.stopTunnel()
                }
            }
        }
    }

    /// 规则改了要重启隧道才生效（扩展只在启动时读规则）。
    /// 先停，等 0.7 秒，重开前看一眼开关，用户中途关了就不重开。
    func applyRuleChanges() {
        guard loaded, manager.connection.status == .connected else { return }
        manager.connection.stopVPNTunnel()
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: 700_000_000)
            guard self.wantsOn, self.manager.connection.status == .disconnected else { return }
            self.startTunnel()
        }
    }

    /// 按需开关：按 Wi-Fi / 蜂窝 / 指定 Wi-Fi 自动开停隧道。
    /// always 时关掉按需，完全手动。保存后系统立即按规则判断。
    func applyOnDemand() {
        guard loaded else { return }
        let mode = SharedStore.onDemandMode
        switch mode {
        case "wifiOnly":
            let connect = NEOnDemandRuleConnect()
            connect.interfaceTypeMatch = .wiFi
            let disconnect = NEOnDemandRuleDisconnect()
            disconnect.interfaceTypeMatch = .cellular
            manager.onDemandRules = [connect, disconnect]
            manager.isOnDemandEnabled = true
            manager.isEnabled = true
        case "cellularOnly":
            let connect = NEOnDemandRuleConnect()
            connect.interfaceTypeMatch = .cellular
            let disconnect = NEOnDemandRuleDisconnect()
            disconnect.interfaceTypeMatch = .wiFi
            manager.onDemandRules = [connect, disconnect]
            manager.isOnDemandEnabled = true
            manager.isEnabled = true
        case "ssidOnly":
            let ssids = SharedStore.onDemandSSIDs.filter { !$0.isEmpty }
            guard !ssids.isEmpty else {
                manager.isOnDemandEnabled = false
                break
            }
            let connect = NEOnDemandRuleConnect()
            connect.interfaceTypeMatch = .wiFi
            connect.ssidMatch = ssids
            let disconnect = NEOnDemandRuleDisconnect()
            manager.onDemandRules = [connect, disconnect]
            manager.isOnDemandEnabled = true
            manager.isEnabled = true
        default:
            manager.isOnDemandEnabled = false
        }
        _ = ensureTunnelProtocol()
        manager.saveToPreferences { [weak self] error in
            Task { @MainActor in
                if let error {
                    self?.errorMessage = ProxyController.chineseMessage(for: error)
                }
                self?.refreshStatus()
            }
        }
    }

    /// 设置改了（上游/回应方式）：先存配置；隧道开着时扩展会热重载，
    /// 应用组被剥读不到版本戳时重启隧道兜底。
    func applySettings() {
        guard loaded else { return }
        _ = ensureTunnelProtocol()
        manager.saveToPreferences { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                if !SharedStore.appGroupAvailable, self.isOn {
                    self.applyRuleChanges()
                }
            }
        }
    }

    // MARK: - 私有

    private func refreshStatus() {
        let status = manager.connection.status
        isOn = (status == .connected)
        isBusy = (status == .connecting || status == .reasserting || status == .disconnecting)
    }

    /// 保证存的是隧道协议。已是正确的隧道协议且上游 DNS 与共享区一致
    /// 返回 false；是旧的 DNS 代理协议、别的协议、没有协议，或上游 DNS
    /// 已变时换成新的，返回 true。
    @discardableResult
    private func ensureTunnelProtocol() -> Bool {
        if let proto = manager.protocolConfiguration as? NETunnelProviderProtocol,
           proto.providerBundleIdentifier == Self.providerBundleIdentifier,
           proto.serverAddress == "10.8.0.1" {
            let upstream = SharedStore.loadUpstreamDNS()
            if proto.providerConfiguration?["upstreamDNS"] as? String == upstream,
               proto.providerConfiguration?["responseMode"] as? String == SharedStore.responseMode,
               proto.providerConfiguration?["tunnelMode"] as? String == SharedStore.tunnelMode {
                return false
            }
            proto.providerConfiguration = ["upstreamDNS": upstream, "responseMode": SharedStore.responseMode,
                                           "tunnelMode": SharedStore.tunnelMode]
            return true
        }
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = Self.providerBundleIdentifier
        proto.serverAddress = "10.8.0.1"
        proto.providerConfiguration = ["upstreamDNS": SharedStore.loadUpstreamDNS(), "responseMode": SharedStore.responseMode, "tunnelMode": SharedStore.tunnelMode]
        manager.protocolConfiguration = proto
        return true
    }

    private func startTunnel() {
        if let session = manager.connection as? NETunnelProviderSession {
            do {
                try session.startTunnel(options: nil)
            } catch {
                errorMessage = ProxyController.chineseMessage(for: error)
                wantsOn = false
                refreshStatus()
            }
        } else {
            do {
                try manager.connection.startVPNTunnel()
            } catch {
                errorMessage = ProxyController.chineseMessage(for: error)
                wantsOn = false
                refreshStatus()
            }
        }
    }

    private func stopTunnel() {
        manager.connection.stopVPNTunnel()
    }
}
