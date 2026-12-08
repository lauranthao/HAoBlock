import Foundation
import NetworkExtension

/// 管理 NEDNSProxyManager：一键开关、状态、错误。
/// 开关只改 isEnabled；真正的状态看 connection.status，两者分开显示，
/// 开关反映你的操作，状态行反映实际有没有在拦截。
@MainActor
final class ProxyController: ObservableObject {
    @Published private(set) var status: NEVPNStatus = .invalid
    @Published private(set) var isOn = false
    @Published private(set) var loaded = false
    @Published var errorMessage: String?

    private let manager = NEDNSProxyManager.shared()
    private var statusObserver: NSObjectProtocol?

    init() {
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.refreshStatus() }
        }
    }

    deinit {
        if let statusObserver {
            NotificationCenter.default.removeObserver(statusObserver)
        }
    }

    func load() {
        manager.loadFromPreferences { [weak self] error in
            Task { @MainActor in
                guard let self else { return }
                self.loaded = true
                if let error {
                    self.errorMessage = error.localizedDescription
                    return
                }
                self.refreshStatus()
            }
        }
    }

    private func refreshStatus() {
        status = manager.connection.status
        isOn = manager.isEnabled
    }

    /// 状态行文案。
    var statusText: String {
        switch status {
        case .invalid: return "未配置"
        case .disconnected: return isOn ? "启动失败，请重试" : "已关闭"
        case .connecting: return "正在开启…"
        case .connected: return "已开启"
        case .disconnecting: return "正在关闭…"
        case .reasserting: return "正在重连…"
        @unknown default: return "未知状态"
        }
    }

    func setOn(_ on: Bool) {
        guard loaded else { return }
        errorMessage = nil
        if manager.providerProtocol == nil {
            let proto = NEDNSProxyProviderProtocol()
            proto.providerBundleIdentifier = "com.haostudio.haoblock.dnsproxy"
            proto.serverAddress = "223.5.5.5"
            proto.providerConfiguration = ["upstreamDNS": ["223.5.5.5", "114.114.114.114"]]
            manager.providerProtocol = proto
        }
        manager.isEnabled = on
        manager.saveToPreferences { [weak self] error in
            Task { @MainActor in
                guard let self else { return }
                if let error {
                    // 首次开启会在系统弹窗里问要不要允许添加 VPN 配置；
                    // 点“不允许”就会到这里。
                    self.errorMessage = error.localizedDescription
                    self.refreshStatus()
                    return
                }
                if on {
                    do {
                        try self.manager.connection.startVPNTunnel()
                    } catch {
                        self.errorMessage = error.localizedDescription
                    }
                } else {
                    self.manager.connection.stopVPNTunnel()
                }
                self.refreshStatus()
            }
        }
    }

    /// 规则改了要重启扩展才生效（扩展只在启动时读规则）。
    func applyRuleChanges() {
        guard loaded, manager.isEnabled else { return }
        manager.connection.stopVPNTunnel()
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: 700_000_000)
            guard self.manager.isEnabled else { return }
            do {
                try self.manager.connection.startVPNTunnel()
            } catch {
                self.errorMessage = error.localizedDescription
            }
            self.refreshStatus()
        }
    }
}
