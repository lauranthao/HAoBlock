import Foundation
import NetworkExtension

/// 管理 NEDNSProxyManager：一键开关、状态、错误。
/// DNS 代理没有 VPN 那种 connection：NEDNSProxyManager 不继承 NEVPNManager，
/// 没有 connection/status/startVPNTunnel/stopVPNTunnel。
/// 开关就是 isEnabled + 保存，系统在启用时自动拉起扩展、停用时停掉。
/// 所以状态只有“已开启/已关闭”，没有 connecting/connected 之分。
@MainActor
final class ProxyController: ObservableObject {
    @Published private(set) var isOn = false
    @Published private(set) var loaded = false
    @Published var errorMessage: String?

    private let manager = NEDNSProxyManager.shared()

    func load() {
        manager.loadFromPreferences { [weak self] error in
            Task { @MainActor in
                guard let self else { return }
                self.loaded = true
                if let error {
                    self.errorMessage = error.localizedDescription
                    return
                }
                self.isOn = self.manager.isEnabled
            }
        }
    }

    /// 状态行文案。
    var statusText: String {
        isOn ? "已开启" : "已关闭"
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
                    self.isOn = self.manager.isEnabled
                    return
                }
                self.isOn = on
            }
        }
    }

    /// 规则改了要重启扩展才生效（扩展只在启动时读规则）。
    /// DNS 代理没有停/启接口，重启靠先关后开各保存一次；
    /// 重开前看一眼开关，用户中途关了就不重开。
    func applyRuleChanges() {
        guard loaded, manager.isEnabled else { return }
        manager.isEnabled = false
        manager.saveToPreferences { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                try? await Task.sleep(nanoseconds: 700_000_000)
                guard self.isOn else { return }
                self.manager.isEnabled = true
                self.manager.saveToPreferences { [weak self] error in
                    Task { @MainActor in
                        guard let self else { return }
                        if let error {
                            self.errorMessage = error.localizedDescription
                        }
                        self.isOn = self.manager.isEnabled
                    }
                }
            }
        }
    }
}
