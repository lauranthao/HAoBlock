import AppIntents
import Foundation
import NetworkExtension

/// 快捷指令动作：真开关隧道、真读状态。
/// 和首页开关走同一套 NETunnelProviderManager 配置。
enum TunnelIntentHelper {
    static func loadManager() async throws -> NETunnelProviderManager {
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        if let existing = managers.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                == "com.haostudio.haoblock.dnsproxy"
        }) {
            return existing
        }
        let manager = NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = "com.haostudio.haoblock.dnsproxy"
        proto.serverAddress = "10.8.0.1"
        proto.providerConfiguration = [
            "upstreamDNS": SharedStore.loadUpstreamDNS(),
            "responseMode": SharedStore.responseMode,
        ]
        manager.protocolConfiguration = proto
        manager.localizedDescription = "HAoBlock"
        return manager
    }

    static func setOn(_ on: Bool) async throws -> String {
        let manager = try await loadManager()
        manager.isEnabled = on
        try await manager.saveToPreferences()
        if on {
            if let session = manager.connection as? NETunnelProviderSession {
                try session.startTunnel(options: nil)
            } else {
                try manager.connection.startVPNTunnel()
            }
            return "HAoBlock 拦截已开启"
        } else {
            manager.connection.stopVPNTunnel()
            return "HAoBlock 拦截已关闭"
        }
    }

    static func statusText() async throws -> String {
        let manager = try await loadManager()
        let stats = SharedStore.loadStats()
        let state: String
        switch manager.connection.status {
        case .connected: state = "已开启"
        case .connecting, .reasserting: state = "正在连接"
        case .disconnecting: state = "正在关闭"
        default: state = "已关闭"
        }
        return "HAoBlock \(state)，累计拦截 \(stats.blocked) 次"
    }
}

struct ToggleBlockIntent: AppIntent {
    static var title: LocalizedStringResource = "开关拦截"
    static var description = IntentDescription("打开或关闭 HAoBlock 广告拦截")

    @Parameter(title: "打开拦截", default: true)
    var turnOn: Bool

    func perform() async throws -> some IntentResult & ProvidesDialog {
        let message = try await TunnelIntentHelper.setOn(turnOn)
        return .result(dialog: "\(message)")
    }
}

struct BlockStatusIntent: AppIntent {
    static var title: LocalizedStringResource = "查看拦截状态"
    static var description = IntentDescription("查看 HAoBlock 是否开启和累计拦截次数")

    func perform() async throws -> some IntentResult & ProvidesDialog {
        let message = try await TunnelIntentHelper.statusText()
        return .result(dialog: "\(message)")
    }
}

struct HAoBlockShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: ToggleBlockIntent(),
            phrases: ["用 \(.applicationName) 开关拦截", "\(.applicationName) 去广告"],
            shortTitle: "开关拦截",
            systemImageName: "shield.lefthalf.filled"
        )
        AppShortcut(
            intent: BlockStatusIntent(),
            phrases: ["\(.applicationName) 拦截状态"],
            shortTitle: "拦截状态",
            systemImageName: "chart.bar"
        )
    }
}
