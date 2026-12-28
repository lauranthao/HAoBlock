import SwiftUI
import BackgroundTasks

@main
struct HAoBlockApp: App {
    @StateObject private var proxy = ProxyController()
    @Environment(\.scenePhase) private var scenePhase

    static let refreshTaskID = "com.haostudio.haoblock.refresh"

    init() {
        // 后台自动更新规则：时机由系统决定；打开应用时还会到期检查兜底。
        BGTaskScheduler.shared.register(forTaskWithIdentifier: Self.refreshTaskID, using: nil) { task in
            guard let refresh = task as? BGAppRefreshTask else {
                task.setTaskCompleted(success: false)
                return
            }
            Self.scheduleRefresh()
            let work = Task {
                let success = await Self.updateRulesIfDue()
                refresh.setTaskCompleted(success: success)
            }
            refresh.expirationHandler = { work.cancel() }
        }
    }

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(proxy)
                .onAppear {
                    proxy.load()
                    Self.scheduleRefresh()
                    Task { await Self.updateRulesIfDue() }
                }
                .onOpenURL { url in
                    // 小组件点开：haoblock://home 只打开应用；
                    // haoblock://toggle 直接开关拦截。
                    if url.host == "toggle" {
                        proxy.setOn(!proxy.isOn)
                    }
                }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background {
                Self.scheduleRefresh()
            }
        }
    }

    static func scheduleRefresh() {
        guard SharedStore.autoUpdateEnabled else { return }
        let request = BGAppRefreshTaskRequest(identifier: refreshTaskID)
        request.earliestBeginDate = Date(
            timeIntervalSinceNow: TimeInterval(SharedStore.autoUpdateIntervalDays) * 24 * 3600
        )
        try? BGTaskScheduler.shared.submit(request)
    }

    /// 到期才更新：只看上次更新记录；从没手动更新过不自动下载，
    /// 避免首次打开就跑流量，内置规则照常拦截。
    @discardableResult
    static func updateRulesIfDue() async -> Bool {
        guard SharedStore.autoUpdateEnabled,
              let meta = SharedStore.loadUpdatedMetadata() else { return true }
        let due = Date().timeIntervalSince(meta.updatedAt)
            >= TimeInterval(SharedStore.autoUpdateIntervalDays) * 24 * 3600
        guard due else { return true }
        switch await RuleUpdater.update() {
        case .success:
            return true
        case .failure:
            return false
        }
    }
}
