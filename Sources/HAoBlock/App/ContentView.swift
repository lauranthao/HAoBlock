import SwiftUI

struct ContentView: View {
    @EnvironmentObject private var proxy: ProxyController
    @State private var stats = SharedStore.loadStats()
    @State private var ruleCount = RuleEngine.effectiveBaseRules().count
    @State private var updatedMeta = SharedStore.loadUpdatedMetadata()
    @State private var isUpdating = false
    @State private var updateMessage: String?
    @State private var updateFailed = false

    /// 日期时间一律显式用中文格式：App 没有中文语言包时，
    /// Text(date, style:) 会按英文显示（December 8, 2026）。
    private static let chineseDateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "zh_CN")
        f.dateStyle = .long
        f.timeStyle = .none
        return f
    }()

    private static let chineseTimeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "zh_CN")
        f.dateStyle = .none
        f.timeStyle = .short
        return f
    }()

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Toggle(isOn: Binding(
                        get: { proxy.isOn },
                        set: { proxy.setOn($0) }
                    )) {
                        Text("拦截开关")
                    }
                    .disabled(!proxy.loaded || proxy.isBusy)
                    HStack {
                        Text("状态")
                        Spacer()
                        Text(proxy.loaded ? proxy.statusText : "正在读取配置…")
                            .foregroundStyle(.secondary)
                    }
                    if let error = proxy.errorMessage {
                        Text(error)
                            .foregroundStyle(.red)
                            .font(.footnote)
                    }
                }

                Section {
                    HStack {
                        Text("已拦截")
                        Spacer()
                        Text("\(stats.blocked) 次")
                    }
                    HStack {
                        Text("DNS 查询")
                        Spacer()
                        Text("\(stats.total) 次")
                            .foregroundStyle(.secondary)
                    }
                    if let last = stats.lastBlocked, let at = stats.lastBlockedAt {
                        HStack {
                            Text("最近拦截")
                            Spacer()
                            Text(last)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                        HStack {
                            Text("时间")
                            Spacer()
                            Text(Self.chineseTimeFormatter.string(from: at))
                                .foregroundStyle(.secondary)
                        }
                    }
                } header: {
                    Text("拦截统计")
                } footer: {
                    if !SharedStore.appGroupAvailable {
                        Text("统计与自定义规则的同步需要应用组，当前不可用，扩展仍用内置规则。")
                    }
                }

                Section {
                    HStack {
                        Text("生效规则")
                        Spacer()
                        Text("\(ruleCount) 条")
                            .foregroundStyle(.secondary)
                    }
                    if let meta = updatedMeta {
                        HStack {
                            Text("上次更新")
                            Spacer()
                            Text(Self.chineseDateFormatter.string(from: meta.updatedAt))
                                .foregroundStyle(.secondary)
                        }
                    }
                    Button {
                        Task { await runUpdate() }
                    } label: {
                        HStack {
                            Text("更新规则")
                            Spacer()
                            if isUpdating {
                                ProgressView()
                            }
                        }
                    }
                    .disabled(isUpdating)
                    if let message = updateMessage {
                        Text(message)
                            .font(.footnote)
                            .foregroundStyle(updateFailed ? .red : .secondary)
                    }
                } header: {
                    Text("规则更新")
                } footer: {
                    Text("从 anti-AD 与 StevenBlack/hosts 下载最新规则，合并后保存；下载失败或规则过少时保留旧规则。")
                }

                Section {
                    NavigationLink("拦截日志", destination: BlockLogView())
                    NavigationLink("拦截统计", destination: StatsView())
                    NavigationLink("自定义规则", destination: RulesView())
                    NavigationLink("设置", destination: SettingsView())
                    NavigationLink("关于", destination: AboutView())
                }

                Section {
                    Text("只拦截广告域名，不解密、不读取、不上传任何流量内容。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("HAoBlock")
            .onAppear {
                refresh()
            }
            .onReceive(Timer.publish(every: 2, on: .main, in: .common).autoconnect()) { _ in
                refresh()
            }
        }
    }

    private func refresh() {
        stats = SharedStore.loadStats()
        ruleCount = RuleEngine.effectiveBaseRules().count
        updatedMeta = SharedStore.loadUpdatedMetadata()
    }

    private func runUpdate() async {
        isUpdating = true
        updateFailed = false
        updateMessage = nil
        let result = await RuleUpdater.update()
        isUpdating = false
        switch result {
        case .success(let value):
            updatedMeta = SharedStore.loadUpdatedMetadata()
            ruleCount = RuleEngine.effectiveBaseRules().count
            if value.storedLocalOnly {
                updateMessage = "已更新 \(value.count) 条，保存在 App 内，扩展仍用内置规则。"
            } else {
                updateMessage = "已更新 \(value.count) 条。"
            }
            if proxy.isOn {
                if !SharedStore.appGroupAvailable { proxy.applyRuleChanges() }
            }
        case .failure(let error):
            updateFailed = true
            updateMessage = error.localizedDescription
        }
    }
}
