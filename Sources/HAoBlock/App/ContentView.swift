import SwiftUI

struct ContentView: View {
    @EnvironmentObject private var proxy: ProxyController
    @State private var stats = SharedStore.loadStats()
    @State private var ruleCount = RuleEngine.loadBundledRules().count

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
                    .disabled(!proxy.loaded)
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

                Section("拦截统计") {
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
                            Text(at, style: .time)
                                .foregroundStyle(.secondary)
                        }
                    }
                    HStack {
                        Text("内置规则")
                        Spacer()
                        Text("\(ruleCount) 条")
                            .foregroundStyle(.secondary)
                    }
                }

                Section {
                    NavigationLink("自定义规则", destination: RulesView())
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
        ruleCount = RuleEngine.loadBundledRules().count
    }
}
