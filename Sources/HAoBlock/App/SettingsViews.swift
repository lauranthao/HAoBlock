import SwiftUI
import Charts
import SafariServices
import UniformTypeIdentifiers

// MARK: - 设置：分类 / 上游 DNS（含 DoH）/ 回应方式 / 自动更新 / 按需开关 / 导入导出

struct SettingsView: View {
    @EnvironmentObject private var proxy: ProxyController
    @State private var categoryStates = SharedStore.loadCategoryStates()
    @State private var upstream = SharedStore.loadUpstreamDNS()
    @State private var customUpstream = ""
    @State private var responseMode = SharedStore.responseMode
    @State private var autoUpdate = SharedStore.autoUpdateEnabled
    @State private var autoInterval = SharedStore.autoUpdateIntervalDays
    @State private var onDemandMode = SharedStore.onDemandMode
    @State private var tunnelMode = SharedStore.tunnelMode
    @State private var ssidText = SharedStore.onDemandSSIDs.joined(separator: "，")
    @State private var notice: String?
    @State private var exporting = false
    @State private var importing = false
    @State private var exportDocument = ConfigDocument(data: Data())
    @State private var safariBlockerText = "正在查询…"

    /// Safari 内容拦截扩展的 bundle id，与扩展 target 一致。
    private static let safariBlockerID = "com.haostudio.haoblock.safari"

    private static let plainPresets: [(name: String, value: String)] = [
        ("阿里 223.5.5.5", "223.5.5.5"),
        ("腾讯 119.29.29.29", "119.29.29.29"),
        ("114DNS 114.114.114.114", "114.114.114.114"),
        ("Cloudflare 1.1.1.1", "1.1.1.1"),
        ("Google 8.8.8.8", "8.8.8.8"),
        ("Quad9 9.9.9.9", "9.9.9.9"),
    ]

    private static let dohPresets: [(name: String, value: String)] = [
        ("阿里 DoH（加密）", "https://dns.alidns.com/dns-query"),
        ("腾讯 DoH（加密）", "https://doh.pub/dns-query"),
        ("Cloudflare DoH（加密）", "https://cloudflare-dns.com/dns-query"),
        ("Google DoH（加密）", "https://dns.google/dns-query"),
    ]

    var body: some View {
        List {
            Section {
                ForEach(RuleCategory.all) { category in
                    Toggle(isOn: Binding(
                        get: { categoryStates[category.id] ?? category.defaultOn },
                        set: { on in
                            categoryStates[category.id] = on
                            SharedStore.saveCategoryStates(categoryStates)
                            if !SharedStore.appGroupAvailable { proxy.applyRuleChanges() }
                        }
                    )) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(category.title)
                            Text(category.detail)
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            } header: {
                Text("规则分类")
            } footer: {
                Text("关掉一类，该类域名即使在基础规则里也放行；打开则基础规则没有也拦。自定义放行名单仍然优先。")
            }

            Section {
                Picker("隧道模式", selection: $tunnelMode) {
                    Text("只拦 DNS 查询（省电）").tag("dns")
                    Text("全流量拦截（更强）").tag("full")
                }
                .onChange(of: tunnelMode) { _, value in
                    SharedStore.tunnelMode = value
                    proxy.applySettings()
                    // 路由变了，必须重启隧道才生效。
                    proxy.applyRuleChanges()
                    notice = value == "full"
                        ? "已切全流量模式：所有流量进隧道，广告连接按域名断开。耗电和延迟会增加，个别应用异常就切回来。"
                        : "已切回只拦 DNS 模式。"
                }
            } header: {
                Text("拦截强度")
            } footer: {
                Text("只拦 DNS 时，应用用自带解析（HTTPDNS/加密 DNS）或写死 IP 就能绕开，很多 App 广告拦不住。全流量模式所有流量都进隧道：加密连接只看域名（SNI）不断内容，命中广告规则直接断开；QUIC 会被丢弃逼应用回落。代价是更耗电、测速可能变慢、ping 不通。网易云/萤石云自有开屏与正常接口同域名，全流量也分不开，只能靠强力拦截断整域名（会断功能）。")
            }

            Section {
                Picker("上游 DNS", selection: $upstream) {
                    ForEach(Self.plainPresets, id: \.value) { preset in
                        Text(preset.name).tag(preset.value)
                    }
                    ForEach(Self.dohPresets, id: \.value) { preset in
                        Text(preset.name).tag(preset.value)
                    }
                    if !Self.plainPresets.contains(where: { $0.value == upstream }),
                       !Self.dohPresets.contains(where: { $0.value == upstream }) {
                        Text("自定义 \(upstream)").tag(upstream)
                    }
                }
                .onChange(of: upstream) { _, value in
                    SharedStore.saveUpstreamDNS(value)
                    proxy.applySettings()
                }
                HStack {
                    TextField("自定义 IP 或 https://…/dns-query", text: $customUpstream)
                        .autocapitalization(.none)
                        .disableAutocorrection(true)
                    Button("使用") {
                        let value = customUpstream.trimmingCharacters(in: .whitespaces)
                        guard !value.isEmpty else { return }
                        upstream = value
                        customUpstream = ""
                    }
                    .disabled(customUpstream.trimmingCharacters(in: .whitespaces).isEmpty)
                }
                Picker("拦截回应", selection: $responseMode) {
                    Text("回不存在（NXDOMAIN）").tag("nxdomain")
                    Text("回空地址（0.0.0.0）").tag("zero")
                }
                .onChange(of: responseMode) { _, value in
                    SharedStore.responseMode = value
                    proxy.applySettings()
                }
            } header: {
                Text("上游与回应")
            } footer: {
                Text("明文上游会与备用上游竞速，谁先答用谁。DoH 是加密查询，失败时回错误、不会偷偷降级明文；个别网络可能连不上境外 DoH，连不上就换阿里或腾讯 DoH。空地址回应能让反复重试的应用更快放弃。")
            }

            Section {
                Toggle("自动更新规则", isOn: $autoUpdate)
                    .onChange(of: autoUpdate) { _, value in
                        SharedStore.autoUpdateEnabled = value
                    }
                Picker("更新间隔", selection: $autoInterval) {
                    Text("每天").tag(1)
                    Text("每 3 天").tag(3)
                    Text("每周").tag(7)
                    Text("每月").tag(30)
                }
                .onChange(of: autoInterval) { _, value in
                    SharedStore.autoUpdateIntervalDays = value
                }
            } header: {
                Text("规则自动更新")
            } footer: {
                Text("打开应用时到期自动更新；后台也会尝试更新，但时机由系统决定，不能保证准时。")
            }

            Section {
                Picker("按需开关", selection: $onDemandMode) {
                    Text("手动开关").tag("always")
                    Text("仅 Wi-Fi 时开").tag("wifiOnly")
                    Text("仅蜂窝时开").tag("cellularOnly")
                    Text("指定 Wi-Fi 时开").tag("ssidOnly")
                }
                .onChange(of: onDemandMode) { _, value in
                    SharedStore.onDemandMode = value
                    proxy.applyOnDemand()
                }
                if onDemandMode == "ssidOnly" {
                    HStack {
                        TextField("Wi-Fi 名称，多个用逗号隔开", text: $ssidText)
                            .autocapitalization(.none)
                            .disableAutocorrection(true)
                        Button("保存") {
                            let ssids = ssidText
                                .components(separatedBy: CharacterSet(charactersIn: ",，"))
                                .map { $0.trimmingCharacters(in: .whitespaces) }
                                .filter { !$0.isEmpty }
                            SharedStore.onDemandSSIDs = ssids
                            proxy.applyOnDemand()
                            notice = ssids.isEmpty ? "没有填 Wi-Fi 名称，按需开关未生效。" : "已保存，连上这些 Wi-Fi 时自动开启。"
                        }
                    }
                }
            } header: {
                Text("按网络自动开关")
            } footer: {
                Text("选了按需模式后，系统按网络自动开停隧道，首页开关会被系统接管；切回手动开关恢复。")
            }

            Section {
                Button("导出配置") {
                    let config = SharedStore.exportConfig()
                    let encoder = JSONEncoder()
                    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
                    exportDocument = ConfigDocument(data: (try? encoder.encode(config)) ?? Data())
                    exporting = true
                }
                Button("导入配置") {
                    importing = true
                }
            } header: {
                Text("配置导入导出")
            } footer: {
                Text("导出的是自定义名单、分类开关、上游 DNS 与各项设置，不含拦截日志。")
            }

            Section {
                HStack {
                    Text("当前状态")
                    Spacer()
                    Text(safariBlockerText)
                        .foregroundStyle(.secondary)
                }
                Text("开启步骤：打开系统「设置」→ Safari → 扩展 → HAoBlock，打开开关；新系统也可能是「设置」→ App → Safari → 扩展 → HAoBlock。")
                Button("重新加载拦截规则") {
                    reloadSafariBlocker()
                }
                Button("刷新状态") {
                    refreshSafariBlockerState()
                }
            } header: {
                Text("Safari 内容拦截")
            } footer: {
                Text("只管 Safari 网页里的广告元素和广告脚本，管不了 App 内广告；App 内广告靠首页的 DNS 拦截。状态显示未开启时，按上面步骤在系统设置里打开，回来点「刷新状态」。")
            }

            Section {
                Text("桌面小组件：长按桌面 → 添加小组件 → 找 HAoBlock，显示今日与累计拦截，点它打开应用。")
                Text("快捷指令：在快捷指令应用里搜 HAoBlock，有「开关拦截」和「查看拦截状态」两个动作，可绑到自动化或操作按钮。")
            } header: {
                Text("小组件与快捷指令")
            } footer: {
                if !SharedStore.appGroupAvailable {
                    Text("当前签名没有应用组：小组件读不到统计、日志与自定义规则同步不到扩展，核心拦截仍用内置规则。")
                }
            }

            if let notice {
                Section {
                    Text(notice)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .navigationTitle("设置")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { refreshSafariBlockerState() }
        .fileExporter(isPresented: $exporting, document: exportDocument,
                      contentType: .json, defaultFilename: "haoblock-config.json") { result in
            if case .failure = result { notice = "导出失败，请重试。" }
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.json]) { result in
            switch result {
            case .success(let url):
                let accessed = url.startAccessingSecurityScopedResource()
                defer { if accessed { url.stopAccessingSecurityScopedResource() } }
                guard let data = try? Data(contentsOf: url),
                      let config = try? JSONDecoder().decode(SharedStore.ExportedConfig.self, from: data) else {
                    notice = "这个文件不是 HAoBlock 配置，导入失败。"
                    return
                }
                let dropped = SharedStore.importConfig(config)
                categoryStates = SharedStore.loadCategoryStates()
                upstream = SharedStore.loadUpstreamDNS()
                responseMode = SharedStore.responseMode
                autoUpdate = SharedStore.autoUpdateEnabled
                autoInterval = SharedStore.autoUpdateIntervalDays
                onDemandMode = SharedStore.onDemandMode
                ssidText = SharedStore.onDemandSSIDs.joined(separator: "，")
                proxy.applySettings()
                proxy.applyOnDemand()
                notice = dropped > 0 ? "已导入，\(dropped) 个格式不对的域名已丢弃。" : "已导入配置。"
            case .failure:
                notice = "导入失败，请重试。"
            }
        }
    }

    private func refreshSafariBlockerState() {
        SFContentBlockerManager.getStateOfContentBlocker(withIdentifier: Self.safariBlockerID) { state, error in
            DispatchQueue.main.async {
                if let state {
                    safariBlockerText = state.isEnabled ? "已开启" : "未开启"
                } else if error != nil {
                    // 扩展没装进包或签名剥离时系统查不到，如实显示。
                    safariBlockerText = "查不到（扩展可能未随包安装）"
                } else {
                    safariBlockerText = "未知"
                }
            }
        }
    }

    private func reloadSafariBlocker() {
        safariBlockerText = "正在重新加载…"
        SFContentBlockerManager.reloadContentBlocker(withIdentifier: Self.safariBlockerID) { error in
            DispatchQueue.main.async {
                if error != nil {
                    safariBlockerText = "重新加载失败（先确认已在系统设置里开启）"
                } else {
                    refreshSafariBlockerState()
                }
            }
        }
    }
}

struct ConfigDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.json] }
    var data: Data

    init(data: Data) { self.data = data }

    init(configuration: ReadConfiguration) throws {
        data = configuration.file.regularFileContents ?? Data()
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}

// MARK: - 拦截日志：一键加白 / 加黑

struct BlockLogView: View {
    @EnvironmentObject private var proxy: ProxyController
    @State private var entries: [SharedStore.BlockLogEntry] = []
    @State private var sortByCount = false
    @State private var notice: String?

    private var shown: [SharedStore.BlockLogEntry] {
        sortByCount ? entries.sorted { $0.count > $1.count } : entries
    }

    var body: some View {
        List {
            Section {
                Picker("排序", selection: $sortByCount) {
                    Text("最近拦截").tag(false)
                    Text("次数最多").tag(true)
                }
                .pickerStyle(.segmented)
            } footer: {
                if !SharedStore.appGroupAvailable {
                    Text("当前签名没有应用组，扩展的拦截日志传不回应用，这里看不到记录。核心拦截不受影响。")
                } else {
                    Text("左滑一条可以一键放行（误拦时用）或加入拦截名单。最多记录 200 个域名。")
                }
            }

            if shown.isEmpty {
                Section {
                    Text("还没有拦截记录。打开开关，用一会儿再回来看看。")
                        .foregroundStyle(.secondary)
                }
            } else {
                Section {
                    ForEach(shown) { entry in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(entry.domain)
                                    .lineLimit(1)
                                Text(Self.timeFormatter.string(from: entry.lastAt))
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text("\(entry.count) 次")
                                .foregroundStyle(.secondary)
                        }
                        .swipeActions(edge: .trailing) {
                            Button("放行") { addToList(entry.domain, allow: true) }
                                .tint(.green)
                            Button("拦截") { addToList(entry.domain, allow: false) }
                                .tint(.red)
                        }
                    }
                }
                Section {
                    Button("清空日志", role: .destructive) {
                        SharedStore.clearBlockLog()
                        entries = []
                    }
                }
            }

            if let notice {
                Section {
                    Text(notice)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .navigationTitle("拦截日志")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { entries = SharedStore.loadBlockLog() }
        .onReceive(Timer.publish(every: 3, on: .main, in: .common).autoconnect()) { _ in
            entries = SharedStore.loadBlockLog()
        }
    }

    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "zh_CN")
        f.dateFormat = "M月d日 HH:mm"
        return f
    }()

    private func addToList(_ domain: String, allow: Bool) {
        var custom = SharedStore.loadCustomLists()
        if allow {
            custom.allow.insert(domain)
            custom.block.remove(domain)
            notice = "\(domain) 已加入放行名单。"
        } else {
            custom.block.insert(domain)
            custom.allow.remove(domain)
            notice = "\(domain) 已加入拦截名单。"
        }
        SharedStore.saveCustomLists(block: custom.block, allow: custom.allow)
        if !SharedStore.appGroupAvailable { proxy.applyRuleChanges() }
    }
}

// MARK: - 统计图表

struct StatsView: View {
    @State private var daily: [SharedStore.DailyStat] = []
    @State private var topDomains: [SharedStore.BlockLogEntry] = []

    /// 最近 7 天，缺的天补 0。
    private var lastSevenDays: [SharedStore.DailyStat] {
        let byDay = Dictionary(uniqueKeysWithValues: daily.map { ($0.day, $0) })
        return (0..<7).reversed().map { offset in
            let date = Calendar.current.date(byAdding: .day, value: -offset, to: Date()) ?? Date()
            let key = SharedStore.dayKey(for: date)
            return byDay[key] ?? SharedStore.DailyStat(day: key, blocked: 0, total: 0)
        }
    }

    var body: some View {
        List {
            Section {
                Chart(lastSevenDays) { stat in
                    BarMark(
                        x: .value("日期", String(stat.day.suffix(5))),
                        y: .value("拦截", stat.blocked)
                    )
                    .foregroundStyle(.teal)
                }
                .frame(height: 180)
                let weekBlocked = lastSevenDays.reduce(0) { $0 + $1.blocked }
                let weekTotal = lastSevenDays.reduce(0) { $0 + $1.total }
                HStack {
                    Text("近 7 天拦截")
                    Spacer()
                    Text("\(weekBlocked) 次")
                }
                HStack {
                    Text("拦截率")
                    Spacer()
                    Text(weekTotal > 0 ? String(format: "%.1f%%", Double(weekBlocked) / Double(weekTotal) * 100) : "暂无数据")
                        .foregroundStyle(.secondary)
                }
            } header: {
                Text("每日拦截")
            } footer: {
                if !SharedStore.appGroupAvailable {
                    Text("当前签名没有应用组，扩展的统计传不回应用，图表没有数据。")
                }
            }

            if !topDomains.isEmpty {
                Section {
                    ForEach(topDomains) { entry in
                        HStack {
                            Text(entry.domain)
                                .lineLimit(1)
                            Spacer()
                            Text("\(entry.count) 次")
                                .foregroundStyle(.secondary)
                        }
                    }
                } header: {
                    Text("拦截最多的域名")
                }
            }
        }
        .navigationTitle("拦截统计")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            daily = SharedStore.loadDailyStats()
            topDomains = Array(SharedStore.loadBlockLog().sorted { $0.count > $1.count }.prefix(10))
        }
    }
}
