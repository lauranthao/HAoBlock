import SwiftUI

/// 自定义规则：拦截名单 + 放行名单。放行名单优先，
/// 一个域名同时在两个名单里时放行。
struct RulesView: View {
    @EnvironmentObject private var proxy: ProxyController
    @State private var blockList: [String] = []
    @State private var allowList: [String] = []
    @State private var newBlock = ""
    @State private var newAllow = ""
    @State private var notice: String?
    @State private var ruleCount = 0

    var body: some View {
        List {
            Section {
                HStack {
                    Text("生效规则")
                    Spacer()
                    Text("\(ruleCount) 条")
                        .foregroundStyle(.secondary)
                }
            } footer: {
                Text("生效规则包括内置规则和一键更新的规则，不可单独删除；某个域名误拦时，把它加进放行名单。")
            }

            Section {
                ForEach(blockList, id: \.self) { domain in
                    Text(domain)
                }
                .onDelete { offsets in
                    blockList.remove(atOffsets: offsets)
                    save()
                }
                HStack {
                    TextField("域名，如 ads.example.com", text: $newBlock)
                        .autocapitalization(.none)
                        .disableAutocorrection(true)
                    Button("添加") {
                        add(domain: newBlock, toAllowList: false)
                        newBlock = ""
                    }
                    .disabled(newBlock.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            } header: {
                Text("拦截名单")
            } footer: {
                Text("加进来的域名会被拦截，子域名一起拦。")
            }

            Section {
                ForEach(allowList, id: \.self) { domain in
                    Text(domain)
                }
                .onDelete { offsets in
                    allowList.remove(atOffsets: offsets)
                    save()
                }
                HStack {
                    TextField("域名，如 example.com", text: $newAllow)
                        .autocapitalization(.none)
                        .disableAutocorrection(true)
                    Button("添加") {
                        add(domain: newAllow, toAllowList: true)
                        newAllow = ""
                    }
                    .disabled(newAllow.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            } header: {
                Text("放行名单")
            } footer: {
                Text("放行名单优先：一个域名同时在两个名单里时放行。")
            }

            if let notice {
                Section {
                    Text(notice)
                        .foregroundStyle(.secondary)
                        .font(.footnote)
                }
            }
        }
        .navigationTitle("自定义规则")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            let custom = SharedStore.loadCustomLists()
            blockList = custom.block.sorted()
            allowList = custom.allow.sorted()
            ruleCount = RuleEngine.effectiveBaseRules().count
        }
    }

    private func add(domain raw: String, toAllowList: Bool) {
        let domain = RuleEngine.normalize(raw)
        guard domain.contains("."), !domain.hasPrefix(".") else {
            notice = "域名格式不对，写一个带点的域名，如 ads.example.com。"
            return
        }
        if blockList.contains(domain) || allowList.contains(domain) {
            notice = "\(domain) 已在名单里。"
            return
        }
        if toAllowList {
            allowList.append(domain)
            allowList.sort()
        } else {
            blockList.append(domain)
            blockList.sort()
        }
        notice = nil
        save()
    }

    private func save() {
        SharedStore.saveCustomLists(block: Set(blockList), allow: Set(allowList))
        if !SharedStore.appGroupAvailable { proxy.applyRuleChanges() }
    }
}
