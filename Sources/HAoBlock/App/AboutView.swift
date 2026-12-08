import SwiftUI

struct AboutView: View {
    private var versionText: String {
        let info = Bundle.main.infoDictionary
        let version = info?["CFBundleShortVersionString"] as? String ?? ""
        let build = info?["CFBundleVersion"] as? String ?? ""
        return "\(version) (\(build))"
    }

    var body: some View {
        List {
            Section("HAoBlock") {
                HStack {
                    Text("版本")
                    Spacer()
                    Text(versionText)
                        .foregroundStyle(.secondary)
                }
                Text("本地 DNS 拦截：App 打开后，所有应用的 DNS 查询都会经过本机拦截服务，命中广告域名规则的直接回空，不再去下载广告素材。其余查询原样转发到你原本用的 DNS 服务器。")
            }

            Section("规则来源") {
                Text("anti-AD（MIT 协议），2026-12-05 版，针对国内应用广告的域名列表。")
                Text("StevenBlack/hosts（MIT 协议），2026-12-03 版，通用广告与追踪域名列表。")
                Text("两份列表合并去重后打包进应用，不联网更新。")
            }

            Section("隐私") {
                Text("无账号，无服务器，不收集、不上传任何数据。拦截只在你的手机上进行。")
            }

            Section("注意") {
                Text("同域名、已缓存的广告拦不住；个别应用因拦截出现异常时，把它的域名加进放行名单。")
            }
        }
        .navigationTitle("关于")
        .navigationBarTitleDisplayMode(.inline)
    }
}
