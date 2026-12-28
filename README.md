# HAoBlock

iOS 本地 DNS 去广告：打开开关后，系统会建立一条只走 DNS 查询的本机 VPN 隧道，全系统应用的 DNS 查询都发到隧道里的本机地址，命中广告域名规则的直接回空，不再下载广告素材；其余查询原样转发到上游 DNS 服务器。其余流量直连，不经过隧道、不经过任何服务器。

## 做法

- App + NetworkExtension Packet Tunnel 扩展（`NEPacketTunnelProvider`），以 VPN 隧道方式工作。
- 系统只把发往隧道 DNS 地址（10.8.0.1）的查询送进隧道；扩展收到 DNS 包（UDP 53，TCP 53 回 RST 快速失败），解析问题段：命中规则回 NXDOMAIN；其余原样转发到上游 DNS（默认 223.5.5.5）；转发失败回 SERVFAIL。
- 不解密、不改写任何 HTTPS 内容，不装证书，不读请求体。
- 内置规则：anti-AD（MIT，针对国内应用广告）+ StevenBlack/hosts（MIT，通用广告与追踪），合并去重后打包进应用（`Sources/HAoBlock/Resources/blocklist.txt`，约 18.5 万条）。首页可以一键更新规则（GitHub raw 打不开时自动走 jsDelivr 镜像；下载失败或规则过少时保留旧规则）。离线刷新打包用的规则：`python3 tools/update_blocklist.py`。
- 自定义拦截/放行名单存在 App Group 共享区；放行优先；改规则后自动重启隧道生效。
- 拦截统计（次数、最近拦截的域名）同样走 App Group，扩展内节流写入。

## 结构

- `Sources/HAoBlock/` — App（SwiftUI）：开关、状态、统计、自定义规则、关于。
- `Sources/HAoBlockDNSProxy/` — 隧道扩展（packet-tunnel）。
- `Sources/Shared/` — 两边共用的纯逻辑：规则引擎、DNS 报文解析、封包构造、规则更新、共享区。
- `Tests/HAoBlockTests/` — 单元测试（规则后缀匹配、DNS 报文、黑白名单优先级），模拟器可跑。
- `tools/` — 工程校验、规则刷新脚本。

## 构建

- Codemagic：`primary`（模拟器构建 + 单元测试）、`ipa`（未签名 Release 包 + ldid 签名 + 打包）。
- 直装：IPA 用 ldid 带上 `packet-tunnel` 与 App Group entitlements 签名后，经 LCSign 自签安装。没有这两个 entitlement，系统不会启动隧道扩展。
- 部署目标 iOS 18.0，版本 0.1.0 build 4。

## build 4 新增

- 规则分类开关：广告联盟 / 追踪统计 / 推送服务（默认关，打开可能收不到推送）。关掉一类，该类域名即使在基础规则里也放行；打开则基础规则没有也拦。
- 拦截日志：按域名聚合次数与最近时间，左滑一键放行/拦截；每日统计图表与拦截最多的域名。
- 上游 DNS 可选：明文预设（阿里/腾讯/114/Cloudflare/Google/Quad9）与备用上游竞速；DoH 加密预设（阿里/腾讯/Cloudflare/Google），失败回 SERVFAIL 不降级明文，DoH 主机名查询走明文兜底防死循环；也可自定义 IP 或 DoH 地址。
- 拦截回应可选 NXDOMAIN 或空地址（0.0.0.0 / ::）。
- 规则自动更新：打开应用到期自动更新 + 后台任务尝试（时机系统决定）；从没手动更新过不自动下载。
- 按网络自动开关：仅 Wi-Fi / 仅蜂窝 / 指定 Wi-Fi 名称（NEOnDemandRule）。
- 配置导入导出（JSON）：自定义名单、分类、上游与各项设置。
- 快捷指令动作「开关拦截」「查看拦截状态」；桌面小组件显示今日/累计拦截，点开应用。
- 改规则/设置后扩展热重载（版本戳检查），不用重启开关。
- 应用组被自签剥掉时：日志/统计/小组件读不到数据、界面如实说明，核心拦截仍用内置规则，改规则靠重启隧道生效。

## 注意

- DNS 拦截只能按域名拦：同域名、已缓存的广告拦不住；个别应用因拦截异常时，把它的域名加进放行名单。
- 拦截实效只能在真机上验，模拟器跑不了 NetworkExtension。
