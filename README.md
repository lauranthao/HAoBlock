# HAoBlock

iOS 本地 DNS 去广告：打开开关后，全系统应用的 DNS 查询都会经过本机拦截服务，命中广告域名规则的直接回空，不再下载广告素材；其余查询原样转发到原本用的 DNS 服务器。

## 做法

- App + NetworkExtension DNS Proxy 扩展（`NEDNSProxyProvider`）。
- 扩展收到 DNS 流（UDP 53 / TCP 53），解析问题段：命中规则回 NXDOMAIN；其余原样转发；转发失败回 SERVFAIL。
- 不解密、不改写任何 HTTPS 内容，不装证书，不读请求体。
- 内置规则：anti-AD（MIT，针对国内应用广告）+ StevenBlack/hosts（MIT，通用广告与追踪），合并去重后打包进应用（`Sources/HAoBlock/Resources/blocklist.txt`，约 18.5 万条）。刷新规则：`python3 tools/update_blocklist.py`。
- 自定义拦截/放行名单存在 App Group 共享区；放行优先；改规则后自动重启扩展生效。
- 拦截统计（次数、最近拦截的域名）同样走 App Group，扩展内节流写入。

## 结构

- `Sources/HAoBlock/` — App（SwiftUI）：开关、状态、统计、自定义规则、关于。
- `Sources/HAoBlockDNSProxy/` — DNS 代理扩展。
- `Sources/Shared/` — 两边共用的纯逻辑：规则引擎、DNS 报文解析、共享区。
- `Tests/HAoBlockTests/` — 单元测试（规则后缀匹配、DNS 报文、黑白名单优先级），模拟器可跑。
- `tools/` — 工程校验、规则刷新脚本。

## 构建

- Codemagic：`primary`（模拟器构建 + 单元测试）、`ipa`（未签名 Release 包 + ldid 签名 + 打包）。
- 直装：IPA 用 ldid 带上 `dns-proxy` 与 App Group entitlements 签名后，经 TrollStore 安装。没有这两个 entitlement，系统不会启动 DNS 代理扩展。
- 部署目标 iOS 18.0（扩展用的 DNS 流接口是 iOS 18 才有的），版本 0.1.0 build 1。

## 注意

- DNS 拦截只能按域名拦：同域名、已缓存的广告拦不住；个别应用因拦截异常时，把它的域名加进放行名单。
- 拦截实效只能在真机上验，模拟器跑不了 NetworkExtension。
