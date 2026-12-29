import Foundation

/// Safari 内容拦截扩展入口：Safari 向扩展要规则时，把打包在扩展
/// Bundle 里的 blockerList.json 原样交出去。规则是静态文件，
/// 改规则只需改 blockerList.json 并重新打包；应用侧可用
/// SFContentBlockerManager.reloadContentBlocker 让 Safari 重新拉取。
/// 只管 Safari 网页里的广告元素与广告脚本，管不了 App 内广告
/// （App 内广告靠 DNS 隧道那条线）。
final class ContentBlockerRequestHandler: NSObject, NSExtensionRequestHandling {
    func beginRequest(with context: NSExtensionContext) {
        guard let url = Bundle.main.url(forResource: "blockerList", withExtension: "json"),
              let attachment = try? NSItemProvider(contentsOf: url) else {
            context.cancelRequest(withError: NSError(
                domain: "com.haostudio.haoblock.safari",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "blockerList.json 缺失"]
            ))
            return
        }
        let item = NSExtensionItem()
        item.attachments = [attachment]
        context.completeRequest(returningItems: [item], completionHandler: nil)
    }
}
