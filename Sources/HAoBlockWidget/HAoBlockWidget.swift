import SwiftUI
import WidgetKit

/// 桌面小组件：显示今日与累计拦截次数，点开应用。
/// 数据走 App Group；自签把应用组剥掉时读不到，如实显示说明，
/// 不编数字。开关本身在应用或快捷指令里操作，小组件不假装能开关。
struct BlockEntry: TimelineEntry {
    let date: Date
    let todayBlocked: Int
    let totalBlocked: Int
    let groupAvailable: Bool
}

struct BlockProvider: TimelineProvider {
    func placeholder(in context: Context) -> BlockEntry {
        BlockEntry(date: Date(), todayBlocked: 0, totalBlocked: 0, groupAvailable: true)
    }

    func getSnapshot(in context: Context, completion: @escaping (BlockEntry) -> Void) {
        completion(currentEntry())
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<BlockEntry>) -> Void) {
        let entry = currentEntry()
        let next = Calendar.current.date(byAdding: .minute, value: 30, to: Date()) ?? Date()
        completion(Timeline(entries: [entry], policy: .after(next)))
    }

    private func currentEntry() -> BlockEntry {
        let stats = SharedStore.loadStats()
        let today = SharedStore.loadDailyStats().first { $0.day == SharedStore.dayKey() }
        return BlockEntry(
            date: Date(),
            todayBlocked: today?.blocked ?? 0,
            totalBlocked: stats.blocked,
            groupAvailable: SharedStore.appGroupAvailable
        )
    }
}

struct BlockWidgetView: View {
    var entry: BlockEntry
    @Environment(\.widgetFamily) private var family

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Image(systemName: "shield.lefthalf.filled")
                    .foregroundStyle(.teal)
                Text("HAoBlock")
                    .font(.headline)
            }
            if entry.groupAvailable {
                Text("今日拦截 \(entry.todayBlocked) 次")
                    .font(family == .systemSmall ? .subheadline : .title3)
                    .fontWeight(.semibold)
                Text("累计 \(entry.totalBlocked) 次")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            } else {
                Text("当前签名没有应用组，读不到拦截统计。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        .containerBackground(.background, for: .widget)
        .widgetURL(URL(string: "haoblock://home"))
    }
}

struct HAoBlockWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "HAoBlockWidget", provider: BlockProvider()) { entry in
            BlockWidgetView(entry: entry)
        }
        .configurationDisplayName("HAoBlock 拦截")
        .description("显示今日与累计拦截次数，点开应用开关拦截。")
        .supportedFamilies([.systemSmall, .systemMedium])
    }
}

@main
struct HAoBlockWidgetBundle: WidgetBundle {
    var body: some Widget {
        HAoBlockWidget()
    }
}
