import SwiftUI

@main
struct HAoBlockApp: App {
    @StateObject private var proxy = ProxyController()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(proxy)
                .onAppear { proxy.load() }
        }
    }
}
