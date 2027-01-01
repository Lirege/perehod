import SwiftUI

struct RootView: View {
    @EnvironmentObject private var model: AppModel
    @EnvironmentObject private var vpn: VPNManager
    @State private var selectedTab = 0

    var body: some View {
        TabView(selection: $selectedTab) {
            NavigationView {
                HomeView(selectedTab: $selectedTab)
            }
            .navigationViewStyle(StackNavigationViewStyle())
            .tabItem {
                Label("Главная", systemImage: "house")
            }
            .tag(0)

            NavigationView {
                SubscriptionView()
            }
            .navigationViewStyle(StackNavigationViewStyle())
            .tabItem {
                Label("Подписка", systemImage: "lock")
            }
            .tag(1)

            NavigationView {
                RoutesView()
            }
            .navigationViewStyle(StackNavigationViewStyle())
            .tabItem {
                Label("Маршруты", systemImage: "list.bullet")
            }
            .tag(2)

            NavigationView {
                SettingsView()
            }
            .navigationViewStyle(StackNavigationViewStyle())
            .tabItem {
                Label("Настройки", systemImage: "gear")
            }
            .tag(3)
        }
        .task {
            await vpn.reload()
        }
        .alert("Perehod", isPresented: Binding(
            get: { model.message != nil },
            set: { newValue in
                if !newValue {
                    model.clearMessage()
                }
            }
        )) {
            Button("OK", role: .cancel) {
                model.clearMessage()
            }
        } message: {
            Text(model.message ?? "")
        }
    }
}
