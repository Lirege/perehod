import SwiftUI

struct HomeView: View {
    @EnvironmentObject private var model: AppModel
    @EnvironmentObject private var vpn: VPNManager
    @Binding var selectedTab: Int

    private var isActive: Bool {
        switch vpn.status {
        case .connected, .connecting, .reasserting, .disconnecting:
            return true
        default:
            return false
        }
    }

    private var running: Bool {
        vpn.status == .connected
    }

    private var starting: Bool {
        vpn.status == .connecting || vpn.status == .reasserting || (model.busy && isActive)
    }

    private var statusTitle: String {
        switch vpn.status {
        case .connected:
            return "Защита включена"
        case .connecting, .reasserting:
            return "Запуск защиты…"
        case .disconnecting:
            return "Остановка…"
        default:
            return "Защита выключена"
        }
    }

    private var statusText: String {
        switch vpn.status {
        case .connected:
            return "Выбранные сервисы и свои сайты идут через резерв. Остальной трафик — напрямую."
        case .connecting, .reasserting:
            return "Поднимаем туннель и применяем маршруты. Разрешите VPN в системном запросе, если он появился."
        case .disconnecting:
            return "Туннель останавливается, интернет идёт напрямую."
        default:
            if let error = vpn.lastError, !error.isEmpty {
                return error
            }
            if let error = model.lastErrorMessage, !error.isEmpty {
                return error
            }
            return "Интернет идёт напрямую, обход не активен."
        }
    }

    private var statusDot: Color {
        switch vpn.status {
        case .connected:
            return Color(red: 0.18, green: 0.49, blue: 0.20)
        case .disconnecting:
            return .orange
        default:
            if vpn.lastError != nil || model.lastErrorMessage != nil {
                return .red
            }
            return .gray
        }
    }

    private var buttonTitle: String {
        if model.busy && !isActive {
            return "Запуск…"
        }
        if starting {
            return "Запуск…"
        }
        if isActive {
            return "Выключить защиту"
        }
        return "Включить защиту"
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Perehod")
                        .font(.largeTitle)
                        .bold()
                    Text("Мобильная защита доступа · версия \(AppInfo.version)")
                        .font(.subheadline)
                        .foregroundColor(.secondary)
                }

                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 10) {
                        Circle()
                            .fill(statusDot)
                            .frame(width: 14, height: 14)
                        Text(statusTitle)
                            .font(.title3)
                            .bold()
                    }
                    Text(statusText)
                        .font(.subheadline)
                        .foregroundColor(.secondary)
                    Button(action: {
                        model.toggleProtection(vpn: vpn)
                    }) {
                        Text(buttonTitle)
                            .font(.headline)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 6)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(isActive ? Color.red : Color.accentColor)
                    .disabled(model.busy || starting)
                }
                .padding(16)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 12).fill(Color.gray.opacity(0.12)))

                VStack(alignment: .leading, spacing: 6) {
                    Text("Подписка")
                        .font(.headline)
                    if let subscription = model.subscription {
                        Text(subscription.displayName)
                            .font(.subheadline)
                            .bold()
                        Text("Серверов: \(subscription.serversCount) · источник: \(subscription.maskedSource)")
                            .font(.footnote)
                            .foregroundColor(.secondary)
                        if let server = subscription.servers.first(where: { $0.tag == model.selectedServerTag }) ?? subscription.servers.first {
                            Text("Сервер: \(server.displayName) (\(server.proto)/\(server.transport))")
                                .font(.footnote)
                                .foregroundColor(.secondary)
                        }
                    } else {
                        Text("Подписка не импортирована")
                            .font(.subheadline)
                        Button("Перейти к импорту") {
                            selectedTab = 1
                        }
                        .font(.subheadline)
                    }
                }
                .padding(16)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 12).fill(Color.gray.opacity(0.12)))

                VStack(alignment: .leading, spacing: 8) {
                    Text("Честно о защите")
                        .font(.headline)
                    Text("Защита доступа: обход блокировок. Это не VPN-анонимность: обычный трафик идёт напрямую.")
                        .font(.subheadline)
                    Text("Через резерв (вашу подписку) идут только выбранные сервисы и свои сайты. Если защита остановится или VPN-разрешение будет отозвано, интернет продолжит работать напрямую.")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                    Text("Приложение не собирает телеметрию и не показывает рекламу.")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
                .padding(16)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 12).fill(Color.gray.opacity(0.12)))

                Text("Ядро perehod-mobile-core: \(model.coreVersion)")
                    .font(.footnote)
                    .foregroundColor(.secondary)
            }
            .padding(20)
        }
        .navigationTitle("Главная")
        .navigationBarTitleDisplayMode(.inline)
    }
}
