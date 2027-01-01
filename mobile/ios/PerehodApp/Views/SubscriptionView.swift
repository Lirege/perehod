import SwiftUI

struct SubscriptionView: View {
    @EnvironmentObject private var model: AppModel
    @EnvironmentObject private var vpn: VPNManager
    @State private var input = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("Подписка")
                    .font(.title2)
                    .bold()
                Text("Импорт ключа incy://crypt1/… или HTTPS-ссылки подписки. Ключ и серверы хранятся в связке ключей iOS (Keychain, WhenUnlockedThisDeviceOnly) и не попадают в логи или резервные копии.")
                    .font(.footnote)
                    .foregroundColor(.secondary)

                ZStack(alignment: .topLeading) {
                    if input.isEmpty {
                        Text("Ключ incy://… или ссылка https://…")
                            .foregroundColor(.gray)
                            .padding(.top, 8)
                            .padding(.leading, 5)
                    }
                    TextEditor(text: $input)
                        .frame(minHeight: 110)
                        .disabled(model.busy)
                        .textInputAutocapitalization(.never)
                        .disableAutocorrection(true)
                }
                .padding(4)
                .background(
                    RoundedRectangle(cornerRadius: 8)
                        .stroke(Color.gray.opacity(0.4), lineWidth: 1)
                )
                .onChange(of: input) { newValue in
                    if newValue.count > 20000 {
                        input = String(newValue.prefix(20000))
                    }
                }
                .onChange(of: model.clearInputToken) { _ in
                    input = ""
                }

                Button(action: {
                    model.importSubscription(input)
                }) {
                    HStack(spacing: 8) {
                        if model.busy {
                            ProgressView()
                        }
                        Text("Импортировать")
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.busy || input.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                if let subscription = model.subscription {
                    SubscriptionCard(subscription: subscription, busy: model.busy, onRefresh: {
                        model.refreshSubscription()
                    }, onDelete: {
                        model.deleteSubscription(vpn: vpn)
                    })
                } else {
                    Text("Подписка ещё не импортирована. Ключ INCY или ссылку на подписку можно получить у провайдера.")
                        .font(.subheadline)
                }
            }
            .padding(20)
        }
        .navigationTitle("Подписка")
        .navigationBarTitleDisplayMode(.inline)
    }
}

private struct SubscriptionCard: View {
    let subscription: SubscriptionInfo
    let busy: Bool
    let onRefresh: () -> Void
    let onDelete: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Текущая подписка")
                .font(.headline)
            Text(subscription.displayName)
                .font(.subheadline)
                .bold()
            Text("Источник: \(subscription.maskedSource)")
                .font(.footnote)
            Text("Тип: \(sourceKindLabel(subscription.sourceKind))")
                .font(.footnote)
                .foregroundColor(.secondary)
            Text("Серверов: \(subscription.serversCount)\(skippedSuffix)")
                .font(.footnote)
                .foregroundColor(.secondary)
            if let updated = subscription.updatedAt, !updated.isEmpty {
                Text("Обновлено: \(updated)")
                    .font(.footnote)
                    .foregroundColor(.secondary)
            }
            if let info = subscription.userinfo {
                Text(trafficText(info))
                    .font(.footnote)
                    .foregroundColor(.secondary)
            }
            Text("Секреты подписки (UUID, пароли, ключи) не отображаются и не пишутся в логи.")
                .font(.footnote)
                .foregroundColor(.secondary)
                .padding(.top, 4)
            HStack(spacing: 12) {
                Button("Обновить", action: onRefresh)
                    .buttonStyle(.bordered)
                    .disabled(busy)
                Button("Удалить", role: .destructive, action: onDelete)
                    .buttonStyle(.bordered)
                    .disabled(busy)
            }
            .padding(.top, 4)
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 12).fill(Color.gray.opacity(0.12)))
    }

    private var skippedSuffix: String {
        subscription.skippedCount > 0 ? " · пропущено серверов: \(subscription.skippedCount)" : ""
    }

    private func sourceKindLabel(_ kind: String) -> String {
        switch kind {
        case "crypt1":
            return "ключ incy (локальное декодирование)"
        case "subscription_url":
            return "ссылка подписки"
        case "links":
            return "набор ссылок"
        case "sing_box_json":
            return "JSON sing-box"
        default:
            return kind.isEmpty ? "неизвестно" : kind
        }
    }

    private func trafficText(_ info: SubscriptionUserInfo) -> String {
        let total = info.total > 0 ? formatBytes(info.total) : "без лимита"
        let used = formatBytes(info.upload + info.download)
        return "Трафик: \(used) из \(total)\(expireSuffix(info.expire))"
    }

    private func formatBytes(_ bytes: Int64) -> String {
        if bytes <= 0 { return "0 Б" }
        let units = ["Б", "КБ", "МБ", "ГБ", "ТБ"]
        var value = Double(bytes)
        var index = 0
        while value >= 1024.0 && index < units.count - 1 {
            value /= 1024.0
            index += 1
        }
        if index == 0 {
            return "\(bytes) \(units[index])"
        }
        return String(format: "%.1f %@", value, units[index])
    }

    private func expireSuffix(_ expire: Int64?) -> String {
        guard let expire = expire, expire > 0 else { return "" }
        let date = Date(timeIntervalSince1970: TimeInterval(expire))
        let formatter = DateFormatter()
        formatter.dateFormat = "dd.MM.yyyy"
        return " · до \(formatter.string(from: date))"
    }
}
