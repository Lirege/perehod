import SwiftUI

struct RoutesView: View {
    @EnvironmentObject private var model: AppModel
    @State private var newDomain = ""

    private var servers: [ServerInfo] {
        model.subscription?.servers ?? []
    }

    var body: some View {
        List {
            Section {
                Text("Отмеченные сервисы и свои сайты идут через резерв (подписку). Остальной трафик — напрямую (fail-open). Изменения применяются при следующем запуске защиты.")
                    .font(.footnote)
                    .foregroundColor(.secondary)
            }

            Section(header: Text("Сервисы через резерв")) {
                ForEach(model.services) { toggle in
                    Toggle(isOn: Binding(
                        get: { toggle.enabled },
                        set: { newValue in
                            model.toggleService(id: toggle.service.id, enabled: newValue)
                        }
                    )) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(toggle.service.title)
                            Text(toggle.service.domains.joined(separator: ", "))
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                    }
                }
            }

            Section(header: Text("Свои сайты")) {
                HStack {
                    TextField("example.com", text: $newDomain)
                        .textInputAutocapitalization(.never)
                        .disableAutocorrection(true)
                    Button("Добавить") {
                        if model.addCustomDomain(newDomain) {
                            newDomain = ""
                        }
                    }
                    .disabled(newDomain.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
                if model.customDomains.isEmpty {
                    Text("Своих сайтов пока нет.")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                } else {
                    ForEach(model.customDomains, id: \.self) { domain in
                        HStack {
                            Text(domain)
                            Spacer()
                            Button(action: {
                                model.removeCustomDomain(domain)
                            }) {
                                Image(systemName: "trash")
                            }
                            .buttonStyle(.borderless)
                            .accessibilityLabel("Удалить \(domain)")
                        }
                    }
                }
            }

            Section(header: Text("Сервер из подписки")) {
                if servers.isEmpty {
                    Text("Сначала импортируйте подписку во вкладке «Подписка».")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                } else {
                    ForEach(servers) { server in
                        Button(action: {
                            model.selectServer(server.tag)
                        }) {
                            HStack(alignment: .center, spacing: 10) {
                                Image(systemName: isSelected(server) ? "checkmark.circle.fill" : "circle")
                                    .foregroundColor(isSelected(server) ? .accentColor : .secondary)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(server.displayName)
                                        .foregroundColor(.primary)
                                    Text("\(server.proto) · \(server.transport) · \(server.security) · \(server.tag)")
                                        .font(.caption)
                                        .foregroundColor(.secondary)
                                }
                            }
                        }
                        .buttonStyle(.plain)
                    }
                }
                Text("Выбранный сервер становится основным в селекторе «proxy» при сборке конфига (при следующем запуске защиты).")
                    .font(.footnote)
                    .foregroundColor(.secondary)
            }
        }
        .listStyle(GroupedListStyle())
        .navigationTitle("Маршруты")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func isSelected(_ server: ServerInfo) -> Bool {
        let selected = model.selectedServerTag ?? servers.first?.tag
        return server.tag == selected
    }
}
