import SwiftUI

struct SettingsView: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.openURL) private var openURL

    var body: some View {
        List {
            Section(header: Text("Тема")) {
                ForEach(ThemeMode.allCases, id: \.self) { mode in
                    Button(action: {
                        model.setTheme(mode)
                    }) {
                        HStack {
                            Text(mode.title)
                                .foregroundColor(.primary)
                            Spacer()
                            if model.themeMode == mode {
                                Image(systemName: "checkmark")
                                    .foregroundColor(.accentColor)
                            }
                        }
                    }
                    .buttonStyle(.plain)
                }
            }

            Section(header: Text("Раздельный туннель")) {
                Text("На iOS раздельный туннель по приложениям недоступен. Маршруты задаются по сервисам и своим сайтам: выбранные идут через резерв, остальной трафик — напрямую.")
                    .font(.footnote)
                    .foregroundColor(.secondary)
            }

            Section(header: Text("О приложении")) {
                Text("Perehod для iOS \(AppInfo.version) (\(AppInfo.build))")
                    .font(.subheadline)
                Text("Ядро perehod-mobile-core: \(model.coreVersion)")
                    .font(.footnote)
                Text("Лицензия: GNU GPL v3. Исходный код открыт в репозитории Lirege/perehod (каталог mobile/ios).")
                    .font(.footnote)
                Text("Используется библиотека libbox из sing-box v1.14.11 (GNU GPL v3 с дополнительным условием). Проект не связан с SagerNet; название «sing-box» не используется как имя приложения. Исходники движка: SagerNet/sing-box, тег v1.14.11.")
                    .font(.footnote)
                Text("Приложение не собирает телеметрию и не передаёт данные третьим лицам. Секреты подписки хранятся только в связке ключей iOS (Keychain) и не пишутся в логи.")
                    .font(.footnote)
                Button("Открыть исходный код") {
                    if let url = URL(string: "https://github.com/Lirege/perehod") {
                        openURL(url)
                    }
                }
            }
        }
        .listStyle(GroupedListStyle())
        .navigationTitle("Настройки")
        .navigationBarTitleDisplayMode(.inline)
    }
}
