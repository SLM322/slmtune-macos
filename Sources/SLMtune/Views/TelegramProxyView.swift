import AppKit
import SwiftUI
import UniformTypeIdentifiers
@testable import SLMShared

struct TelegramProxyView: View {
    private static let releases = URL(string: "https://github.com/Flowseal/tg-ws-proxy/releases/latest")!
    @AppStorage("telegramProxyAppPath") private var appPath = ""
    @State private var launchError: String?
    @State private var launching = false

    private var installedApp: URL? {
        let candidates = [appPath, "/Applications/TgWsProxy.app",
                          NSHomeDirectory() + "/Applications/TgWsProxy.app"]
        return candidates.filter { !$0.isEmpty }.map { URL(fileURLWithPath: $0) }
            .first { Bundle(url: $0)?.executableURL != nil }
    }

    var body: some View {
        Page(title: L("Telegram без VPN"), subtitle: L("Локальный MTProto-прокси TG WS Proxy от Flowseal запускается отдельно от VPN.")) {
            Card(title: "Telegram Desktop") {
                Text(L("Установите macOS-версию TG WS Proxy, запустите её и откройте ссылку подключения из меню прокси. Подтвердите её в Telegram Desktop."))
                    .foregroundStyle(Slm.text2)
                HStack {
                    Button(L("Открыть TG WS Proxy"), action: launch)
                        .buttonStyle(.borderedProminent)
                        .disabled(installedApp == nil || launching)
                    Button(L("Выбрать приложение…"), action: chooseApplication)
                        .disabled(launching)
                    Link(L("Скачать TG WS Proxy"), destination: Self.releases)
                }
                if let app = installedApp { Text(app.lastPathComponent).font(.caption).foregroundStyle(Slm.text2) }
                if let launchError { Text(launchError).foregroundStyle(Slm.err) }
            }
        }
    }

    private func chooseApplication() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.applicationBundle]
        panel.directoryURL = URL(fileURLWithPath: "/Applications", isDirectory: true)
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        guard url.lastPathComponent.lowercased().filter({ $0.isLetter }) == "tgwsproxyapp",
              Bundle(url: url)?.executableURL != nil else {
            launchError = L("Выберите установленное приложение TgWsProxy.app.")
            return
        }
        appPath = url.path
        launchError = nil
    }

    private func launch() {
        guard let app = installedApp else { return }
        launchError = nil
        launching = true
        Task { @MainActor in
            defer { launching = false }
            do {
                _ = try await NSWorkspace.shared.openApplication(at: app, configuration: NSWorkspace.OpenConfiguration())
            } catch {
                launchError = error.localizedDescription
            }
        }
    }
}
