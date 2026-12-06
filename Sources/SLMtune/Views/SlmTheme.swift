import SwiftUI
@testable import SLMShared

enum SlmTheme: String, CaseIterable, Identifiable {
    case neon, dark, light
    var id: String { rawValue }

    var title: String {
        switch self {
        case .neon: return L("Неон")
        case .dark: return L("Тёмная")
        case .light: return L("Светлая")
        }
    }

    var canvas: Color {
        switch self {
        case .neon: return Color(red: 0.11, green: 0.045, blue: 0.17)
        case .dark: return Color(red: 0.065, green: 0.065, blue: 0.09)
        case .light: return Color(red: 0.963, green: 0.942, blue: 0.977)
        }
    }

    var card: Color {
        switch self {
        case .neon: return Color(red: 0.18, green: 0.065, blue: 0.26)
        case .dark: return Color(red: 0.082, green: 0.082, blue: 0.11)
        case .light: return Color(red: 0.99, green: 0.98, blue: 1)
        }
    }

    var accent: Color {
        switch self {
        case .neon: return Color(red: 0.85, green: 0.14, blue: 0.96)
        case .dark: return Color(red: 0.72, green: 0.40, blue: 0.70)
        case .light: return Color(red: 0.70, green: 0.08, blue: 0.48)
        }
    }

    var border: Color { accent.opacity(self == .neon ? 0.64 : 0.24) }
}

private struct SlmThemeKey: EnvironmentKey {
    static let defaultValue = SlmTheme.dark
}

extension EnvironmentValues {
    var slmTheme: SlmTheme {
        get { self[SlmThemeKey.self] }
        set { self[SlmThemeKey.self] = newValue }
    }
}
