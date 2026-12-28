// mDNSShark/Analysis/RecommendationRowView.swift
import SwiftUI

struct RecommendationRowView: View {
    let rec: SecurityRecommendation
    @EnvironmentObject var coordinator: AppCoordinator

    private var color: Color { rec.severity.color }
    private var icon: String {
        switch rec.severity {
        case .critical:      return "exclamationmark.triangle.fill"
        case .warning:       return "shield.fill"
        case .informational: return "point.3.connected.trianglepath.dotted"
        }
    }

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: icon).foregroundStyle(color).font(.title3)
                .dynamicTypeSize(...DynamicTypeSize.accessibility1)
                .frame(minWidth: 28).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(rec.title).font(.headline).foregroundStyle(rec.severity.textColor)
                Text(rec.description).font(.subheadline).foregroundStyle(.secondary)
                if let title = rec.actionTitle {
                    Button { follow(rec.action) } label: { Text(title).font(.subheadline.weight(.semibold)).tapTarget() }
                        .buttonStyle(.borderless)
                }
            }
        }
    }

    private func follow(_ action: RecommendationAction?) {
        switch action {
        case .navigateToSecurity: coordinator.navigation.selected = .security
        case .navigateToTopology: coordinator.navigation.selected = .topology
        case .none: break
        }
    }
}
