// mDNSShark/Topology/TopologyNodeView.swift
import SwiftUI

private extension View {
    /// The card's own colour behind the text, so no line runs through it.
    /// A name is cut in the middle, because endings such as "-08" tell devices apart.
    func mapLabel(width: CGFloat) -> some View {
        lineLimit(1).truncationMode(.middle).padding(.horizontal, 2)
            .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 4))
            .frame(maxWidth: width)
    }
}

/// One node standing for every advertisement that resolved to no device; drawn dashed and grey so it reads as not-a-device.
struct ServicesGroupNodeView: View {
    let count: Int
    let labelWidth: CGFloat

    /// VoiceOver text; the dashed grey border alone says "not a device".
    static func accessibilityLabel(count: Int) -> String {
        "\(count) \(count == 1 ? "service" : "services") without a device"
    }

    var body: some View {
        VStack(spacing: 2) {
            ZStack {
                RoundedRectangle(cornerRadius: 9)
                    .fill(Color(.tertiarySystemGroupedBackground))
                    .frame(width: 40, height: 40)
                    .overlay(RoundedRectangle(cornerRadius: 9)
                        .stroke(Color(.systemGray), style: StrokeStyle(lineWidth: 2, dash: [4, 3])))
                Image(systemName: "network").font(.body).foregroundColor(.secondary)
            }
            VStack(spacing: 0) {
                Text("\(count) \(count == 1 ? "service" : "services")").font(.caption2.weight(.medium))
                Text("no device").font(.caption2).foregroundColor(.secondary)
            }
            .mapLabel(width: labelWidth)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel(Self.accessibilityLabel(count: count))
    }
}

struct TopologyNodeView: View {
    @AppStorage(NameEnding.settingKey) private var showsNameEndings = NameEnding.settingDefault
    let node: TopologyNode
    let labelWidth: CGFloat

    private var borderColor: Color { node.securityStatus.color }

    var body: some View {
        VStack(spacing: 2) {
            ZStack {
                RoundedRectangle(cornerRadius: 9)
                    .fill(Color(.tertiarySystemGroupedBackground))
                    .frame(width: 40, height: 40)
                    .overlay(RoundedRectangle(cornerRadius: 9).stroke(borderColor, lineWidth: 2))
                Image(systemName: node.device.shownIcon)
                    .font(.body).foregroundColor(borderColor)
            }
            .overlay(alignment: .topTrailing) {
                if node.device.securityFindings.hasVendorAdvisory {
                    Image(systemName: "info.circle.fill")
                        .font(.footnote.weight(.bold))
                        .symbolRenderingMode(.palette)
                        .foregroundStyle(.white, AppColors.info)
                        .background(Circle().fill(Color(.systemBackground)).padding(-2))
                        .offset(x: 7, y: -7)
                }
            }
            .overlay(alignment: .bottomLeading) {
                if node.device.isOnLocalSubnet == false {
                    Image(systemName: "arrow.triangle.branch")
                        .font(.caption2.weight(.bold))
                        .foregroundColor(.white)
                        .padding(3)
                        .background(Circle().fill(AppColors.Badge.neutral))
                        .offset(x: -6, y: 6)
                }
            }
            VStack(spacing: 0) {
                Text(verbatim: TopologyNode.mapLabel(node.device.listName(showsEnding: showsNameEndings))).font(.caption2.weight(.medium))
                Text(verbatim: node.device.ipAddress).font(.caption2).foregroundColor(.secondary).minimumScaleFactor(0.6)
            }
            .mapLabel(width: labelWidth)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel(node.accessibilityLabel(showsNameEnding: showsNameEndings))
    }
}
