// What an FCC filing can and cannot show.
import SwiftUI

struct FCCInfoView: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        ScrollView {
            VStack(spacing: 20) {
                VStack(spacing: 8) {
                    Text("The box shows what the maker chose to tell you")
                        .font(.title2.bold())
                        .accessibilityAddTraits(.isHeader)
                    Text("The public test file can show more. The FCC ID opens it.")
                        .font(.subheadline).foregroundStyle(.secondary)
                }
                .multilineTextAlignment(.center)
                feature("wifi", "What else can it talk to?",
                        "Tested radio bands. A Wi-Fi camera may also have Bluetooth or Zigbee that a network scan cannot see.")
                feature("cpu", "What is inside?",
                        "Board photos in many files, so you can see chips and connectors without opening anything.")
                feature("book", "How is it set up?",
                        "A draft manual, often with reset steps and default sign-in details. Change any default password.")
                feature("building.2", "Who filed it?",
                        "The company behind the filing, which may be the maker of an unbranded product.")
                Text("Makers may keep parts private. A filing cannot show firmware version, open ports or known flaws.")
                    .font(.footnote).foregroundStyle(.secondary)
                    .padding(14)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 12))
            }
            .padding(.horizontal, 24)
            .padding(.top, 36)
            .padding(.bottom, 16)
        }
        .safeAreaInset(edge: .bottom) {
            VStack(spacing: 10) {
                Text("Use it on devices you own or are authorized to inspect.")
                    .font(.caption).foregroundStyle(.secondary).multilineTextAlignment(.center)
                Button { dismiss() } label: {
                    Text("Done").fontWeight(.semibold).frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 12)
            .background(Color(.systemBackground))
        }
        .presentationDragIndicator(.visible)
    }

    private func feature(_ symbol: String, _ title: String, _ text: String) -> some View {
        HStack(alignment: .top, spacing: 14) {
            Image(systemName: symbol).font(.title2).foregroundStyle(AppColors.info)
                .frame(width: 32).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.subheadline.bold())
                Text(text).font(.subheadline).foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .accessibilityElement(children: .combine)
    }
}
