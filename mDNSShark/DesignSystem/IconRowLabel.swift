import SwiftUI

/// A row title in the normal text colour with a blue symbol, so links and in-app pages in one list look alike.
struct IconRowLabel: View {
    let title: String
    let systemImage: String

    init(_ title: String, systemImage: String) {
        self.title = title
        self.systemImage = systemImage
    }

    var body: some View {
        Label {
            Text(title).foregroundStyle(Color.primary)
        } icon: {
            Image(systemName: systemImage).foregroundStyle(AppColors.info)
        }
        .font(.body)
    }
}
