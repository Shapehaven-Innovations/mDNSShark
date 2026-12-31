import SwiftUI

/// The shark of the app header as an outline, so it stays sharp at any size.
struct SharkShape: Shape {
    static let aspectRatio: CGFloat = 2.68

    /// Corners in thousandths of the width and height.
    private static let corners: [(Int, Int)] = [
        (582, 999), (659, 875), (726, 729), (814, 717), (884, 677), (899, 657), (920, 609), (958, 594), (989, 556), (1000, 523), (995, 489), (750, 328),
        (596, 278), (530, 88), (511, 43), (482, 0), (469, 5), (464, 26), (479, 179), (478, 259), (465, 311), (427, 348), (281, 451), (264, 446),
        (244, 419), (234, 416), (227, 435), (222, 487), (210, 511), (202, 506), (146, 373), (98, 291), (21, 203), (0, 208), (0, 237), (39, 318),
        (76, 427), (125, 615), (129, 701), (120, 783), (95, 888), (94, 906), (98, 920), (109, 915), (128, 877), (174, 749), (194, 749), (205, 708),
        (211, 655), (221, 629), (278, 642), (288, 663), (296, 716), (302, 727), (311, 724), (338, 644), (351, 642), (382, 667), (396, 732), (411, 727),
        (443, 692), (462, 692), (501, 717), (589, 739), (605, 752), (609, 786), (566, 971), (570, 997)
    ]

    func path(in rect: CGRect) -> Path {
        let points = Self.corners.map { CGPoint(x: rect.minX + rect.width * CGFloat($0.0) / 1000, y: rect.minY + rect.height * CGFloat($0.1) / 1000) }
        func middle(_ a: CGPoint, _ b: CGPoint) -> CGPoint { CGPoint(x: (a.x + b.x) / 2, y: (a.y + b.y) / 2) }
        guard let first = points.first, let last = points.last else { return Path() }
        // Curves run from middle to middle, so every corner is rounded.
        var path = Path()
        path.move(to: middle(last, first))
        for (index, point) in points.enumerated() {
            path.addQuadCurve(to: middle(point, points[(index + 1) % points.count]), control: point)
        }
        path.closeSubpath()
        return path
    }
}

/// Flat teal with a quiet shark along the bottom; the system drops both in tinted modes.
struct SharkBackground: View {
    var body: some View {
        GeometryReader { card in
            SharkShape()
                .fill(WidgetPalette.shark)
                .aspectRatio(SharkShape.aspectRatio, contentMode: .fit)
                .frame(width: min(card.size.width * 0.86, 230))
                .padding(10)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottomTrailing)
        }
        .background(WidgetPalette.background)
        .accessibilityHidden(true)
    }
}
