// mDNSShark/Security/SecurityReportPDF.swift
import UIKit
import CoreText

/// Draws the report as real text, so it can be searched, copied and read aloud. Print sizes and colours are fixed on purpose.
enum SecurityReportPDF {
    static let fileKind = "security-report"
    static let a4 = CGSize(width: 595.2, height: 841.8)
    static let letter = CGSize(width: 612, height: 792)
    static var localPageSize: CGSize { Locale.current.measurementSystem == .us ? letter : a4 }

    private static let margin: CGFloat = 54
    private static let footerHeight: CGFloat = 28
    /// Marks a heading, which never ends a page on its own.
    private static let keepWithNext = NSAttributedString.Key("keepWithNext")

    static func data(_ report: SecurityReport, pageSize: CGSize = localPageSize) -> Data {
        let body = body(report)
        let framesetter = CTFramesetterCreateWithAttributedString(body)
        let frame = CGRect(x: margin, y: margin + footerHeight, width: pageSize.width - 2 * margin, height: pageSize.height - 2 * margin - footerHeight)
        let pages = pages(of: body, framesetter: framesetter, frame: frame)

        let format = UIGraphicsPDFRendererFormat()
        format.documentInfo = [kCGPDFContextTitle as String: SecurityReport.title, kCGPDFContextCreator as String: "mDNSShark"]
        let renderer = UIGraphicsPDFRenderer(bounds: CGRect(origin: .zero, size: pageSize), format: format)
        return renderer.pdfData { context in
            for (index, range) in pages.enumerated() {
                context.beginPage()
                let cg = context.cgContext
                // Core Text draws from the bottom left corner.
                cg.textMatrix = .identity
                cg.translateBy(x: 0, y: pageSize.height)
                cg.scaleBy(x: 1, y: -1)
                CTFrameDraw(CTFramesetterCreateFrame(framesetter, range, CGPath(rect: frame, transform: nil), nil), cg)
                draw(footer: SecurityReport.date(report.generatedAt), at: margin, alignRight: false, pageSize: pageSize, in: cg)
                draw(footer: "Page \(index + 1) of \(pages.count)", at: pageSize.width - margin, alignRight: true, pageSize: pageSize, in: cg)
            }
        }
    }

    private static func draw(footer: String, at x: CGFloat, alignRight: Bool, pageSize: CGSize, in context: CGContext) {
        let line = CTLineCreateWithAttributedString(text(footer, size: 9, color: grey))
        let width = CTLineGetTypographicBounds(line, nil, nil, nil)
        context.textPosition = CGPoint(x: alignRight ? x - width : x, y: margin)
        CTLineDraw(line, context)
    }

    /// The characters each page holds. A page that would end on headings gives them to the next one.
    private static func pages(of body: NSAttributedString, framesetter: CTFramesetter, frame: CGRect) -> [CFRange] {
        let string = body.string as NSString
        var pages: [CFRange] = []
        var start = 0
        while start < body.length {
            let visible = CTFrameGetVisibleStringRange(CTFramesetterCreateFrame(framesetter, CFRange(location: start, length: 0), CGPath(rect: frame, transform: nil), nil))
            guard visible.length > 0 else { break }
            var end = start + visible.length
            while end < body.length, end > start, body.attribute(keepWithNext, at: end - 1, effectiveRange: nil) != nil {
                end = string.paragraphRange(for: NSRange(location: end - 1, length: 0)).location
            }
            if end <= start { end = start + visible.length }
            pages.append(CFRange(location: start, length: end - start))
            start = end
        }
        return pages
    }

    // MARK: text

    private static let black = UIColor(white: 0, alpha: 1)
    private static let grey = UIColor(white: 0.35, alpha: 1)

    private static func color(_ severity: Severity) -> UIColor {
        switch severity {
        case .critical: return UIColor(AppColors.Badge.critical)
        case .warning: return UIColor(AppColors.Badge.warning)
        case .informational: return UIColor(AppColors.Badge.info)
        }
    }

    private static func body(_ report: SecurityReport) -> NSAttributedString {
        let out = NSMutableAttributedString()
        func add(_ string: String, size: CGFloat = 10.5, bold: Bool = false, color: UIColor = black, before: CGFloat = 0, after: CGFloat = 3,
                 indent: CGFloat = 0, heading: Bool = false) {
            // A line break inside a value must not start a new paragraph with its own spacing.
            let line = string.components(separatedBy: .newlines).joined(separator: "\u{2028}")
            out.append(text(line + "\n", size: size, bold: bold, color: color, before: before, after: after, indent: indent, heading: heading))
        }
        add(SecurityReport.title, size: 22, bold: true, after: 4)
        add("Generated: \(SecurityReport.date(report.generatedAt))", color: grey)
        add(report.threatData, color: grey, after: 8)
        add(report.disclaimer, after: 6)
        add("Summary", size: 15, bold: true, before: 12, after: 5, heading: true)
        for line in report.summary { add(line) }
        add("Findings", size: 15, bold: true, before: 14, after: 5, heading: true)
        for group in report.groups {
            add(group.heading, size: 12, bold: true, before: 10, after: 4, heading: true)
            if let vendor = group.vendorLine { add(vendor, color: grey, heading: true) }
            for f in group.findings {
                add("\(f.label): \(f.title)", bold: true, color: f.source == .vendorAdvisory ? grey : color(f.severity), before: 5, after: 2, indent: 12, heading: true)
                for line in SecurityReport.details(f) { add(line, indent: 12) }
            }
        }
        if let clean = report.cleanLine { add(clean, before: 6) }
        for (index, line) in SecurityReport.closing.enumerated() { add(line, size: 9, color: grey, before: index == 0 ? 16 : 0) }
        return out
    }

    private static func text(_ string: String, size: CGFloat, bold: Bool = false, color: UIColor, before: CGFloat = 0, after: CGFloat = 0,
                             indent: CGFloat = 0, heading: Bool = false) -> NSAttributedString {
        let style = NSMutableParagraphStyle()
        style.paragraphSpacingBefore = before
        style.paragraphSpacing = after
        style.firstLineHeadIndent = indent
        style.headIndent = indent
        style.lineSpacing = 1.5
        var attributes: [NSAttributedString.Key: Any] = [
            .font: UIFont.systemFont(ofSize: size, weight: bold ? .semibold : .regular),
            NSAttributedString.Key(kCTForegroundColorAttributeName as String): color.cgColor,
            .paragraphStyle: style
        ]
        if heading { attributes[keepWithNext] = true }
        return NSAttributedString(string: string, attributes: attributes)
    }
}
