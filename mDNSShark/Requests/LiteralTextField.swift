// mDNSShark/Requests/LiteralTextField.swift
import SwiftUI

/// A growing monospaced text field that keeps text as typed. SwiftUI's own fields cannot turn off curly quotes and long dashes, which break JSON.
struct LiteralTextField: View {
    let label: String
    @Binding var text: String
    var prompt = ""
    var allowsNewLines = false
    /// A pasted cURL command replaces the text, line breaks included.
    var takesCommands = false
    var keyboard = UIKeyboardType.asciiCapable
    var color = UIColor.label

    var body: some View {
        LiteralTextView(label: label, text: $text, allowsNewLines: allowsNewLines, takesCommands: takesCommands, keyboard: keyboard, color: color)
            .overlay(alignment: .topLeading) {
                if text.isEmpty {
                    Text(verbatim: prompt).font(.system(.subheadline, design: .monospaced)).foregroundStyle(.tertiary)
                        .allowsHitTesting(false).accessibilityHidden(true)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

private struct LiteralTextView: UIViewRepresentable {
    let label: String
    @Binding var text: String
    let allowsNewLines: Bool
    let takesCommands: Bool
    let keyboard: UIKeyboardType
    let color: UIColor

    func makeUIView(context: Context) -> UITextView {
        let view = UITextView()
        view.delegate = context.coordinator
        view.isScrollEnabled = false
        view.backgroundColor = .clear
        view.textContainerInset = .zero
        view.textContainer.lineFragmentPadding = 0
        view.autocorrectionType = .no
        view.autocapitalizationType = .none
        view.spellCheckingType = .no
        view.smartQuotesType = .no
        view.smartDashesType = .no
        view.smartInsertDeleteType = .no
        view.inlinePredictionType = .no
        view.keyboardType = keyboard
        view.returnKeyType = allowsNewLines ? .default : .done
        view.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        return view
    }

    func updateUIView(_ view: UITextView, context: Context) {
        context.coordinator.parent = self
        view.accessibilityLabel = label
        let size = UIFont.preferredFont(forTextStyle: .subheadline, compatibleWith: view.traitCollection).pointSize
        if view.font?.pointSize != size { view.font = .monospacedSystemFont(ofSize: size, weight: .regular) }
        // Setting it restyles the whole text, so not on every key press.
        if view.textColor != color { view.textColor = color }
        // Unfinished input of a keyboard that composes characters must not be replaced.
        if view.text != text, view.markedTextRange == nil { view.text = text }
    }

    func sizeThatFits(_ proposal: ProposedViewSize, uiView: UITextView, context: Context) -> CGSize? {
        guard let width = proposal.width, width.isFinite, width > 0 else { return nil }
        return CGSize(width: width, height: uiView.sizeThatFits(CGSize(width: width, height: .greatestFiniteMagnitude)).height)
    }

    func makeCoordinator() -> Coordinator { Coordinator(parent: self) }

    final class Coordinator: NSObject, UITextViewDelegate {
        var parent: LiteralTextView

        init(parent: LiteralTextView) { self.parent = parent }

        func textViewDidChange(_ view: UITextView) { parent.text = view.text }

        func textView(_ view: UITextView, shouldChangeTextIn range: NSRange, replacementText text: String) -> Bool {
            if parent.takesCommands, CurlCommand.isCommand(text) {
                view.text = text
                parent.text = text
                return false
            }
            guard !parent.allowsNewLines, text.contains(where: \.isNewline) else { return true }
            if text == "\n" {
                view.resignFirstResponder()
            } else if let start = view.position(from: view.beginningOfDocument, offset: range.location),
                      let end = view.position(from: start, offset: range.length), let replaced = view.textRange(from: start, to: end) {
                // A pasted value often ends with a line break.
                view.replace(replaced, withText: text.filter { !$0.isNewline })
                parent.text = view.text
            }
            return false
        }
    }
}
