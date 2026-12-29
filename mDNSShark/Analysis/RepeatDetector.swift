// mDNSShark/Analysis/RepeatDetector.swift
import Foundation

/// Finds connections that repeat on a timer. Strict on purpose: an irregular rhythm is never reported.
enum RepeatDetector {
    struct Rule: Equatable {
        var minimumConnections = 5
        var minimumMedianGap: TimeInterval = 2
        var minimumSpan: TimeInterval = 10
        /// The connections must also cover this many median gaps.
        var minimumPeriods = 4.0
        var tolerance = 0.2
        var requiredShare = 0.75
    }

    /// The median gap between connection starts when the rule holds.
    static func period(starts: [Date], rule: Rule = Rule()) -> TimeInterval? {
        let starts = starts.sorted()
        guard starts.count >= max(rule.minimumConnections, 2), let first = starts.first, let last = starts.last else { return nil }
        let gaps = zip(starts.dropFirst(), starts).map { $0.timeIntervalSince($1) }.sorted()
        let middle = gaps.count / 2
        let median = gaps.count.isMultiple(of: 2) ? (gaps[middle - 1] + gaps[middle]) / 2 : gaps[middle]
        let span = last.timeIntervalSince(first)
        // A millisecond of slack, because sums of dates are not exact.
        guard median >= rule.minimumMedianGap - 0.001, span >= max(rule.minimumSpan, rule.minimumPeriods * median) - 0.001 else { return nil }
        let steady = gaps.filter { abs($0 - median) <= rule.tolerance * median }.count
        return Double(steady) >= rule.requiredShare * Double(gaps.count) ? median : nil
    }

    static func text(period: TimeInterval) -> String {
        let seconds = Int(period.rounded())
        return seconds < 120 ? "about every \(seconds) s" : "about every \(Int((period / 60).rounded())) min"
    }
}
