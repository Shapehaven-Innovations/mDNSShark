// mDNSSharkTests/BoxTests.swift
import CoreGraphics
import Testing
@testable import mDNSShark

struct BoxTests {
    @Test func aRowRoundsOnlyTheEndsOfItsBox() {
        #expect(BoxPart(isFirst: true, isLast: true) == .only)
        #expect(BoxPart(isFirst: true, isLast: false) == .first)
        #expect(BoxPart(isFirst: false, isLast: false) == .middle)
        #expect(BoxPart(isFirst: false, isLast: true) == .last)
        #expect(BoxPart.first.topCorner == mDNSShark.Box.corner && BoxPart.first.bottomCorner == 0)
        #expect(BoxPart.last.topCorner == 0 && BoxPart.last.bottomCorner == mDNSShark.Box.corner)
    }

    @Test func aDividerFollowsEveryRowButTheLast() {
        #expect(BoxPart.first.hasDivider && BoxPart.middle.hasDivider)
        #expect(!BoxPart.last.hasDivider && !BoxPart.only.hasDivider)
    }
}
