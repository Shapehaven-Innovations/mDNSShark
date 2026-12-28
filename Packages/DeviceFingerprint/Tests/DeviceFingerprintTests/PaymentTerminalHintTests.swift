import XCTest
@testable import DeviceFingerprint

final class PaymentTerminalHintTests: XCTestCase {
    func test_everyListedName_isARealTableString() throws {
        let repoRoot = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in url.deletingLastPathComponent() }
        let text = try String(contentsOf: repoRoot.appendingPathComponent("mDNSShark/Resources/oui-database.txt"), encoding: .utf8)
        let vendors = Set(OUIDataset.parse(text).values)
        for name in PaymentTerminalHint.vendorNames { XCTAssertTrue(vendors.contains(name), name) }
    }

    func test_lookalikes_doNotMatch() {
        for name in ["Blue Clover Devices", "CLOVER ELECTRONICS CO.,LTD.", "Clovertech, Inc.", "Cloverleaf Communications Inc."] {
            XCTAssertFalse(PaymentTerminalHint.isPaymentTerminalVendor(name), name)
        }
    }
}
