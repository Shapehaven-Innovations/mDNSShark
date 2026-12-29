import Foundation
import Testing
@testable import mDNSShark

@Suite("Where a user-written request may go")
struct RequestTargetPolicyTests {
    private func verdict(_ url: String, blocked: Set<String> = []) -> RequestTargetPolicy.Verdict {
        RequestTargetPolicy.verdict(urlString: url, blockedAddresses: blocked)
    }

    @Test func httpsToPublicHostIsAllowed() {
        #expect(verdict("https://example.com/a?b=c") == .allowed(.publicName))
        #expect(verdict("https://8.8.8.8/") == .allowed(.publicName))
        #expect(RequestTargetPolicy.message(for: .allowed(.publicName)) == nil)
    }

    @Test(arguments: ["http://192.168.1.20/", "http://10.0.0.1:8080/", "http://127.0.0.1/", " http://192.168.1.20/\n", "HTTP://192.168.1.20"])
    func httpToPrivateIPIsAllowed(url: String) { #expect(verdict(url) == .allowed(.lanAddress)) }

    @Test(arguments: ["http://printer.local/", "http://PRINTER.LOCAL/", "http://printer.local./"])
    func httpToDotLocalIsAllowed(url: String) { #expect(verdict(url) == .allowed(.localName)) }

    @Test(arguments: ["http://router/", "http://Router:8080/", "http://router./"])
    func httpToSingleLabelIsAllowed(url: String) { #expect(verdict(url) == .allowed(.localName)) }

    @Test(arguments: ["http://example.com/", "http://EXAMPLE.com./", "http://notlocal.example/", "http://192.168.1.1@example.com/",
                      "http://local.example.com/", "http://192.168.1.1.example.com/"])
    func httpToPublicNameIsRefused(url: String) { #expect(verdict(url) == .plainHTTPToPublicHost) }

    /// 134744072 and 0x08080808 are 8.8.8.8 without a dot, which must not pass as a local name.
    @Test(arguments: ["http://8.8.8.8/", "http://134744072/", "http://0x08080808/", "http://8.2056/", "http://[2001:db8::1]/",
                      "http://[::ffff:8.8.8.8]/", "http://172.32.0.1/"])
    func httpToPublicIPIsRefused(url: String) { #expect(verdict(url) == .plainHTTPToPublicHost) }

    @Test(arguments: [("100.63.255.255", false), ("100.64.0.0", true), ("100.127.255.255", true), ("100.128.0.0", false)])
    func sharedAddressRangeIsLocal(host: String, local: Bool) {
        #expect(RequestTargetPolicy.isLocal(host) == local)
        #expect(verdict("http://\(host)/") == (local ? .allowed(.lanAddress) : .plainHTTPToPublicHost))
    }

    /// App Transport Security has its own idea of a local address, so ask it. Any other error means it let the request through.
    @Test func iOSAllowsPlainHTTPToTheSharedRange() async throws {
        var request = URLRequest(url: try #require(URL(string: "http://100.64.250.1:9/")))
        request.timeoutInterval = 2
        do { _ = try await URLSession(configuration: .ephemeral).data(for: request) } catch let error as URLError {
            #expect(error.code != .appTransportSecurityRequiresSecureConnection)
        }
    }

    @Test func blockedAddressIsRefusedForAnyScheme() {
        for scheme in ["http", "https", "ftp"] { #expect(verdict("\(scheme)://192.168.1.1/", blocked: ["192.168.1.1"]) == .paymentOrRoadside) }
        #expect(verdict("http://192.168.1.2/", blocked: ["192.168.1.1"]) == .allowed(.lanAddress))
    }

    @Test(arguments: ["3232235777", "0xC0A80101", "0300.0250.1.1", "192.168.257", "192.168.1.1.", "[::ffff:192.168.1.1]", "[::FFFF:C0A8:101]",
                      "%31%39%32.168.1.1", "１９２.168.1.1", "192。168。1。1", "user:pass@192.168.1.1", "192.168.1.1:8443"])
    func blockedAddressIsRefusedHoweverItIsSpelled(host: String) {
        #expect(verdict("http://\(host)/", blocked: ["192.168.1.1"]) == .paymentOrRoadside)
        #expect(verdict("https://\(host)/x", blocked: ["192.168.1.1"]) == .paymentOrRoadside)
    }

    /// Characters that need escaping elsewhere in the URL must not change how the host is read.
    @Test(arguments: ["http://3232235777/a|b?x[]=%20", "http://u|x:p%40@192.168.1.1/%zz", "http://１９２.168.1.1/a b", "http://a@b@192.168.1.1?q=[",
                      "http://evil.example\\@192.168.1.1/", "http://192%2E168.1.1/|", "//192.168.1.1"])
    func escapingElsewhereDoesNotHideABlockedHost(url: String) {
        let url = url.hasPrefix("//") ? "http:" + url : url
        #expect(verdict(url, blocked: ["192.168.1.1"]) == .paymentOrRoadside)
    }

    @Test func blockedIPv6AndNamesMatchAcrossSpellings() {
        for host in ["[fe80::1]", "[FE80:0:0:0:0:0:0:1]", "[fe80::1%25en0]"] {
            #expect(verdict("http://\(host)/", blocked: ["fe80::1%en0"]) == .paymentOrRoadside)
        }
        #expect(verdict("http://Terminal.local./", blocked: ["terminal.local"]) == .paymentOrRoadside)
        #expect(verdict("http://192.168.1.1/", blocked: ["::ffff:192.168.1.1"]) == .paymentOrRoadside)
    }

    @Test func ftpIsUnsupported() {
        #expect(verdict("ftp://192.168.1.1/") == .unsupportedScheme)
        #expect(verdict("file:///etc/hosts") == .unsupportedScheme)
        #expect(verdict("localhost:8080/x") == .unsupportedScheme)
    }

    @Test(arguments: ["", "not a url", "example.com/x", "http://", "https:///x", "http://a..b/", "http://256.1.1.1/", "http://1.2.3.4.5/", "http://010.0.0.1/", "https://08.1.1.1/",
                      "http://192.168.1.1%00.local/", "http://192.168.1.1%20/", "http://example.com%2F.local/", "http://h:0/", "http://h:99999/"])
    func garbageIsInvalid(url: String) {
        #expect(verdict(url) == .invalidURL)
        #expect(RequestTargetPolicy.message(for: verdict(url)) != nil)
    }

    @Test(arguments: ["http://[fe80::1]/", "http://[FE80::1]:8080/", "http://[fe80::1%25en0]/", "http://[::1]/", "http://[fd00::5]/",
                      "http://[::ffff:192.168.1.1]/"])
    func ipv6LinkLocalIsLAN(url: String) { #expect(verdict(url) == .allowed(.lanAddress)) }

    @Test func hostClassReadsBareAndBracketedIPv6() {
        #expect(RequestTargetPolicy.hostClass("fe80::1") == .lanAddress)
        #expect(RequestTargetPolicy.hostClass("[fe80::1]") == .lanAddress)
        // No dot, yet not a local name.
        #expect(RequestTargetPolicy.hostClass("2001:db8::1") == .publicName)
        #expect(RequestTargetPolicy.hostClass("fe80::zz") == .invalid)
    }
}
