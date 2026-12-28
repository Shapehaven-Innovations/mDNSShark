import Foundation

/// The parts of HAR 1.2 the writer fills. Optional fields are left out of the JSON when nil.
struct HARFile: Encodable {
    var log: HARLog
}

struct HARLog: Encodable {
    var version = "1.2"
    var creator: HARCreator
    var entries: [HAREntry]
    var comment: String?
}

struct HARCreator: Encodable {
    var name = "mDNSShark"
    var version: String
}

struct HAREntry: Encodable {
    var startedDateTime: String
    var time: Double
    var request: HARRequest
    var response: HARResponse
    var cache: [String: String] = [:]
    var timings: HARTimings
}

struct HARNameValue: Encodable {
    var name: String
    var value: String
}

struct HARCookie: Encodable {
    var name: String
    var value: String
    var path: String?
    var domain: String?
    var expires: String?
    var httpOnly: Bool?
    var secure: Bool?
}

struct HARRequest: Encodable {
    var method: String
    var url: String
    var httpVersion: String
    var cookies: [HARCookie]
    var headers: [HARNameValue]
    var queryString: [HARNameValue]
    var postData: HARPostData?
    var headersSize: Int
    var bodySize: Int
}

struct HARPostData: Encodable {
    var mimeType: String
    var text: String?
    var encoding: String?
    var comment: String?
}

struct HARResponse: Encodable {
    var status = 0
    var statusText = ""
    var httpVersion = ""
    var cookies: [HARCookie] = []
    var headers: [HARNameValue] = []
    var content = HARContent()
    var redirectURL = ""
    var headersSize = -1
    var bodySize = -1
}

struct HARContent: Encodable {
    var size = 0
    var mimeType = "x-unknown"
    var text: String?
    var encoding: String?
    var comment: String?
}

struct HARTimings: Encodable {
    var blocked = -1
    var dns = -1
    var connect = -1
    var ssl = -1
    var send: Double
    var wait: Double
    var receive: Double
    var comment: String?
}
