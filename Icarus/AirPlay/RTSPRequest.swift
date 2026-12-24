import Foundation

struct RTSPHeader: Equatable {
    var name: String
    var value: String
}

/// AirPlay 接收端请求头（`ReceiverRequestHead` @0x1000fd9d4 / `ReceiverRequestDecoder` @0x1000fb678）。
/// 实机请求形如：
///
///     POST /command RTSP/1.0
///     CSeq: 1
///     Content-Type: application/x-apple-binary-plist
///     Content-Length: 123
///
///     <二进制 plist 请求体>
struct RTSPRequestHead: Equatable {
    var method: String
    var route: String
    var version: String
    var headers: [RTSPHeader]

    func header(_ name: String) -> String? {
        let lowered = name.lowercased()
        return headers.first { $0.name.lowercased() == lowered }?.value
    }

    var contentLength: Int? {
        guard let raw = header("Content-Length") else { return nil }
        return Int(raw.trimmingCharacters(in: .whitespaces))
    }
}

enum RTSPDecodeError: Error, LocalizedError, Equatable {
    case empty
    case malformedRequestLine(String)
    case malformedHeader(String)
    case headerTerminatorMissing

    var errorDescription: String? {
        switch self {
        case .empty: return "请求为空"
        case .malformedRequestLine(let line): return "请求行格式错误：\(line)"
        case .malformedHeader(let line): return "请求头格式错误：\(line)"
        case .headerTerminatorMissing: return "缺少空行（\\r\\n\\r\\n）分隔的头部结尾"
        }
    }
}

enum RTSPRequestParser {
    /// 解析 RTSP/HTTP 风格请求：返回头部与体（体是原始字节，通常是二进制 plist）。
    static func parse(_ data: Data) throws -> (head: RTSPRequestHead, body: Data) {
        guard !data.isEmpty else { throw RTSPDecodeError.empty }
        let separator = Data([0x0D, 0x0A, 0x0D, 0x0A])
        guard let range = data.range(of: separator) else {
            throw RTSPDecodeError.headerTerminatorMissing
        }
        let headData = data.subdata(in: data.startIndex..<range.lowerBound)
        let body = data.subdata(in: range.upperBound..<data.endIndex)
        guard let text = String(data: headData, encoding: .utf8) else {
            throw RTSPDecodeError.malformedRequestLine("头部不是 UTF-8")
        }
        let lines = text.components(separatedBy: "\r\n")
        guard let first = lines.first, !first.isEmpty else {
            throw RTSPDecodeError.malformedRequestLine("缺失请求行")
        }
        let parts = first.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        guard parts.count == 3 else {
            throw RTSPDecodeError.malformedRequestLine(first)
        }
        var headers: [RTSPHeader] = []
        for line in lines.dropFirst() where !line.isEmpty {
            guard let colon = line.firstIndex(of: ":") else {
                throw RTSPDecodeError.malformedHeader(line)
            }
            let name = String(line[line.startIndex..<colon]).trimmingCharacters(in: .whitespaces)
            let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            headers.append(RTSPHeader(name: name, value: value))
        }
        let head = RTSPRequestHead(method: String(parts[0]),
                                   route: String(parts[1]),
                                   version: String(parts[2]),
                                   headers: headers)
        return (head, body)
    }

    /// 构造响应（逆向中接收端只返回 501 Not Implemented / Connection: close 的兜底响应）。
    static func response(status: Int, reason: String, cseq: String?) -> Data {
        var lines = ["RTSP/1.0 \(status) \(reason)"]
        if let cseq = cseq {
            lines.append("CSeq: \(cseq)")
        }
        lines.append("Connection: close")
        let text = lines.joined(separator: "\r\n") + "\r\n\r\n"
        return Data(text.utf8)
    }
}
