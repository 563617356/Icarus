import Foundation

/// iAP2 链路帧。字段顺序与逆向得到的 `IAP2Frame(control:sequence:acknowledgement:sessionID:payload:)`
/// 一致；四个控制字段均为 UInt8（由 `IAP2StreamDecoder.append` 从帧偏移 4..7 逐字节取出证实）。
struct IAP2Frame: Equatable {
    var control: UInt8
    var sequence: UInt8
    var acknowledgement: UInt8
    var sessionID: UInt8
    var payload: Data

    init(control: UInt8 = 0,
         sequence: UInt8 = 0,
         acknowledgement: UInt8 = 0,
         sessionID: UInt8 = 0,
         payload: Data = Data()) {
        self.control = control
        self.sequence = sequence
        self.acknowledgement = acknowledgement
        self.sessionID = sessionID
        self.payload = payload
    }
}

enum IAP2CodecError: Error, LocalizedError, Equatable {
    case payloadTooLarge(Int)
    case invalidLength(Int)
    case invalidHeaderChecksum(expected: UInt8, actual: UInt8)
    case invalidPayloadChecksum(expected: UInt8, actual: UInt8)
    case malformed(String)

    var errorDescription: String? {
        switch self {
        case .payloadTooLarge(let n):
            return "负载 \(n) 字节超过上限 0xFFF5"
        case .invalidLength(let n):
            return "帧长度非法：\(n)"
        case .invalidHeaderChecksum(let expected, let actual):
            return String(format: "头校验不匹配：期望 0x%02X，实际 0x%02X", expected, actual)
        case .invalidPayloadChecksum(let expected, let actual):
            return String(format: "负载校验不匹配：期望 0x%02X，实际 0x%02X", expected, actual)
        case .malformed(let reason):
            return "帧格式错误：\(reason)"
        }
    }
}

/// 线格式（字节级，来自 `IAP2FrameCodec.encode` @0x1000a60b4 与 `IAP2StreamDecoder.append` @0x1000a67c4）：
///
///     offset  size  field
///     0       1     0xFF  SOF1
///     1       1     0x5A  SOF2
///     2       2     totalLength（大端）= payload.count + 10
///     4       1     control
///     5       1     sequence
///     6       1     acknowledgement
///     7       1     sessionID
///     8       1     headerChecksum = -(0xFF + 0x5A + len_hi + len_lo + control + sequence + ack + sid) mod 256
///     9       N     payload
///     9+N     1     payloadChecksum = -(Σ payload) mod 256
enum IAP2FrameCodec {
    static let startByte1: UInt8 = 0xFF
    static let startByte2: UInt8 = 0x5A
    /// 头部 9 字节 + 尾部校验 1 字节。
    static let headerLength = 10
    static let maximumPayloadLength = 0xFFF5
    /// 链路同步请求帧的 control 值（`IAP2LinkHandshake.synchronize`）。
    static let syncControl: UInt8 = 0x80
    /// 链路参数帧的 control 值（`IAP2LinkHandshake.receive` 中 `cmp x8, #0xC0`）。
    static let linkParametersControl: UInt8 = 0xC0

    /// 补码校验：返回 0 - Σ bytes（mod 256）。
    static func checksum<S: Sequence>(_ bytes: S) -> UInt8 where S.Element == UInt8 {
        var sum: UInt8 = 0
        for byte in bytes {
            sum = sum &+ byte
        }
        return 0 &- sum
    }

    static func encode(_ frame: IAP2Frame) throws -> Data {
        let payload = [UInt8](frame.payload)
        guard payload.count <= maximumPayloadLength else {
            throw IAP2CodecError.payloadTooLarge(payload.count)
        }
        let total = payload.count + headerLength
        var out: [UInt8] = []
        out.reserveCapacity(total)
        out.append(startByte1)
        out.append(startByte2)
        out.append(UInt8((total >> 8) & 0xFF))
        out.append(UInt8(total & 0xFF))
        out.append(frame.control)
        out.append(frame.sequence)
        out.append(frame.acknowledgement)
        out.append(frame.sessionID)
        out.append(checksum(out))   // 对前 8 字节求和的补码
        out.append(contentsOf: payload)
        out.append(checksum(payload))
        return Data(out)
    }

    /// 解码一帧（输入必须是恰好一帧，或至少包含开头一帧——尾部多余字节会被忽略）。
    static func decode(_ data: Data) throws -> IAP2Frame {
        let bytes = [UInt8](data)
        guard bytes.count >= headerLength else {
            throw IAP2CodecError.invalidLength(bytes.count)
        }
        switch decodeAt(bytes, start: 0) {
        case .success(let frame, _):
            return frame
        case .incomplete:
            throw IAP2CodecError.invalidLength(bytes.count)
        case .failure(let error):
            throw error
        }
    }

    /// 从任意字节流里扫描所有合法帧；非法/未完成的尾部作为 remainder 返回。
    static func decodeStream(_ data: Data) -> (frames: [IAP2Frame], remainder: Data, skippedBytes: Int) {
        let bytes = [UInt8](data)
        var frames: [IAP2Frame] = []
        var index = 0
        var skipped = 0
        var resume = 0
        while index + 1 < bytes.count {
            if bytes[index] == startByte1 && bytes[index + 1] == startByte2 {
                switch decodeAt(bytes, start: index) {
                case .success(let frame, let next):
                    frames.append(frame)
                    index = next
                    resume = index
                    continue
                case .incomplete:
                    return (frames, Data(bytes[index...]), skipped)
                case .failure:
                    break
                }
            }
            index += 1
            skipped += 1
        }
        if index < bytes.count { resume = index }
        return (frames, Data(bytes[resume...]), skipped)
    }

    // MARK: - 内部

    enum Attempt {
        case success(IAP2Frame, Int)
        case incomplete
        case failure(IAP2CodecError)
    }

    static func decodeAt(_ bytes: [UInt8], start: Int) -> Attempt {
        guard start + headerLength <= bytes.count else { return .incomplete }
        guard bytes[start] == startByte1, bytes[start + 1] == startByte2 else {
            return .failure(.malformed("缺少 FF 5A 帧首"))
        }
        let total = Int(ByteOrder.readBE16(bytes, start + 2))
        guard total >= headerLength else { return .failure(.invalidLength(total)) }
        guard start + total <= bytes.count else { return .incomplete }

        let expectedHeader = checksum(bytes[start..<(start + 8)])
        let actualHeader = bytes[start + 8]
        guard expectedHeader == actualHeader else {
            return .failure(.invalidHeaderChecksum(expected: expectedHeader, actual: actualHeader))
        }

        let payloadLength = total - headerLength
        let payloadStart = start + 9
        let payloadSlice = bytes[payloadStart..<(payloadStart + payloadLength)]
        let expectedPayload = checksum(payloadSlice)
        let actualPayload = bytes[start + total - 1]
        guard expectedPayload == actualPayload else {
            return .failure(.invalidPayloadChecksum(expected: expectedPayload, actual: actualPayload))
        }

        let frame = IAP2Frame(control: bytes[start + 4],
                              sequence: bytes[start + 5],
                              acknowledgement: bytes[start + 6],
                              sessionID: bytes[start + 7],
                              payload: Data(payloadSlice))
        return .success(frame, start + total)
    }
}
