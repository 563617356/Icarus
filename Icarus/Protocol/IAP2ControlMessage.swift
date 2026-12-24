import Foundation

/// 控制消息里的单个参数：`identifier: UInt16, value: Data`。
struct IAP2ControlParameter: Equatable {
    var identifier: UInt16
    var value: Data

    init(identifier: UInt16, value: Data = Data()) {
        self.identifier = identifier
        self.value = value
    }
}

/// iAP2 控制消息。线格式（`IAP2ControlMessage.encoded` @0x1000a3524 / `data` @0x1000a5258）：
///
///     offset  size  field
///     0       2     0x40 0x40        魔数
///     2       2     totalLength     大端，整条消息长度 = 6 + Σ(4 + |value_i|)
///     4       2     identifier      控制消息 ID，大端
///     6       ...   参数 TLV 序列：
///                     tlvLength   BE16 = 4 + |value|
///                     paramID     BE16
///                     value       |value| 字节（可为空）
///
///     totalLength == 6 表示「仅 identifier、无参数」的消息（如 0x5000、0x1D02）。
struct IAP2ControlMessage: Equatable {
    var identifier: UInt16
    var parameters: [IAP2ControlParameter]

    init(identifier: UInt16, parameters: [IAP2ControlParameter] = []) {
        self.identifier = identifier
        self.parameters = parameters
    }

    static let maximumParameterLength = 0xFFF5

    func encoded() throws -> Data {
        var body: [UInt8] = []
        for parameter in parameters {
            guard parameter.value.count <= Self.maximumParameterLength else {
                throw IAP2ControlCodecError.tooLarge(parameter.value.count)
            }
            let tlvLength = 4 + parameter.value.count
            guard tlvLength <= 0xFFFF else {
                throw IAP2ControlCodecError.tooLarge(tlvLength)
            }
            ByteOrder.appendBE16(UInt16(tlvLength), to: &body)
            ByteOrder.appendBE16(parameter.identifier, to: &body)
            body.append(contentsOf: [UInt8](parameter.value))
        }
        let total = 6 + body.count
        guard total <= 0xFFFF else {
            throw IAP2ControlCodecError.tooLarge(total)
        }
        var out: [UInt8] = []
        out.reserveCapacity(total)
        out.append(0x40)
        out.append(0x40)
        ByteOrder.appendBE16(UInt16(total), to: &out)
        ByteOrder.appendBE16(identifier, to: &out)
        out.append(contentsOf: body)
        return Data(out)
    }

    /// 解析一整条控制消息（要求输入长度与 totalLength 一致）。
    static func decode(_ data: Data) throws -> IAP2ControlMessage {
        let bytes = [UInt8](data)
        let message = try decodePrefix(bytes)
        guard message.consumed == bytes.count else {
            throw IAP2ControlCodecError.malformed("控制消息尾部存在 \(bytes.count - message.consumed) 字节多余数据")
        }
        return message.message
    }

    struct Decoded {
        var message: IAP2ControlMessage
        var consumed: Int
    }

    /// 解析 bytes[0...] 开头的一条控制消息，返回消息与消费的字节数。
    static func decodePrefix(_ bytes: [UInt8]) throws -> Decoded {
        guard bytes.count >= 6 else {
            throw IAP2ControlCodecError.malformed("控制消息短于 6 字节")
        }
        guard bytes[0] == 0x40, bytes[1] == 0x40 else {
            throw IAP2ControlCodecError.malformed("控制消息魔数不是 40 40")
        }
        let total = Int(ByteOrder.readBE16(bytes, 2))
        guard total >= 6 else {
            throw IAP2ControlCodecError.malformed("totalLength=\(total) 小于 6")
        }
        guard total <= bytes.count else {
            throw IAP2ControlCodecError.malformed("totalLength=\(total) 超出可用字节 \(bytes.count)")
        }
        let identifier = ByteOrder.readBE16(bytes, 4)
        var parameters: [IAP2ControlParameter] = []
        var offset = 6
        while offset < total {
            guard offset + 4 <= total else {
                throw IAP2ControlCodecError.malformed("参数 TLV 头越界（偏移 \(offset)）")
            }
            let tlvLength = Int(ByteOrder.readBE16(bytes, offset))
            guard tlvLength >= 4 else {
                throw IAP2ControlCodecError.malformed("参数 tlvLength=\(tlvLength) 小于 4")
            }
            guard offset + tlvLength <= total else {
                throw IAP2ControlCodecError.malformed("参数 tlvLength=\(tlvLength) 越出消息边界")
            }
            let parameterID = ByteOrder.readBE16(bytes, offset + 2)
            let valueLength = tlvLength - 4
            let value = Data(bytes[(offset + 4)..<(offset + 4 + valueLength)])
            parameters.append(IAP2ControlParameter(identifier: parameterID, value: value))
            offset += tlvLength
        }
        return Decoded(message: IAP2ControlMessage(identifier: identifier, parameters: parameters), consumed: total)
    }
}

enum IAP2ControlCodecError: Error, LocalizedError, Equatable {
    case malformed(String)
    case tooLarge(Int)
    case bufferLimitExceeded(Int)

    var errorDescription: String? {
        switch self {
        case .malformed(let reason):
            return "控制消息格式错误：\(reason)"
        case .tooLarge(let n):
            return "控制消息过大：\(n) 字节"
        case .bufferLimitExceeded(let n):
            return "控制流缓冲超过上限：\(n) 字节"
        }
    }
}

/// `IAP2ControlStreamDecoder.append` @0x1000a47a0：从连续到达的字节流中切出多条控制消息。
/// 一个 iAP2 帧的 payload 中可以串联多条控制消息；缓冲上限 0x1FFFE。
struct IAP2ControlStreamDecoder {
    static let maximumBufferedBytes = 0x1FFFE

    private(set) var buffer: [UInt8] = []

    init() {}

    mutating func append(_ data: Data) throws -> [IAP2ControlMessage] {
        buffer.append(contentsOf: [UInt8](data))
        guard buffer.count <= Self.maximumBufferedBytes else {
            let n = buffer.count
            buffer.removeAll(keepingCapacity: false)
            throw IAP2ControlCodecError.bufferLimitExceeded(n)
        }
        var messages: [IAP2ControlMessage] = []
        while buffer.count >= 6 {
            guard buffer[0] == 0x40, buffer[1] == 0x40 else {
                throw IAP2ControlCodecError.malformed("流中出现非 40 40 魔数（已缓冲 \(buffer.count) 字节）")
            }
            let total = Int(ByteOrder.readBE16(buffer, 2))
            guard total >= 6 else {
                throw IAP2ControlCodecError.malformed("totalLength=\(total) 小于 6")
            }
            guard buffer.count >= total else { break }
            let decoded = try IAP2ControlMessage.decodePrefix(Array(buffer[0..<total]))
            messages.append(decoded.message)
            buffer.removeFirst(total)
        }
        return messages
    }

    mutating func reset() {
        buffer.removeAll(keepingCapacity: false)
    }
}
