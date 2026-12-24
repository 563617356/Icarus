import Foundation

/// TLV8 项：type(1B) │ length(1B) │ value(length B)。
/// length == 0xFF 表示分片续传；超长 value 按 255 字节切块，末块用真实剩余长度。
struct TLV8Field: Equatable {
    var type: UInt8
    var value: Data
}

enum TLV8Error: Error, LocalizedError, Equatable {
    case malformed(String)
    case duplicateField(UInt8)
    case tooLarge(Int)

    var errorDescription: String? {
        switch self {
        case .malformed(let reason): return "TLV8 格式错误：\(reason)"
        case .duplicateField(let type): return String(format: "TLV8 出现重复字段 type=0x%02X", type)
        case .tooLarge(let n): return "TLV8 字段过大：\(n) 字节"
        }
    }
}

/// `PairingTLV8`（encode @0x1000761a8 / decode @0x100075a2c）。
enum PairingTLV8 {
    static let maximumFieldLength = 0x30
    static let fragmentLength = 255

    static func encode(_ fields: [TLV8Field]) throws -> Data {
        var out: [UInt8] = []
        for field in fields {
            let bytes = [UInt8](field.value)
            if bytes.isEmpty {
                out.append(field.type)
                out.append(0)
                continue
            }
            var offset = 0
            while offset < bytes.count {
                let remaining = bytes.count - offset
                let chunkLength = min(fragmentLength, remaining)
                out.append(field.type)
                out.append(UInt8(chunkLength))
                out.append(contentsOf: bytes[offset..<(offset + chunkLength)])
                offset += chunkLength
                if chunkLength == fragmentLength && offset == bytes.count {
                    // 总长恰为 255 的倍数时补一个零长块，避免解码端把下一字段误当作续片。
                    out.append(field.type)
                    out.append(0)
                }
            }
        }
        return Data(out)
    }

    static func decode(_ data: Data) throws -> [TLV8Field] {
        let bytes = [UInt8](data)
        var fields: [TLV8Field] = []
        var index = 0
        while index < bytes.count {
            guard index + 2 <= bytes.count else {
                throw TLV8Error.malformed("条目头不完整（偏移 \(index)）")
            }
            let type = bytes[index]
            let length = Int(bytes[index + 1])
            index += 2
            guard index + length <= bytes.count else {
                throw TLV8Error.malformed("条目值越界（type=\(type), length=\(length)）")
            }
            var value = [UInt8](bytes[index..<(index + length)])
            index += length

            // 合并续片：只要当前块长度 == 255，继续读取下一块并拼接到同一个 value。
            var isContinuation = length == fragmentLength
            while isContinuation {
                guard index + 2 <= bytes.count else {
                    throw TLV8Error.malformed("分片缺少后续块（type=\(type)）")
                }
                let nextType = bytes[index]
                let nextLength = Int(bytes[index + 1])
                index += 2
                guard nextType == type else {
                    throw TLV8Error.malformed(String(format: "分片 type 不一致：0x%02X vs 0x%02X", type, nextType))
                }
                guard index + nextLength <= bytes.count else {
                    throw TLV8Error.malformed("分片值越界（type=\(type)）")
                }
                value.append(contentsOf: bytes[index..<(index + nextLength)])
                index += nextLength
                isContinuation = nextLength == fragmentLength
            }

            if fields.contains(where: { $0.type == type }) {
                throw TLV8Error.duplicateField(type)
            }
            if value.count > 0xFFFF {
                throw TLV8Error.tooLarge(value.count)
            }
            fields.append(TLV8Field(type: type, value: Data(value)))
        }
        return fields
    }

    /// 从字段数组取指定 type 的值。
    static func value(of type: UInt8, in fields: [TLV8Field]) -> Data? {
        fields.first { $0.type == type }?.value
    }
}
