import Foundation
import CryptoKit

/// 音频 RTP 包（`AudioRTPPacket.init(data:)` @0x100039a94）。
///
///     长度约束：12 <= len <= 0xFFE3
///     byte0: V(2) 必须为 2（即 0x80...0xBF 区间）；X = 0x10 扩展头；P = 0x20 填充；CC = 低 4 位
///     byte1: marker = bit7；payloadType = 低 7 位
///     byte2-3: sequence（BE16）；byte4-7: timestamp（BE32）；byte8-11: SSRC（BE32）
///     头之后依次是 CSRC（CC × 4B）、可选扩展头（4B 头 + length×4B）、payload、可选 padding（末字节为长度）
///
/// 字段与反射元数据一致：`marker, payloadType, sequence, timestamp, synchronizationSource, header, payload`。
struct AudioRTPPacket: Equatable {
    var marker: Bool
    var payloadType: UInt8
    var sequence: UInt16
    var timestamp: UInt32
    var synchronizationSource: UInt32
    var header: Data
    var payload: Data
}

enum RTPPacketError: Error, LocalizedError, Equatable {
    case invalidLength(Int)
    case unsupportedVersion(UInt8)
    case malformed(String)

    var errorDescription: String? {
        switch self {
        case .invalidLength(let n): return "RTP 包长度 \(n) 不在 12...0xFFE3 范围内"
        case .unsupportedVersion(let b0): return String(format: "RTP 版本位非法（byte0=0x%02X，V 必须为 2）", b0)
        case .malformed(let reason): return "RTP 格式错误：\(reason)"
        }
    }
}

extension AudioRTPPacket {
    init(data: Data) throws {
        let bytes = [UInt8](data)
        guard bytes.count >= 12, bytes.count <= 0xFFE3 else {
            throw RTPPacketError.invalidLength(bytes.count)
        }
        let first = bytes[0]
        guard (first & 0xC0) == 0x80 else {
            throw RTPPacketError.unsupportedVersion(first)
        }
        let hasPadding = (first & 0x20) != 0
        let hasExtension = (first & 0x10) != 0
        let csrcCount = Int(first & 0x0F)

        var offset = 12 + csrcCount * 4
        guard offset <= bytes.count else {
            throw RTPPacketError.malformed("CSRC 区越界（CC=\(csrcCount)）")
        }
        if hasExtension {
            guard offset + 4 <= bytes.count else {
                throw RTPPacketError.malformed("扩展头不完整")
            }
            let words = Int(ByteOrder.readBE16(bytes, offset + 2))
            offset += 4 + words * 4
            guard offset <= bytes.count else {
                throw RTPPacketError.malformed("扩展头数据越界（length=\(words) 字）")
            }
        }
        var payloadEnd = bytes.count
        if hasPadding {
            let padding = Int(bytes[bytes.count - 1])
            guard padding >= 1, padding <= payloadEnd - offset else {
                throw RTPPacketError.malformed("padding=\(padding) 非法")
            }
            payloadEnd -= padding
        }
        let second = bytes[1]
        self.init(
            marker: (second & 0x80) != 0,
            payloadType: second & 0x7F,
            sequence: ByteOrder.readBE16(bytes, 2),
            timestamp: ByteOrder.readBE32(bytes, 4),
            synchronizationSource: ByteOrder.readBE32(bytes, 8),
            header: Data(bytes[0..<offset]),
            payload: Data(bytes[offset..<payloadEnd])
        )
    }
}

/// 音频帧加解密线格式（`AudioPacketDecryptor.open(_:)` @0x100036108、
/// `AudioPacketSealer.seal(_:samples:payloadType:)` @0x1000378c8）：
///
///     packet  = header(12B) ‖ ciphertext(n) ‖ tag(16B) ‖ nonceTail(8B)
///     header  = [0x80, payloadType, sequence BE16, timestamp BE32, 00 00 00 00]（SSRC 固定 0）
///     nonce   = 00 00 00 00 ‖ nonceTail(8B)      （== 小端 64 位 nonce 计数器）
///     AAD     = header.dropFirst(4)              （= timestamp BE32 ‖ 00 00 00 00，8 字节）
///
/// 解密侧校验（顺序与分支同反汇编）：
/// 1. `header.count == 12`、`header[0] == 0x80`（`tbz/tbnz` 对 `first` 的 Optional 判定 + mask），
///    否则 `Failure.unsupportedFraming`；
/// 2. `payload.count >= 25`（`cmp x27, #0x19; b.ge`），否则 `unsupportedFraming`；
/// 3. `nonce = 4×00 + payload.suffix(8)`；若已在 `acceptedNonces` 中 → `Failure.duplicate`；
/// 4. `body = payload.dropLast(8)`；`ciphertext = body.dropLast(16)`；`tag = body.suffix(16)`；
/// 5. `ChaChaPoly.open(box, using: key, authenticating: header.dropFirst(4))`，成功后把 nonce 记入 `acceptedNonces`。
struct AudioPacketDecryptor {
    enum Failure: Error, LocalizedError, Equatable {
        case unsupportedFraming
        case duplicate

        var errorDescription: String? {
            switch self {
            case .unsupportedFraming:
                return "音频帧头或长度不符合格式"
            case .duplicate:
                return "音频帧 nonce 重复（防重放拒绝）"
            }
        }
    }

    static let headerLength = 12
    static let tagLength = 16
    static let nonceTailLength = 8
    static let minimumPayloadLength = 1 + 16 + 8

    let key: SymmetricKey
    private(set) var acceptedNonces: Set<Data> = []

    init(key: SymmetricKey) {
        self.key = key
    }

    init(key: Data) throws {
        guard key.count == 32 else { throw AudioPacketDecryptorError.invalidKey(key.count) }
        self.init(key: SymmetricKey(data: key))
    }

    /// 组装 12 字节 nonce：`00000000 ‖ tail(8)`。
    static func nonce(tail: Data) -> Data {
        var nonce = Data([0, 0, 0, 0])
        nonce.append(contentsOf: tail)
        return nonce
    }

    mutating func open(_ packet: AudioRTPPacket) throws -> Data {
        guard packet.header.count == Self.headerLength,
              packet.header.first == 0x80,
              packet.payload.count >= Self.minimumPayloadLength else {
            throw Failure.unsupportedFraming
        }
        let payloadBytes = [UInt8](packet.payload)
        let tail = Data(payloadBytes.suffix(Self.nonceTailLength))
        let nonce = Self.nonce(tail: tail)
        guard !acceptedNonces.contains(nonce) else {
            throw Failure.duplicate
        }
        let bodyBytes = payloadBytes.dropLast(Self.nonceTailLength)
        let body = Data(bodyBytes)
        let ciphertext = body.dropLast(Self.tagLength)
        let tag = body.suffix(Self.tagLength)
        let chachaNonce = try ChaChaPoly.Nonce(data: nonce)
        let box = try ChaChaPoly.SealedBox(nonce: chachaNonce, ciphertext: ciphertext, tag: tag)
        let plaintext = try ChaChaPoly.open(box, using: key, authenticating: packet.header.dropFirst(4))
        acceptedNonces.insert(nonce)
        return plaintext
    }
}

enum AudioPacketDecryptorError: Error, LocalizedError, Equatable {
    case invalidKey(Int)

    var errorDescription: String? {
        switch self {
        case .invalidKey(let n):
            return "音频密钥必须为 32 字节，实际 \(n)"
        }
    }
}

/// `AudioPacketSealer`（`init(key:)` @0x10003786c、`seal(_:samples:payloadType:)` @0x1000378c8）。
///
/// 字段（`swift_meta`）：`key: SymmetricKey`、`nonce: UInt64`、`sequence: UInt16`、`timestamp: UInt32`。
///
/// 校验：
/// - `nonce == UInt64.max` → `Failure.exhausted`（`cmn x27, #1`）；
/// - `payload.count > 0x1000`（4096）→ `Failure.invalidPacket`；
/// - `samples == 0` → `Failure.invalidPacket`（`cbz w26`）；
/// - `payloadType & 0x80 != 0` → `Failure.invalidPacket`（`tbnz w28, #7`）。
///
/// 输出：`header(12) ‖ ciphertext ‖ tag ‖ nonceTail(8)`，其中
/// `header = [0x80, payloadType, sequence BE16, timestamp BE32, 00 00 00 00]`，
/// `nonce = 00000000 ‖ nonce_LE64`，`AAD = header.dropFirst(4)`。
/// 成功后：`nonce += 1`、`sequence += 1`（16 位截断）、`timestamp += samples`（32 位截断）。
struct AudioPacketSealer {
    enum Failure: Error, LocalizedError, Equatable {
        case exhausted
        case invalidPacket

        var errorDescription: String? {
            switch self {
            case .exhausted:
                return "音频帧 nonce 计数器已耗尽"
            case .invalidPacket:
                return "音频样本或负载类型非法"
            }
        }
    }

    static let headerLength = 12
    static let maximumPayloadLength = 0x1000

    let key: SymmetricKey
    private(set) var nonce: UInt64
    private(set) var sequence: UInt16
    private(set) var timestamp: UInt32

    init(key: SymmetricKey) {
        self.key = key
        self.nonce = 0
        self.sequence = 0
        self.timestamp = 0
    }

    init(key: SymmetricKey, nonce: UInt64, sequence: UInt16, timestamp: UInt32) {
        self.key = key
        self.nonce = nonce
        self.sequence = sequence
        self.timestamp = timestamp
    }

    init(key: Data) throws {
        guard key.count == 32 else { throw AudioPacketDecryptorError.invalidKey(key.count) }
        self.init(key: SymmetricKey(data: key))
    }

    mutating func seal(_ payload: Data, samples: UInt32, payloadType: UInt8) throws -> Data {
        guard nonce != UInt64.max else { throw Failure.exhausted }
        guard payload.count <= Self.maximumPayloadLength else { throw Failure.invalidPacket }
        guard samples != 0 else { throw Failure.invalidPacket }
        guard payloadType & 0x80 == 0 else { throw Failure.invalidPacket }

        var header: [UInt8] = [0x80, payloadType]
        ByteOrder.appendBE16(sequence, to: &header)
        ByteOrder.appendBE32(timestamp, to: &header)
        ByteOrder.appendBE32(0, to: &header)
        let headerData = Data(header)

        var nonceData = Data([0, 0, 0, 0])
        var le = nonce.littleEndian
        withUnsafeBytes(of: &le) { nonceData.append(contentsOf: $0) }
        let chachaNonce = try ChaChaPoly.Nonce(data: nonceData)
        let aad = headerData.dropFirst(4)
        let box = try ChaChaPoly.seal(payload, using: key, nonce: chachaNonce, authenticating: aad)

        var out = Data(header)
        out.append(box.ciphertext)
        out.append(box.tag)
        out.append(nonceData.suffix(8))

        nonce &+= 1
        sequence &+= 1
        timestamp &+= samples
        return out
    }
}
