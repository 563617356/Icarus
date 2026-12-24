import Foundation
import CryptoKit

/// 音频 RTP 包（`AudioRTPPacket.init(data:)` @0x100039a94）。
///
///     长度约束：12 <= len <= 0xFFE3
///     byte0: V(2) 必须为 2（即 0x80...0xBF 区间）；X = 0x10 扩展头；P = 0x20 填充；CC = 低 4 位
///     byte1: marker = bit7；payloadType = 低 7 位
///     byte2-3: sequence（BE16）；byte4-7: timestamp（BE32）；byte8-11: SSRC（BE32）
///     头之后依次是 CSRC（CC × 4B）、可选扩展头（4B 头 + length×4B）、payload、可选 padding（末字节为长度）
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

enum AudioCryptoError: Error, LocalizedError, Equatable {
    case keyLength(Int)
    case nonceLength(Int)
    case bodyTooShort(Int)
    case authenticationFailed
    case duplicateNonce

    var errorDescription: String? {
        switch self {
        case .keyLength(let n): return "音频密钥必须为 32 字节，实际 \(n)"
        case .nonceLength(let n): return "音频 nonce 必须为 12 字节，实际 \(n)"
        case .bodyTooShort(let n): return "音频密文短于 16 字节 tag（实际 \(n)）"
        case .authenticationFailed: return "音频帧 ChaChaPoly 认证失败"
        case .duplicateNonce: return "音频帧 nonce 重复（防重放拒绝）"
        }
    }
}

/// `AudioPacketDecryptor` @0x100036108：ChaChaPoly 解封 payload，已接受的 nonce 记入
/// `acceptedNonces` 做防重放（重复 → duplicate）。
struct AudioPacketDecryptor {
    let key: Data
    private(set) var acceptedNonces: Set<Data> = []

    init(key: Data) throws {
        guard key.count == 32 else { throw AudioCryptoError.keyLength(key.count) }
        self.key = key
    }

    mutating func open(header: Data, body: Data, nonce: Data) throws -> Data {
        guard nonce.count == 12 else { throw AudioCryptoError.nonceLength(nonce.count) }
        guard body.count > 16 else { throw AudioCryptoError.bodyTooShort(body.count) }
        guard !acceptedNonces.contains(nonce) else { throw AudioCryptoError.duplicateNonce }
        let ciphertext = body.prefix(body.count - 16)
        let tag = body.suffix(16)
        let chachaNonce: ChaChaPoly.Nonce
        do {
            chachaNonce = try ChaChaPoly.Nonce(data: nonce)
        } catch {
            throw AudioCryptoError.nonceLength(nonce.count)
        }
        let box: ChaChaPoly.SealedBox
        do {
            box = try ChaChaPoly.SealedBox(nonce: chachaNonce, ciphertext: ciphertext, tag: tag)
        } catch {
            throw AudioCryptoError.bodyTooShort(body.count)
        }
        let plaintext: Data
        do {
            plaintext = try ChaChaPoly.open(box, using: SymmetricKey(data: key), authenticating: header)
        } catch {
            throw AudioCryptoError.authenticationFailed
        }
        acceptedNonces.insert(nonce)
        return plaintext
    }
}

/// `AudioPacketSealer` @0x1000378c8：构造标准 RTP 头（12 字节）并把未压缩音频样本用 ChaChaPoly 封装。
struct AudioPacketSealer {
    static let headerLength = 12
    let key: Data

    init(key: Data) throws {
        guard key.count == 32 else { throw AudioCryptoError.keyLength(key.count) }
        self.key = key
    }

    /// 生成单包：RTP 头(12B) ‖ ciphertext ‖ tag(16B)。
    /// - Parameters:
    ///   - samples: 明文负载
    ///   - payloadType: 7 位负载类型
    ///   - sequence: RTP 序号
    ///   - timestamp: RTP 时间戳
    ///   - ssrc: 同步源
    ///   - marker: 标记位
    ///   - nonce: 12 字节 nonce（由调用方按音频通道规则派生）
    func seal(samples: Data,
              payloadType: UInt8,
              sequence: UInt16,
              timestamp: UInt32,
              ssrc: UInt32,
              marker: Bool,
              nonce: Data) throws -> Data {
        guard nonce.count == 12 else { throw AudioCryptoError.nonceLength(nonce.count) }
        let chachaNonce = try ChaChaPoly.Nonce(data: nonce)
        let box = try ChaChaPoly.seal(samples, using: SymmetricKey(data: key), nonce: chachaNonce)
        var out: [UInt8] = []
        out.reserveCapacity(Self.headerLength + box.ciphertext.count + 16)
        out.append(0x80)
        out.append((marker ? 0x80 : 0) | (payloadType & 0x7F))
        ByteOrder.appendBE16(sequence, to: &out)
        ByteOrder.appendBE32(timestamp, to: &out)
        ByteOrder.appendBE32(ssrc, to: &out)
        out.append(contentsOf: [UInt8](box.ciphertext))
        out.append(contentsOf: [UInt8](box.tag))
        return Data(out)
    }
}
