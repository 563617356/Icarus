import Foundation
import CryptoKit

/// 视频包（`AirPlayVideoPacketDecoder` @0x100140a10）：
///
///     header  固定 0x80 = 128 字节
///       [0..3]   payloadLength  LE32
///       [4]      type           0...5（>5 判 malformed）
///       [8..15]  timestamp      LE64
///       其余     保留 / 头部元数据，整体作为 ChaChaPoly 的 AAD
///     payload   payloadLength 字节；末尾 16 字节为 Poly1305 tag
///
/// 解码缓冲上限 0x800100（8 MiB + 256 B）。
struct AirPlayVideoPacket: Equatable {
    var header: Data
    var type: UInt8
    var timestamp: UInt64
    var payload: Data
}

enum AirPlayVideoError: Error, LocalizedError, Equatable {
    case headerTooShort(Int)
    case invalidType(UInt8)
    case malformed(String)
    case tooLarge(Int)
    case bufferLimitExceeded(Int)
    case invalidHeaderLength(Int)
    case bodyTooShort(Int)
    case authenticationFailed

    var errorDescription: String? {
        switch self {
        case .headerTooShort(let n): return "视频包头短于 128 字节（实际 \(n)）"
        case .invalidType(let type): return "视频包 type=\(type) 超出 0...5"
        case .malformed(let reason): return "视频包格式错误：\(reason)"
        case .tooLarge(let n): return "视频包过大：\(n) 字节"
        case .bufferLimitExceeded(let n): return "视频缓冲超过上限：\(n) 字节"
        case .invalidHeaderLength(let n): return "视频头必须为 128 字节，实际 \(n)"
        case .bodyTooShort(let n): return "视频包体短于 16 字节 tag（实际 \(n)）"
        case .authenticationFailed: return "视频帧 ChaChaPoly 认证失败"
        }
    }
}

enum AirPlayVideoPacketDecoder {
    static let headerLength = 0x80
    static let tagLength = 16
    static let maximumBufferedBytes = 0x800100

    /// 从连续字节流里切出完整视频包，返回已解析包与剩余未完成字节。
    static func parse(_ data: Data) throws -> (packets: [AirPlayVideoPacket], remainder: Data) {
        let bytes = [UInt8](data)
        guard bytes.count <= maximumBufferedBytes else {
            throw AirPlayVideoError.bufferLimitExceeded(bytes.count)
        }
        var packets: [AirPlayVideoPacket] = []
        var offset = 0
        while bytes.count - offset >= headerLength {
            let payloadLength = Int(ByteOrder.readLE32(bytes, offset))
            let typeByte = bytes[offset + 4]
            guard typeByte <= 5 else {
                throw AirPlayVideoError.invalidType(typeByte)
            }
            let total = headerLength + payloadLength
            guard total <= maximumBufferedBytes else {
                throw AirPlayVideoError.tooLarge(total)
            }
            guard payloadLength >= tagLength else {
                throw AirPlayVideoError.malformed("payloadLength=\(payloadLength) 小于 tag 长度")
            }
            guard bytes.count - offset >= total else { break }
            let header = Data(bytes[offset..<(offset + headerLength)])
            let timestamp = ByteOrder.readLE64(bytes, offset + 8)
            let payload = Data(bytes[(offset + headerLength)..<(offset + total)])
            packets.append(AirPlayVideoPacket(header: header, type: typeByte, timestamp: timestamp, payload: payload))
            offset += total
        }
        let remainder = offset < bytes.count ? Data(bytes[offset...]) : Data()
        return (packets, remainder)
    }
}

/// `VideoFrameDecryptor.open(header:body:)` @0x10014556c：
/// 要求 header 恰好 128 字节；`body = ciphertext ‖ tag(16)`；ChaChaPoly 解密时以整段 header 作为 AAD。
/// 密钥来自 `KeySchedule.derive(sharedSecret:purpose: .videoOutput)`。
///
/// 注：二进制中 nonce 由 header 内容派生后传入 `ChaChaPoly.Nonce(data:)`（0x100145a3c），
/// 其 12 字节的具体拼装在首轮静态分析中未逐字节坐实，因此本实现要求调用方显式传入 nonce，
/// 不在此处臆造推导规则。
enum VideoFrameDecryptor {
    static func open(header: Data, body: Data, key: Data, nonce: Data) throws -> Data {
        guard header.count == AirPlayVideoPacketDecoder.headerLength else {
            throw AirPlayVideoError.invalidHeaderLength(header.count)
        }
        guard body.count > AirPlayVideoPacketDecoder.tagLength else {
            throw AirPlayVideoError.bodyTooShort(body.count)
        }
        guard key.count == 32 else {
            throw ChannelCipherError.invalidKeySize(key.count)
        }
        let ciphertext = body.prefix(body.count - AirPlayVideoPacketDecoder.tagLength)
        let tag = body.suffix(AirPlayVideoPacketDecoder.tagLength)
        let chachaNonce: ChaChaPoly.Nonce
        do {
            chachaNonce = try ChaChaPoly.Nonce(data: nonce)
        } catch {
            throw AirPlayVideoError.malformed("nonce 必须为 12 字节")
        }
        do {
            let box = try ChaChaPoly.SealedBox(nonce: chachaNonce, ciphertext: ciphertext, tag: tag)
            return try ChaChaPoly.open(box, using: SymmetricKey(data: key), authenticating: header)
        } catch {
            throw AirPlayVideoError.authenticationFailed
        }
    }
}
