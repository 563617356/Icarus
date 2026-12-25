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

/// `VideoFrameDecryptor`（`init(key:)` @0x1001454e0，`open(header:body:)` @0x10014556c）。
///
/// 结构体字段（`swift_meta` 反射元数据）：`key: SymmetricKey`、`counter: UInt64`、`invalidated: Bool`。
///
/// `open(header:body:)` 的逐指令语义：
///
/// 1. `invalidated == true` → 抛 `Failure.invalidated`（case 0）。
/// 2. `header.count == 128` 且 `body.count >= 16`（`dropLast(16)` / `suffix(16)` 布局），
///    否则抛 `Failure.malformed`（case 1）。
/// 3. `counter == UInt64.max` → 抛 `Failure.malformed`（`cmn x9, #1; b.eq`，防回绕）。
/// 4. nonce 构造（@0x100145788–0x100145a3c）：
///    - 先取常量 `0x100217ac0` 的内联 `Data`（4 个零字节：字节 14 处 count=0x04）；
///    - 再把 `counter` 的 8 字节内存表示（arm64 小端）转成 `Data` 并 `append(contentsOf:)`；
///    - 结果 12 字节 = `00 00 00 00 ‖ counter_LE64` → `ChaChaPoly.Nonce(data:)`。
/// 5. `ciphertext = body.dropLast(16)`、`tag = body.suffix(16)`；
///    `ChaChaPoly.open(box, using: key, authenticating: header)`（整段 128 字节头作 AAD）。
/// 6. 任一步（nonce / SealedBox / open）失败 → `invalidated = true` 后重抛原错误。
/// 7. 成功 → `counter += 1`，返回明文。
struct VideoFrameDecryptor {
    enum Failure: Error, LocalizedError, Equatable {
        case invalidated
        case malformed

        var errorDescription: String? {
            switch self {
            case .invalidated:
                return "视频帧解密器已失效"
            case .malformed:
                return "视频帧头或包体格式不正确"
            }
        }
    }

    let key: SymmetricKey
    private(set) var counter: UInt64
    private(set) var invalidated: Bool

    init(key: SymmetricKey) {
        self.key = key
        self.counter = 0
        self.invalidated = false
    }

    /// 由 32 字节原始密钥构造（`SymmetricKey(data:)` 便捷入口）。
    init(key: Data) {
        self.init(key: SymmetricKey(data: key))
    }

    /// 由 `counter` 生成 12 字节 nonce：`00000000 ‖ counter_LE64`。
    static func nonce(forCounter counter: UInt64) -> Data {
        var nonce = Data([0, 0, 0, 0])
        var le = counter.littleEndian
        withUnsafeBytes(of: &le) { nonce.append(contentsOf: $0) }
        return nonce
    }

    mutating func open(header: Data, body: Data) throws -> Data {
        guard !invalidated else { throw Failure.invalidated }
        guard header.count == AirPlayVideoPacketDecoder.headerLength else { throw Failure.malformed }
        guard body.count >= AirPlayVideoPacketDecoder.tagLength else { throw Failure.malformed }
        guard counter != UInt64.max else { throw Failure.malformed }

        do {
            let nonceData = Self.nonce(forCounter: counter)
            let chachaNonce = try ChaChaPoly.Nonce(data: nonceData)
            let ciphertext = body.dropLast(AirPlayVideoPacketDecoder.tagLength)
            let tag = body.suffix(AirPlayVideoPacketDecoder.tagLength)
            let box = try ChaChaPoly.SealedBox(nonce: chachaNonce, ciphertext: ciphertext, tag: tag)
            let plaintext = try ChaChaPoly.open(box, using: key, authenticating: header)
            counter &+= 1
            return plaintext
        } catch {
            invalidated = true
            throw error
        }
    }
}
