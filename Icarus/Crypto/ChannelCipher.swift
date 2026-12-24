import Foundation
import CryptoKit

enum ChannelCipherError: Error, LocalizedError, Equatable {
    case malformed(String)
    case tooLarge(Int)
    case counterExhausted
    case invalidated
    case authenticationFailed
    case invalidKeySize(Int)

    var errorDescription: String? {
        switch self {
        case .malformed(let reason): return "加密通道帧格式错误：\(reason)"
        case .tooLarge(let n): return "加密通道帧过大：\(n) 字节（上限 0x2000）"
        case .counterExhausted: return "计数器耗尽"
        case .invalidated: return "通道已失效"
        case .authenticationFailed: return "ChaChaPoly 认证失败（密钥 / 计数器 / 密文不匹配）"
        case .invalidKeySize(let n): return "密钥长度必须是 32 字节，实际 \(n) 字节"
        }
    }
}

/// `ControlChannelCipher`（@0x100065c6c nonce / @0x100065f58 seal / @0x100064c78 open），
/// 控制通道与事件通道共用。
///
/// 线格式（对端视角）：`length LE16 = 密文长度（不含 tag） │ ciphertext │ tag(16)`，总长 = N + 18，均 ≤ 0x2000。
/// 密钥：read / write 各一把 32 字节 ChaChaPoly 密钥；nonce = counter 的 LE64 + 4 个 0x00（12 字节）；
/// 读、写计数器相互独立，每成功一帧 +1。
struct ChannelCipher {
    static let maximumFrameBytes = 0x2000
    static let tagLength = 16
    static let nonceLength = 12
    static let keyLength = 32

    var readKey: Data
    var writeKey: Data
    private(set) var readCounter: UInt64 = 0
    private(set) var writeCounter: UInt64 = 0
    private(set) var invalidated = false

    init(readKey: Data, writeKey: Data) throws {
        guard readKey.count == Self.keyLength, writeKey.count == Self.keyLength else {
            throw ChannelCipherError.invalidKeySize(readKey.count == Self.keyLength ? writeKey.count : readKey.count)
        }
        self.readKey = readKey
        self.writeKey = writeKey
    }

    /// `ControlChannelCipher.nonce(_ counter:)`：8 字节小端 counter + 4 字节零。
    static func nonceBytes(counter: UInt64) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 12)
        var value = counter
        for index in 0..<8 {
            out[index] = UInt8(value & 0xFF)
            value >>= 8
        }
        return out
    }

    private static func makeNonce(counter: UInt64) throws -> ChaChaPoly.Nonce {
        try ChaChaPoly.Nonce(data: Data(nonceBytes(counter: counter)))
    }

    /// `seal(plaintext)`：写计数器 nonce，线帧 = `LE16(密文长) │ 密文 │ tag`。
    mutating func seal(_ plaintext: Data) throws -> Data {
        guard !invalidated else { throw ChannelCipherError.invalidated }
        guard writeCounter != UInt64.max else {
            invalidated = true
            throw ChannelCipherError.counterExhausted
        }
        let total = plaintext.count + 2 + Self.tagLength
        guard total <= Self.maximumFrameBytes else {
            throw ChannelCipherError.tooLarge(total)
        }
        let nonce = try Self.makeNonce(counter: writeCounter)
        let box = try ChaChaPoly.seal(plaintext, using: SymmetricKey(data: writeKey), nonce: nonce)
        guard box.ciphertext.count == plaintext.count, box.ciphertext.count <= 0xFFFF else {
            throw ChannelCipherError.tooLarge(total)
        }
        writeCounter &+= 1
        var out: [UInt8] = []
        out.reserveCapacity(total)
        ByteOrder.appendLE16(UInt16(box.ciphertext.count), to: &out)
        out.append(contentsOf: [UInt8](box.ciphertext))
        out.append(contentsOf: [UInt8](box.tag))
        return Data(out)
    }

    /// `open(frame)`：校验长度字段 = 总长 - 18 且 ≤ 0x2000，用读计数器 nonce 解封。
    mutating func open(_ frame: Data) throws -> Data {
        guard !invalidated else { throw ChannelCipherError.invalidated }
        let bytes = [UInt8](frame)
        guard bytes.count >= 2 + Self.tagLength else {
            throw ChannelCipherError.malformed("帧长 \(bytes.count) 小于 18")
        }
        let declared = Int(ByteOrder.readLE16(bytes, 0))
        guard bytes.count == declared + 2 + Self.tagLength else {
            throw ChannelCipherError.malformed("长度字段 \(declared) 与实际 \(bytes.count - 18) 不一致")
        }
        guard bytes.count <= Self.maximumFrameBytes else {
            throw ChannelCipherError.tooLarge(bytes.count)
        }
        guard readCounter != UInt64.max else {
            invalidated = true
            throw ChannelCipherError.counterExhausted
        }
        let ciphertext = Data(bytes[2..<(2 + declared)])
        let tag = Data(bytes[(bytes.count - Self.tagLength)...])
        let nonce = try Self.makeNonce(counter: readCounter)
        let box: ChaChaPoly.SealedBox
        do {
            box = try ChaChaPoly.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
        } catch {
            throw ChannelCipherError.malformed("密文 / tag 长度非法")
        }
        let plaintext: Data
        do {
            plaintext = try ChaChaPoly.open(box, using: SymmetricKey(data: readKey))
        } catch {
            // 认证失败不推进读计数器（与逆向实现一致：只有成功解封的帧才计数）
            throw ChannelCipherError.authenticationFailed
        }
        readCounter &+= 1
        return plaintext
    }

    mutating func invalidate() {
        invalidated = true
    }
}
