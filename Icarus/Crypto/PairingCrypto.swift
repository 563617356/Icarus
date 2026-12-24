import Foundation
import CryptoKit

enum PairingCryptoError: Error, LocalizedError, Equatable {
    case invalidNonce(String)
    case truncatedMessage
    case authenticationFailed

    var errorDescription: String? {
        switch self {
        case .invalidNonce(let reason): return "配对 nonce 非法：\(reason)"
        case .truncatedMessage: return "配对密文短于 16 字节 tag"
        case .authenticationFailed: return "ChaChaPoly 认证失败（密钥 / nonce / 密文不匹配）"
        }
    }
}

/// `PairingMessageCrypto`（nonce @0x10006f384 / seal @0x10006f1d8 / open @0x10006f6ac）。
///
/// HomeKit 风格配对消息加密：
/// - nonce 标签必须是 8 个 UTF-8 字节（如 "PS-Msg05"、"PV-Msg04"），后接 4 个 0x00 组成 12 字节 nonce；
/// - ChaChaPoly 加解密，**无 AAD**；
/// - 消息线格式 = ciphertext ‖ tag(16)。
enum PairingMessageCrypto {
    static let nonceTagLength = 8
    static let tagLength = 16
    static let keyLength = 32

    /// 8 字符标签 → 12 字节 ChaChaPoly nonce。
    static func nonce(_ tag: String) throws -> ChaChaPoly.Nonce {
        let tagBytes = Array(tag.utf8)
        guard tagBytes.count == nonceTagLength else {
            throw PairingCryptoError.invalidNonce("标签必须为 8 个 UTF-8 字节，实际 \(tagBytes.count) 字节：\(tag)")
        }
        var bytes = tagBytes
        bytes.append(contentsOf: [UInt8](repeating: 0, count: 4))
        do {
            return try ChaChaPoly.Nonce(data: Data(bytes))
        } catch {
            throw PairingCryptoError.invalidNonce("无法从 12 字节构造 nonce")
        }
    }

    static func seal(_ plaintext: Data, key: SymmetricKey, nonce: ChaChaPoly.Nonce) throws -> Data {
        let box = try ChaChaPoly.seal(plaintext, using: key, nonce: nonce)
        return box.ciphertext + box.tag
    }

    static func open(_ message: Data, key: SymmetricKey, nonce: ChaChaPoly.Nonce) throws -> Data {
        guard message.count >= tagLength else {
            throw PairingCryptoError.truncatedMessage
        }
        let ciphertext = message.prefix(message.count - tagLength)
        let tag = message.suffix(tagLength)
        do {
            let box = try ChaChaPoly.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
            return try ChaChaPoly.open(box, using: key)
        } catch {
            throw PairingCryptoError.authenticationFailed
        }
    }
}
