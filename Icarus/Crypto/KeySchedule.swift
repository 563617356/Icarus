import Foundation
import CryptoKit

/// 逆向还原的 10 组 HKDF-SHA512 派生用途与对应 salt / info 字符串。
/// 调用形态统一为：`HKDF<SHA512>.deriveKey(inputKeyMaterial: sharedSecret, salt:, info:, outputByteCount: 32)`。
/// 来源：`PairVerifySession.handle` / `eventKeys` @0x10006c468 / `videoOutputKey` @0x10006c824 /
/// `audioInputKey` @0x10006cab0，以及配对阶段的 `Pair-Setup-*` / `Pair-Verify-*` 字符串常量（0x100206c30 起）。
enum KeyPurpose: String, CaseIterable, Identifiable {
    case controlRead
    case controlWrite
    case eventsRead
    case eventsWrite
    case videoOutput
    case audioInput
    case pairSetupEncrypt
    case pairSetupControllerSign
    case pairSetupAccessorySign
    case pairVerifyEncrypt

    var id: String { rawValue }

    var label: String {
        switch self {
        case .controlRead: return "控制通道 → 读密钥"
        case .controlWrite: return "控制通道 → 写密钥"
        case .eventsRead: return "事件通道 → 读密钥"
        case .eventsWrite: return "事件通道 → 写密钥"
        case .videoOutput: return "视频输出密钥"
        case .audioInput: return "音频输入密钥"
        case .pairSetupEncrypt: return "Pair-Setup 加密密钥"
        case .pairSetupControllerSign: return "控制器签名密钥"
        case .pairSetupAccessorySign: return "配件签名密钥"
        case .pairVerifyEncrypt: return "Pair-Verify 加密密钥"
        }
    }

    var salt: String {
        switch self {
        case .controlRead, .controlWrite, .videoOutput, .audioInput:
            return "Control-Salt"
        case .eventsRead, .eventsWrite:
            return "Events-Salt"
        case .pairSetupEncrypt:
            return "Pair-Setup-Encrypt-Salt"
        case .pairSetupControllerSign:
            return "Pair-Setup-Controller-Sign-Salt"
        case .pairSetupAccessorySign:
            return "Pair-Setup-Accessory-Sign-Salt"
        case .pairVerifyEncrypt:
            return "Pair-Verify-Encrypt-Salt"
        }
    }

    var info: String {
        switch self {
        case .controlRead: return "Control-Read-Encryption-Key"
        case .controlWrite: return "Control-Write-Encryption-Key"
        case .eventsRead: return "Events-Read-Encryption-Key"
        case .eventsWrite: return "Events-Write-Encryption-Key"
        case .videoOutput: return "DataStream-Output-Encryption-Key"
        case .audioInput: return "DataStream-Input-Encryption-Key"
        case .pairSetupEncrypt: return "Pair-Setup-Encrypt-Info"
        case .pairSetupControllerSign: return "Pair-Setup-Controller-Sign-Info"
        case .pairSetupAccessorySign: return "Pair-Setup-Accessory-Sign-Info"
        case .pairVerifyEncrypt: return "Pair-Verify-Encrypt-Info"
        }
    }

    static let outputByteCount = 32
}

enum KeySchedule {
    /// 从共享密钥（SRP 的 K、Curve25519 的 sharedSecret 等）派生 32 字节会话密钥。
    static func derive(sharedSecret: Data, purpose: KeyPurpose) -> Data {
        let key = HKDF<SHA512>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: sharedSecret),
            salt: Data(purpose.salt.utf8),
            info: Data(purpose.info.utf8),
            outputByteCount: KeyPurpose.outputByteCount
        )
        return key.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> Data in
            Data(Array(raw))
        }
    }

    /// `PairingControlKeys{read, write}`：由同一共享密钥派生的读写两把控制通道密钥。
    static func controlKeys(sharedSecret: Data) -> (read: Data, write: Data) {
        (derive(sharedSecret: sharedSecret, purpose: .controlRead),
         derive(sharedSecret: sharedSecret, purpose: .controlWrite))
    }
}
