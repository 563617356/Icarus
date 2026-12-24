import Foundation

/// Wi‑Fi 名称 / 密码的本地校验。
///
/// 证据：`WiFiConfigurationValidation.validate(name:password:)` @0x1000b5338（118 行）
///
/// - 名称：`1…32` 字节（`cmp x8, #0x20; b.gt` 失败），并逐字符经过谓词过滤；
/// - 密码：`8…64` 字节（`sub x8, x0, #8; cmp x8, #0x38; b.lo` 失败；`cmp x0, #0x40` 为 64 字节分支，
///   即 64 位 PSK 形态），同样经过谓词过滤；
/// - 失败抛 `Failure.invalidName` / `Failure.invalidPassword`（文案见 `errorDescription`）。
///
/// 说明：原版谓词函数（`0x1000a19b8` / `0x1000b5764`）的具体字符集未逐位还原，
/// 这里采用「可打印 ASCII（0x20…0x7E）」作为等价实现，并在 `docs/WIFI_MODULE.md` 中标注。
enum WiFiConfigurationValidation {
    static let maximumNameBytes = 32
    static let minimumPasswordBytes = 8
    static let maximumPasswordBytes = 64

    enum Failure: Error, LocalizedError, Equatable {
        case invalidName(String)
        case invalidPassword(String)

        var errorDescription: String? {
            switch self {
            case .invalidName(let reason):
                return "Wi-Fi 名称无效：\(reason)"
            case .invalidPassword(let reason):
                return "Wi-Fi 密码无效：\(reason)"
            }
        }
    }

    static func validate(name: String, password: String) throws {
        let nameBytes = Array(name.utf8)
        guard !nameBytes.isEmpty else {
            throw Failure.invalidName("名称不能为空")
        }
        guard nameBytes.count <= maximumNameBytes else {
            throw Failure.invalidName("名称长度 \(nameBytes.count) 字节，超过上限 \(maximumNameBytes)")
        }
        guard nameBytes.allSatisfy(isPrintableASCII) else {
            throw Failure.invalidName("名称包含不可用字符")
        }

        let passwordBytes = Array(password.utf8)
        guard passwordBytes.count >= minimumPasswordBytes else {
            throw Failure.invalidPassword("密码长度 \(passwordBytes.count) 字节，少于 \(minimumPasswordBytes)")
        }
        guard passwordBytes.count <= maximumPasswordBytes else {
            throw Failure.invalidPassword("密码长度 \(passwordBytes.count) 字节，超过 \(maximumPasswordBytes)")
        }
        guard passwordBytes.allSatisfy(isPrintableASCII) else {
            throw Failure.invalidPassword("密码包含不可用字符")
        }
    }

    private static func isPrintableASCII(_ byte: UInt8) -> Bool {
        byte >= 0x20 && byte <= 0x7E
    }
}
