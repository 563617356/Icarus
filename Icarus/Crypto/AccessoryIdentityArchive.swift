import Foundation

/// `AccessoryIdentityArchive`：MFi 配件身份的离线归档（证书 + 私钥）。
///
/// 反汇编依据：
/// - 字段（`swift_meta` 与内存布局一致）：`version: Int` @0、`privateKeyDER: Data` @0x08、
///   `certificatePKCS7: Data` @0x18、`validationLeafDER: Data` @0x28（共 0x38 字节）；
/// - `CodingKeys`（@0x100051d78）：`version` / `privateKeyDER` / `certificatePKCS7` / `validationLeafDER`
///   （case 0…3 的小字符串立即数逐字节读出）；
/// - `encodedForStorage()` @0x100051134：`PropertyListEncoder()` + `outputFormat = 0xC8`
///   （`NSPropertyListBinaryFormat_v1_0`，即二进制 plist）+ `encode(self)`，错误按 `throws` 抛出；
/// - `decode(_:)` @0x100051224：**先做容器尺寸检查** —— 空或 `count > 0x20000`（128 KiB）→
///   `ValidationError.invalidContainerSize`（case 3）；再以 8 字节魔数 `bplist00`（小字符串 @0x1000512b0）判断：
///   是 → `PropertyListDecoder.decode`，否 → `JSONDecoder.decode`；
/// - `validated()` @0x100051b90：`version == 1`；`privateKeyDER` 非空且 ≤ 0x1000（4 KiB）；
///   `validationLeafDER` 非空且 ≤ 0x4000（16 KiB）；否则 `invalidContainerSize`；
///   通过后调用 `OfflineAccessoryIdentity(privateKeyDER:certificatePKCS7:validationLeafDER:)` @0x100054504
///   做 SecKey/SecCertificate 级校验并**返回 `OfflineAccessoryIdentity`**（mangled:
///   `validated() throws -> OfflineAccessoryIdentity`）。
struct AccessoryIdentityArchive: Codable, Equatable {
    /// 二进制中该错误类型定义在 `OfflineAccessoryIdentity.ValidationError`；保留同名别名便于旧调用点引用。
    typealias ValidationError = OfflineAccessoryIdentity.ValidationError

    static let currentVersion = 1
    static let maximumContainerBytes = 0x20000
    static let maximumPrivateKeyBytes = 0x1000
    static let maximumValidationLeafBytes = 0x4000
    static let binaryPlistMagic = Data("bplist00".utf8)

    var version: Int
    var privateKeyDER: Data
    var certificatePKCS7: Data
    var validationLeafDER: Data

    init(version: Int = AccessoryIdentityArchive.currentVersion,
         privateKeyDER: Data,
         certificatePKCS7: Data,
         validationLeafDER: Data) {
        self.version = version
        self.privateKeyDER = privateKeyDER
        self.certificatePKCS7 = certificatePKCS7
        self.validationLeafDER = validationLeafDER
    }

    /// 二进制 plist 编码（`PropertyListEncoder.outputFormat = .binary`）@0x100051134。
    func encodedForStorage() throws -> Data {
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        return try encoder.encode(self)
    }

    /// 解码 @0x100051224：尺寸检查 → `bplist00` 前缀走 `PropertyListDecoder`，否则 `JSONDecoder`。
    static func decode(_ data: Data) throws -> AccessoryIdentityArchive {
        guard !data.isEmpty, data.count <= maximumContainerBytes else {
            throw ValidationError.invalidContainerSize
        }
        if data.starts(with: binaryPlistMagic) {
            return try PropertyListDecoder().decode(AccessoryIdentityArchive.self, from: data)
        }
        return try JSONDecoder().decode(AccessoryIdentityArchive.self, from: data)
    }

    /// 归档自检 + 构造离线身份 @0x100051b90。
    /// 校验通过后返回 `OfflineAccessoryIdentity`（P256 私钥 / 叶证书公钥一致性校验 + SecKey 生成）。
    func validated() throws -> OfflineAccessoryIdentity {
        guard version == Self.currentVersion else {
            throw ValidationError.invalidContainerSize
        }
        guard !privateKeyDER.isEmpty, privateKeyDER.count <= Self.maximumPrivateKeyBytes else {
            throw ValidationError.invalidContainerSize
        }
        guard !validationLeafDER.isEmpty, validationLeafDER.count <= Self.maximumValidationLeafBytes else {
            throw ValidationError.invalidContainerSize
        }
        return try OfflineAccessoryIdentity(
            privateKeyDER: privateKeyDER,
            certificatePKCS7: certificatePKCS7,
            validationLeafDER: validationLeafDER
        )
    }
}
