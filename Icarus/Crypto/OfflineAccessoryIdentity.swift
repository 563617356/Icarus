import Foundation
import CryptoKit
import Security

/// `AccessoryIdentityProvider`（协议描述符 @0x100251e24，witness table `WP` @0x1002834a8）：
/// 要求顺序 = `certificateData() throws -> Data`（witness @0x100054e94）、
/// `signChallenge(_ challenge: Data) throws -> Data`（witness @0x100054ed4）。
///
/// 调用约定核对：`MfiSapAuthSetup.response` 先调用 `certificateData()`（校验返回长度 ≤ 0xfa00），
/// 再调用 `signChallenge(sha256摘要)`（要求返回恰为 64 字节）。
protocol AccessoryIdentityProvider {
    /// 返回证书链 / 容器数据（`OfflineAccessoryIdentity.container`，即 `certificatePKCS7`）。
    func certificateData() throws -> Data
    /// 对 32 字节摘要签名，返回 64 字节原始签名（ECDSA P-256 `rawRepresentation` = r‖s）。
    func signChallenge(_ challenge: Data) throws -> Data
}

/// `OfflineAccessoryIdentity`（struct，字段 `privateKey` @0、`container: Data` @8，
/// 共 0x18 字节；反射元数据 `swift_meta` 与 `certificateData` witness 的 `ldp x22,x20,[x20,#8]` 一致）。
///
/// 初始化器 `init(privateKeyDER:certificatePKCS7:validationLeafDER:)` @0x100054504：
/// 1. `certificatePKCS7` 必须非空且 `< 0x10000` 字节，否则 `ValidationError.invalidContainerSize`（tag 3）；
/// 2. `P256.Signing.PrivateKey(derRepresentation: privateKeyDER)` @0x100201534，
///    失败 → `ValidationError.invalidPrivateKey`（tag 0）；
/// 3. `SecCertificateCreateWithData(nil, validationLeafDER)` @0x1002022b4，失败 → `invalidCertificate`（tag 1）；
/// 4. `SecCertificateCopyKey` @0x1002022a8 → `SecKeyCopyExternalRepresentation` @0x1002022fc，
///    失败同样 → `invalidCertificate`（tag 1）；
/// 5. 与 `P256.Signing.PrivateKey.publicKey.x963Representation`（@0x100201528 / @0x1002015c4）
///    逐字节比较（Data == Data @0x10003a1bc），不等 → `certificateKeyMismatch`（tag 2）；
/// 6. `SecKeyCreateWithData(privateKey.x963Representation, 属性字典, nil)` @0x100202314：
///    属性字典 = `kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom`、
///    `kSecAttrKeyClass: kSecAttrKeyClassPrivate`、`kSecAttrKeySizeInBits: 256`（0x100，@0x100054960）；
///    失败 → `invalidPrivateKey`（tag 0）；
/// 7. 成功：`privateKey` = 第 6 步的 `SecKey`，`container` = `certificatePKCS7`（原样保存）。
///
/// `signChallenge(_:)` @0x100054c88：
/// - `challenge.count == 32`（0x20），否则 → `ValidationError.invalidChallenge`（tag 4）；
/// - 算法常量 `kSecKeyAlgorithmECDSASignatureDigestX962SHA256`（GOT @0x10027cd08）；
/// - `SecKeyCreateSignature(privateKey, 算法, challenge as NSData, nil)` @0x100202308，
///   返回 nil → `ValidationError.signingFailed`（tag 5）；
/// - `ECDSASignature(derRepresentation: 签名)` @0x100201594 → `rawRepresentation` @0x1002015a0（64 字节 r‖s）。
struct OfflineAccessoryIdentity: AccessoryIdentityProvider {
    /// `OfflineAccessoryIdentity.ValidationError`（case 顺序 = tag 值 0…5）。
    enum ValidationError: Error, LocalizedError, Equatable {
        case invalidPrivateKey
        case invalidCertificate
        case certificateKeyMismatch
        case invalidContainerSize
        case invalidChallenge
        case signingFailed

        var errorDescription: String? {
            switch self {
            case .invalidPrivateKey: return "配件身份私钥无效"
            case .invalidCertificate: return "配件身份证书无效"
            case .certificateKeyMismatch: return "配件身份私钥与证书不匹配"
            case .invalidContainerSize: return "配件身份容器尺寸或版本非法"
            case .invalidChallenge: return "配件身份挑战值非法"
            case .signingFailed: return "配件身份签名失败"
            }
        }
    }

    static let maximumCertificateContainerBytes = 0x10000
    static let challengeByteCount = 0x20
    static let signatureByteCount = 0x40

    let privateKey: SecKey
    let container: Data

    init(privateKeyDER: Data, certificatePKCS7: Data, validationLeafDER: Data) throws {
        guard !certificatePKCS7.isEmpty, certificatePKCS7.count < Self.maximumCertificateContainerBytes else {
            throw ValidationError.invalidContainerSize
        }

        let p256PrivateKey: P256.Signing.PrivateKey
        do {
            p256PrivateKey = try P256.Signing.PrivateKey(derRepresentation: privateKeyDER)
        } catch {
            throw ValidationError.invalidPrivateKey
        }

        guard let leafCertificate = SecCertificateCreateWithData(nil, validationLeafDER as CFData) else {
            throw ValidationError.invalidCertificate
        }
        guard let leafPublicKey = SecCertificateCopyKey(leafCertificate) else {
            throw ValidationError.invalidCertificate
        }
        guard let leafPublicKeyCFData = SecKeyCopyExternalRepresentation(leafPublicKey, nil) else {
            throw ValidationError.invalidCertificate
        }
        let leafPublicKeyData = leafPublicKeyCFData as Data

        let derivedPublicKeyData = p256PrivateKey.publicKey.x963Representation
        guard derivedPublicKeyData == leafPublicKeyData else {
            throw ValidationError.certificateKeyMismatch
        }

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits as String: 256
        ]
        let keyData = p256PrivateKey.x963Representation
        guard let secKey = SecKeyCreateWithData(keyData as CFData, attributes as CFDictionary, nil) else {
            throw ValidationError.invalidPrivateKey
        }

        self.privateKey = secKey
        self.container = certificatePKCS7
    }

    func certificateData() throws -> Data {
        container
    }

    func signChallenge(_ challenge: Data) throws -> Data {
        guard challenge.count == Self.challengeByteCount else {
            throw ValidationError.invalidChallenge
        }
        var error: Unmanaged<CFError>?
        guard let derSignature = SecKeyCreateSignature(
            privateKey,
            SecKeyAlgorithm.ecdsaSignatureDigestX962SHA256,
            challenge as CFData,
            &error
        ) else {
            throw ValidationError.signingFailed
        }
        let derData = derSignature as Data
        let signature = try P256.Signing.ECDSASignature(derRepresentation: derData)
        return signature.rawRepresentation
    }
}
