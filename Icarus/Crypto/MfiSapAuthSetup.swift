import Foundation
import CryptoKit

/// `MfiSapAuthSetup`（enum 命名空间）—— MFi SAP（Secure Association Protocol）auth-setup 响应构造。
///
/// 反汇编依据：`MfiSapAuthSetup.response(to:identity:privateKey:)` @0x100066d10（4884 字节）。
/// 参数映射（调用点 `MfiSapSession.handle` @0x100068ba0–0x100068bb8）：
/// - `x0/x1` = 33 字节请求 Data（`0x01·0x02·0x10` 之一 + 32 字节对端 X25519 公钥）
/// - `x2` = `identity: AccessoryIdentityProvider`（opaque existential 指针）
/// - `x3` = `privateKey: Curve25519.KeyAgreement.PrivateKey`（栈上值指针）
/// - `x8` = `Result` sret（body @0、sharedSecret @0x10、encryptionMode @0x20）。
enum MfiSapAuthSetup {
    /// tag 0 = `malformedRequest`（请求长度/模式字节非法），tag 1 = `invalidIdentity`（证书/签名长度非法）。
    enum Failure: Error, LocalizedError, Equatable {
        case malformedRequest
        case invalidIdentity

        var errorDescription: String? {
            switch self {
            case .malformedRequest: return "MFi SAP 请求非法（需 33 字节：模式 0x01/0x02/0x10 + 32 字节 X25519 公钥）"
            case .invalidIdentity: return "配件身份返回的证书或签名长度非法"
            }
        }
    }

    struct Result: Equatable {
        var body: Data
        var sharedSecret: Data
        var encryptionMode: UInt8
    }

    static let requestByteCount = 0x21
    static let validModes: [UInt8] = [0x01, 0x02, 0x10]
    static let maximumCertificateBytes = 0xfa00
    static let signatureByteCount = 0x40
    static let aesKeyLabel = "AES-KEY"
    static let aesIVLabel = "AES-IV"
    static let aesFieldBytes = 16

    /// 逐指令还原的响应算法（@0x100066d10）：
    /// 1. 请求必须是 33 字节，首字节 ∈ {0x01, 0x02, 0x10}，否则 `Failure.malformedRequest`；
    ///    （计数与首字节校验在 @0x100066f1c–0x100067020，掩码 `1 << mode & 0x10006` → bit 1/2/16）
    /// 2. `dropFirst(1)` 得 32 字节对端公钥 → `Curve25519.KeyAgreement.PublicKey(rawRepresentation:)`
    ///    @0x10020139c（抛错原样透传）；与 `privateKey.sharedSecretFromKeyAgreement(with:)`
    ///    @0x1002013b4 得 `SharedSecret`，`withUnsafeBytes` @0x100201480 取 32 字节原始共享密钥；
    /// 3. `privateKey.publicKey.rawRepresentation` @0x1002013c0 / @0x100201390 得本端 32 字节临时公钥；
    /// 4. 签名负载 message = **serverPub(32) ‖ clientPub(32)**（共 64 字节；先放本端公钥再 inline append 对端公钥，
    ///    @0x100067160–0x100067394），`SHA256.hash(data:)` 得 32 字节摘要；
    /// 5. `identity.certificateData()`（witness +8，@0x1000674ec）→ 长度 `> 0xfa00` → `Failure.invalidIdentity`；
    /// 6. `identity.signChallenge(摘要)`（witness +0x10，@0x1000675fc）→ 长度必须 `== 0x40`，否则 `Failure.invalidIdentity`；
    ///    （provider 抛出的错误原样透传）
    /// 7. 派生：`key = SHA1("AES-KEY" ‖ sharedSecret).prefix(16)`（@0x100067758 内联小字符串 "AES-KEY"），
    ///    `iv = SHA1("AES-IV" ‖ sharedSecret).prefix(16)`（@0x100067ac0，"AES-IV"）；
    ///    `AESCounterMode.transform(签名, key: key, iv: iv)` @0x100063890 得加密签名；
    /// 8. 组装 `body`（@0x100067e1c–0x100067f40）：
    ///    `serverPub(32) ‖ BE32(cert.count) ‖ cert ‖ BE32(encryptedSig.count) ‖ encryptedSig`，
    ///    其中 4 字节大端长度由闭包 `lengthL_` @0x10006841c 生成（`lsr #24/#16/#8` 逐字节写出）；
    /// 9. 返回 `Result{body, sharedSecret（32 字节原始值）, encryptionMode: 请求首字节}`。
    static func response(
        to request: Data,
        identity: AccessoryIdentityProvider,
        privateKey: Curve25519.KeyAgreement.PrivateKey
    ) throws -> Result {
        guard request.count == requestByteCount else {
            throw Failure.malformedRequest
        }
        guard let mode = request.first, validModes.contains(mode) else {
            throw Failure.malformedRequest
        }

        let clientPublicKeyData = request.dropFirst(1)
        let clientPublicKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: clientPublicKeyData)

        let sharedSecret = try privateKey.sharedSecretFromKeyAgreement(with: clientPublicKey)
        let sharedSecretData = sharedSecret.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> Data in
            Data(Array(raw))
        }

        let serverPublicKeyData = privateKey.publicKey.rawRepresentation

        var message = serverPublicKeyData
        message.append(contentsOf: clientPublicKeyData)
        let digest = Data(SHA256.hash(data: message))

        let certificateData = try identity.certificateData()
        guard certificateData.count <= maximumCertificateBytes else {
            throw Failure.invalidIdentity
        }

        let signature = try identity.signChallenge(digest)
        guard signature.count == signatureByteCount else {
            throw Failure.invalidIdentity
        }

        let key = deriveAESField(label: aesKeyLabel, sharedSecret: sharedSecretData)
        let iv = deriveAESField(label: aesIVLabel, sharedSecret: sharedSecretData)
        let encryptedSignature = try AESCounterMode.transform(signature, key: key, iv: iv)

        var body = Data()
        body.append(serverPublicKeyData)
        body.append(be32(certificateData.count))
        body.append(certificateData)
        body.append(be32(encryptedSignature.count))
        body.append(encryptedSignature)

        return Result(body: body, sharedSecret: sharedSecretData, encryptionMode: mode)
    }

    /// `SHA1(label ‖ sharedSecret).prefix(16)`（@0x100067758 / @0x100067ac0）。
    static func deriveAESField(label: String, sharedSecret: Data) -> Data {
        var input = Data(label.utf8)
        input.append(sharedSecret)
        let digest = Insecure.SHA1.hash(data: input)
        return Data(digest.prefix(aesFieldBytes))
    }

    /// `lengthL_` @0x10006841c：把非负 32 位长度写成 4 字节大端 Data。
    static func be32(_ value: Int) -> Data {
        let v = UInt32(truncatingIfNeeded: value)
        return Data([
            UInt8((v >> 24) & 0xff),
            UInt8((v >> 16) & 0xff),
            UInt8((v >> 8) & 0xff),
            UInt8(v & 0xff)
        ])
    }
}
