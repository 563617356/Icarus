import Foundation
import CryptoKit

/// `MfiSapSession`（actor；`$defaultActor` 字段 + `swift_defaultActor_initialize/deallocate` +
/// `Actor.unownedExecutor` witness @0x100068efc 证实）。对象布局：`swift_allocObject(0xa2, 0xf, 7)`。
///
/// 字段（反射 + 反汇编）：
/// - `identityFactory: (() throws -> AccessoryIdentityProvider)?` @0x70（fn 指针 + 上下文）
/// - `result: MfiSapAuthSetup.Result?` @0x80（body @0x80、sharedSecret @0x90、encryptionMode @0xa0）
/// - `handled: Bool` @0xa1
///
/// 方法：
/// - `init(identityFactory:)` @0x100068a68：保存闭包，`result = nil`（哨兵常量 @0x100218380：`…f0`），`handled = false`；
/// - `handle(_ data: Data) -> PairingSession.Reply?` @0x100068ac4：
///   1. `handled` 已为 true 或 `identityFactory == nil` → 返回 `nil`（@0x100068ca0 路径，不修改任何状态）；
///   2. 先置 `handled = true`（防重入），在 `do/catch` 中调用 `identityFactory()` 取得 provider；
///   3. 生成临时 `Curve25519.KeyAgreement.PrivateKey()`（默认参数 thunk @0x100066d0c），
///      调用 `MfiSapAuthSetup.response(to: data, identity: identity, privateKey: key)`；
///   4. 成功：`result = 新结果`，重新读取 `if let result` 成功 → 返回
///      `Reply(body: result.body, phase: "mfiResponseSent", close: false, controlKeys: nil, statusCode: 200, contentType: "application/octet-stream")`
///      （phase 为内联小字符串：x2 = `mfiRespo`、x3 = `nseSent` + 计数 15 → "mfiResponseSent"）；
///   5. 失败（factory 抛错 / response 抛错）：`result = nil` → 返回
///      `Reply(body: Data(), phase: "mfiFailed", close: true, controlKeys: nil, statusCode: 500, contentType: "application/octet-stream")`
///      （phase 内联小字符串 x2 = `mfiFaile`、x3 = `d` + 计数 9 → "mfiFailed"；statusCode 0x1f4 = 500）；
/// - `finish()` @0x100068e8c：`result = nil`，`handled = true`；
/// - `deinit` @0x100068ec8：释放 `identityFactory`、销毁 `result`。
actor MfiSapSession {
    typealias IdentityFactory = () throws -> AccessoryIdentityProvider

    static let responsePhase = "mfiResponseSent"
    static let failurePhase = "mfiFailed"
    static let defaultContentType = "application/octet-stream"
    static let successStatusCode = 200
    static let failureStatusCode = 500

    private let identityFactory: IdentityFactory?
    var result: MfiSapAuthSetup.Result?
    private var handled: Bool

    init(identityFactory: IdentityFactory?) {
        self.identityFactory = identityFactory
        self.result = nil
        self.handled = false
    }

    func handle(_ data: Data) -> PairingSession.Reply? {
        guard !handled else { return nil }
        guard let identityFactory else { return nil }
        handled = true

        do {
            let identity = try identityFactory()
            let privateKey = Curve25519.KeyAgreement.PrivateKey()
            let newResult = try MfiSapAuthSetup.response(to: data, identity: identity, privateKey: privateKey)
            result = newResult
            guard let stored = result else { return nil }
            return PairingSession.Reply(
                body: stored.body,
                phase: Self.responsePhase,
                close: false,
                controlKeys: nil,
                statusCode: Self.successStatusCode,
                contentType: Self.defaultContentType
            )
        } catch {
            result = nil
            return PairingSession.Reply(
                body: Data(),
                phase: Self.failurePhase,
                close: true,
                controlKeys: nil,
                statusCode: Self.failureStatusCode,
                contentType: Self.defaultContentType
            )
        }
    }

    func finish() {
        result = nil
        handled = true
    }
}
