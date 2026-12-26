import Foundation

/// `PairingControlKeys{read, write}`（反射字段：`read` @0、`write` @0x10，均为 Data）。
/// 由 `KeySchedule.controlKeys(sharedSecret:)` 的 HKDF-SHA512 结果进入 ControlChannelCipher。
struct PairingControlKeys: Equatable {
    var read: Data
    var write: Data
}

/// `PairingSession`：当前阶段只重建了 MFi SAP 桥接所需的嵌套类型 `Reply`
/// 与 `PairingControlKeys`（`Reply` 字段：body@0、phase@0x10、close@0x20、controlKeys@0x28、
/// statusCode@0x38、contentType@0x40；`Reply.init` @0x10006fb60）。
///
/// 默认参数逐指令核对：
/// - `controlKeys` 默认 `nil`（thunk @0x100075a28 → @0x10006fac4 → @0x10006fb1c）；
/// - `statusCode` 默认 `200`（thunk @0x10006fb58：`mov w0,#0xc8`）；
/// - `contentType` 默认 `"application/octet-stream"`（thunk @0x100075a0c → @0x10006fb00，
///   常量 0x100206d90）。
///
/// `PairingSession` 主体的 setup / verify / auth-setup 路由状态机尚未移植，先以占位类承载嵌套类型。
final class PairingSession {
    struct Reply: Equatable {
        var body: Data
        var phase: String
        var close: Bool
        var controlKeys: PairingControlKeys?
        var statusCode: Int
        var contentType: String

        init(
            body: Data,
            phase: String,
            close: Bool,
            controlKeys: PairingControlKeys? = nil,
            statusCode: Int = 200,
            contentType: String = "application/octet-stream"
        ) {
            self.body = body
            self.phase = phase
            self.close = close
            self.controlKeys = controlKeys
            self.statusCode = statusCode
            self.contentType = contentType
        }
    }
}
