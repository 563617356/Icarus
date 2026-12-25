import Foundation

/// `IAP2CarPlayStartup`：CarPlay 可用性（`0x4300`）与启动请求（`0x4301`）。
///
/// 反汇编依据：
/// - 可用性解析 `availability(from:)` @0x1000a0998（+ 局部 `parse(id:)` @0x1000a0f88）；
/// - `Availability.init(wired:wireless:)` @0x10009dca8：`bfi w0, w1, #8, #0x18`，
///   两个 `Bool?` 各占 1 字节打包进 w0（0 = false、1 = true、2 = nil）；
/// - 启动请求 `request(address:port:deviceIdentifier:wireless:compatibilityHints:receiverPublicKey:
///   includesWiredAddress:)` @0x10009dcfc（详见文末「0x4301 已核实事实」）。
enum IAP2CarPlayStartup {
    /// 可用性消息 ID（`mov w8,#0x4300; cmp w8,w0,uxth` @0x1000a09b4）。
    static let availabilityIdentifier: UInt16 = 0x4300
    /// 启动请求消息 ID（`mov w0,#0x4301` @0x10009f960）。
    static let requestIdentifier: UInt16 = 0x4301

    enum Failure: Error, LocalizedError, Equatable {
        /// tag 0
        case invalidEndpoint
        /// tag 1（`mov w8,#1; strb w8,[x1]` @0x1000a0ad8）
        case malformedAvailability

        var errorDescription: String? {
            switch self {
            case .invalidEndpoint:
                return "CarPlay 端点参数无效"
            case .malformedAvailability:
                return "0x4300 可用性消息格式错误"
            }
        }
    }

    /// `Availability{wired: Bool?, wireless: Bool?}`（CodingKeys 同名字段）。
    struct Availability: Equatable {
        var wired: Bool?
        var wireless: Bool?

        init(wired: Bool? = nil, wireless: Bool? = nil) {
            self.wired = wired
            self.wireless = wireless
        }
    }

    /// 解析 `0x4300`：
    /// 1. identifier 必须为 `0x4300`，否则 `malformedAvailability`；
    /// 2. 参数 ID 必须互不重复（`Set(ids).count == parameters.count`，@0x1000a0a54–0x1000a0a78），否则 `malformedAvailability`；
    /// 3. 参数 0 → `wired`，参数 1 → `wireless`；缺失 → `nil`；
    ///    存在时 value 必须恰为 1 字节且取值 ≤ 1（`count == 1`、首字节 `> 1` → `malformedAvailability`），
    ///    1 → `true`、0 → `false`（`cset w0, eq` @0x1000a1574）。
    static func availability(from message: IAP2ControlMessage) throws -> Availability {
        guard message.identifier == availabilityIdentifier else {
            throw Failure.malformedAvailability
        }
        let identifiers = message.parameters.map { $0.identifier }
        guard Set(identifiers).count == message.parameters.count else {
            throw Failure.malformedAvailability
        }
        let wired = try parse(id: 0, in: message)
        let wireless = try parse(id: 1, in: message)
        return Availability(wired: wired, wireless: wireless)
    }

    /// 局部 `parse(id:) -> Bool?`（@0x1000a0f88）：按 ID 找第一个参数，缺失返回 nil。
    private static func parse(id: UInt16, in message: IAP2ControlMessage) throws -> Bool? {
        guard let parameter = message.parameters.first(where: { $0.identifier == id }) else {
            return nil
        }
        let bytes = [UInt8](parameter.value)
        guard bytes.count == 1, bytes[0] <= 1 else {
            throw Failure.malformedAvailability
        }
        return bytes[0] == 1
    }
}

// MARK: - 0x4301 启动请求：已核实事实（@0x10009dcfc，2081 行反汇编）
//
// 签名（mangled name 逐段读出）：
//   request(address: String, port: UInt16, deviceIdentifier: String?, wireless: WiFiNetworkCredentials?,
//           compatibilityHints: WirelessCompatibilityHints?, receiverPublicKey: Data?,
//           includesWiredAddress: Bool) -> IAP2ControlMessage
//
// `WirelessCompatibilityHints{channel: UInt8, securityType: UInt8}`（@0x1000a19d0）。
//
// 已逐一坐实的参数构造（`IAP2ControlMessage.Parameter` 为 24 字节结构：UInt16 id + 16 字节 Data payload，
// 拷贝点 `AppAccentOwup`/`Owup` @0x100006dd4，w0 = 参数 ID）：
//   - 参数 ID 0：`text(label:0, value:, maximum: 0x20)`  @0x10009ef20–0x10009ef34 —— 地址（≤ 32 字节）
//   - 参数 ID 1：`text(label:1, value:, maximum: 0x80)`  @0x10009f1ec–0x10009f208 —— 128 字节上限文本
//   - 参数 ID 2：嵌套 `IAP2ControlMessage(identifier: 2, parameters: …).encoded()` 的 Data（无 dropFirst）
//                @0x10009f0bc（id=2）与 @0x10009f430（另一分支 id=2）
//   - 参数 ID 3：`text(label:3, value:, maximum: 0x2d)`  @0x10009f480–0x10009f49c —— 45 字节上限（deviceIdentifier）
//   - 参数 ID 4：Data（`receiverPublicKey`，经 `Data(utf8)`/`Array` 转换） @0x10009f57c
//   - 参数 ID 5：常量 Data("509.11".utf8) @0x10009f910（`mov x0,#0x3035; movk #0x2e39; movk #0x3131`
//                → 字节 `35 30 39 2e 31 31` = "509.11"，`mov x1,#-0x1900000000000000` = 6 字节小字符串）
//   - 另有一处参数 ID 0 分支（@0x10009eec0，IPv6/无线分支）与收尾处参数 ID 1 的 Data 切片循环
//     （@0x10009fbd4，`Data.dropFirst(6)` 类切片 @0x10009f9d0）尚未完全还原，故 `request` 暂不提供，
//     待逐分支跟踪 `wireless` / `compatibilityHints` / `includesWiredAddress` 后再补齐。
//
// 顶层消息：`IAP2ControlMessage(identifier: 0x4301, parameters: […])`（@0x10009f960）。
