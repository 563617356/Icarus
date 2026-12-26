import Foundation
import Network

/// `IAP2CarPlayStartup`：CarPlay 可用性（`0x4300`）与启动请求（`0x4301`）。
///
/// 反汇编依据：
/// - 可用性解析 `availability(from:)` @0x1000a0998（+ 局部 `parse(id:)` @0x1000a0f88）；
/// - `Availability.init(wired:wireless:)` @0x10009dca8：`bfi w0, w1, #8, #0x18`，
///   两个 `Bool?` 各占 1 字节打包进 w0（0 = false、1 = true、2 = nil）；
/// - 启动请求 `request(address:port:deviceIdentifier:wireless:compatibilityHints:receiverPublicKey:
///   includesWiredAddress:)` @0x10009dcfc（约 8.3 KB；含局部 `text(_:maximum:)` @0x1000a0600
///   与 IPv6 闭包 @0x10009fd7c）。
enum IAP2CarPlayStartup {
    /// 可用性消息 ID（`mov w8,#0x4300; cmp w8,w0,uxth` @0x1000a09b4）。
    static let availabilityIdentifier: UInt16 = 0x4300
    /// 启动请求消息 ID（`mov w0,#0x4301` @0x10009f960）。
    static let requestIdentifier: UInt16 = 0x4301
    /// 启动请求版本常量（`mov x0,#0x3035; movk #0x2e39; movk #0x3131` → 字节 `35 30 39 2e 31 31` = "509.11"）。
    static let protocolVersionText = "509.11"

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

    /// `WirelessCompatibilityHints{channel: UInt8, securityType: UInt8}`（@0x1000a19d0）。
    struct WirelessCompatibilityHints: Equatable {
        var channel: UInt8
        var securityType: UInt8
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

    // MARK: - 0x4301 启动请求（@0x10009dcfc）

    /// 构造 `0x4301` CarPlay 启动请求。
    ///
    /// 签名（mangled name 逐段读出）：
    /// `request(address: String, port: UInt16, deviceIdentifier: String, wireless: WiFiNetworkCredentials?,
    ///          compatibilityHints: WirelessCompatibilityHints?, receiverPublicKey: Data?,
    ///          includesWiredAddress: Bool) throws -> IAP2ControlMessage`
    ///
    /// 已逐指令核实的行为：
    /// 1. **地址处理**：先按 `"%"` 拆分（`split(maxSplits:1, omittingEmptySubsequences:true)` @0x10009df64，
    ///    闭包 @0x1000a0f30 判 `== 0x25`），取 `%` 之前的部分（去掉 IPv6 zone / `%en0` 后缀）；
    ///    再依次尝试 `IPv6Address(string:)` @0x1001ffb30 与 `IPv4Address(string:)` @0x1001ffb0c。
    ///    - IPv6：用 `IPv6Address.rawValue` 与常量 `"::1"`（及全零）比对（闭包 @0x10009fd7c），
    ///      环回/未指定地址 → `invalidEndpoint`；
    ///    - IPv4：`rawValue`（4 字节）逐字节转十进制字符串并以 `"."` 连接 @0x10009e710–0x10009e774
    ///      （`map` 闭包 @0x1000a02c0 + `joined(separator: ".")`），结果与 `"0.0.0.0"` 比对，
    ///      为 `0.0.0.0` → `invalidEndpoint`；
    ///    - 两者都解析失败 → `invalidEndpoint`。
    /// 2. **参数构造**（`Parameter` 为 24 字节：`UInt16 id + Data value`，数组元素间隔 0x18）：
    ///    - 无线分支（`wireless != nil`）：`id 0 = text(networkName, ≤ 0x20)`（空名 → `invalidEndpoint`，
    ///      校验点 @0x10009eeee–0x10009ef34，`cbz x8 → invalidEndpoint`），若 `passphrase` 非空再追加
    ///      `id 1 = text(passphrase, ≤ 0x80)`（@0x10009f1ec，`maximum: w3 = 0x80`）；
    ///    - 有线分支（`wireless == nil`）：数组从 `id 2 = port` 开始（@0x10009f034→0x10009f0cc），
    ///      值 = 4 字节大端 `[0x00, 0x00, portHi, portLo]`（静态 const `(count=4, cap=8)` @0x10021a390，
    ///      `strh wzr,[buf+0x20]` + `strb hi,[buf+0x22]` + `strb lo,[buf+0x23]`）；
    ///    - `compatibilityHints` 存在时：`id 2 = Data([channel])`（@0x10009f3ec–0x10009f43c，1 字节）、
    ///      `id 4 = Data([securityType])`（@0x10009f534–0x10009f5c4，1 字节）；不存在时 `id 4` 改为
    ///      `receiverPublicKey` 原始字节（@0x10009f900–0x10009f90c，可为空则省略）；
    ///    - `id 3 = text(deviceIdentifier, ≤ 0x2d)`（@0x10009f480，`maximum: w3 = 0x2d`，45 字节上限）；
    ///    - `id 5 = Data("509.11".utf8)`（@0x10009f910–0x10009f940，6 字节常量，无 NUL）；
    ///    - `includesWiredAddress == true` 时：把嵌套的 `IAP2ControlMessage(identifier: 0, parameters: […])`
    ///      编码后 `dropFirst(6)`（去掉 `40 40 len len id id` 消息头，@0x10009f9c0–0x10009fd10）作为
    ///      `Parameter(id: 1, value: 切片)` 追加（@0x10009fbd0）。
    /// 3. 顶层消息：`IAP2ControlMessage(identifier: 0x4301, parameters: …)`（`mov w0,#0x4301` @0x10009f960）。
    static func request(address: String,
                        port: UInt16,
                        deviceIdentifier: String,
                        wireless: WiFiNetworkCredentials?,
                        compatibilityHints: WirelessCompatibilityHints?,
                        receiverPublicKey: Data?,
                        includesWiredAddress: Bool) throws -> IAP2ControlMessage {
        let normalizedAddress = try normalizedEndpointAddress(address)
        var parameters: [IAP2ControlParameter] = []

        if let wireless {
            let networkName = wireless.networkName
            guard !networkName.isEmpty else { throw Failure.invalidEndpoint }
            parameters.append(try text(0, networkName, maximum: 0x20))
            if let passphrase = wireless.passphrase, !passphrase.isEmpty {
                parameters.append(try text(1, passphrase, maximum: 0x80))
            }
        } else {
            parameters.append(IAP2ControlParameter(identifier: 2, value: portPayload(port)))
        }

        if let compatibilityHints {
            parameters.append(IAP2ControlParameter(identifier: 2, value: Data([compatibilityHints.channel])))
            parameters.append(try text(3, deviceIdentifier, maximum: 0x2d))
            parameters.append(IAP2ControlParameter(identifier: 4, value: Data([compatibilityHints.securityType])))
        } else {
            parameters.append(try text(3, deviceIdentifier, maximum: 0x2d))
            if let receiverPublicKey {
                parameters.append(IAP2ControlParameter(identifier: 4, value: receiverPublicKey))
            }
        }

        parameters.append(IAP2ControlParameter(identifier: 5, value: Data(protocolVersionText.utf8)))

        if includesWiredAddress {
            let wiredParameters: [IAP2ControlParameter] = [
                try text(0, normalizedAddress, maximum: 0x20),
                IAP2ControlParameter(identifier: 2, value: portPayload(port)),
            ]
            let encoded = try IAP2ControlMessage(identifier: 0, parameters: wiredParameters).encoded()
            parameters.append(IAP2ControlParameter(identifier: 1, value: Data(encoded.dropFirst(6))))
        }

        return IAP2ControlMessage(identifier: requestIdentifier, parameters: parameters)
    }

    // MARK: - 0x4301 辅助

    /// 端口值的 4 字节大端表示：`[0x00, 0x00, portHi, portLo]`（@0x10009f070–0x10009f094）。
    static func portPayload(_ port: UInt16) -> Data {
        Data([0x00, 0x00, UInt8(port >> 8), UInt8(port & 0xFF)])
    }

    /// 地址归一化与校验（@0x10009df28–0x10009e620）。
    ///
    /// - 截断 `%` 及其后缀：`split(separator: "%", maxSplits: 1, omittingEmptySubsequences: true)`；
    /// - IPv6：合法且不是 `::1` / `::`（闭包 @0x10009fd7c 用 `rawValue` 比对）→ 原样返回 host 部分；
    /// - IPv4：`IPv4Address.rawValue`（4 字节）→ 逐字节十进制 `joined(separator: ".")`，
    ///   且结果不得为 `"0.0.0.0"`（@0x10009e278–0x10009e2a4 字符串常量比对）；
    /// - 其它：`invalidEndpoint`。
    static func normalizedEndpointAddress(_ address: String) throws -> String {
        let host = address
            .split(separator: "%", maxSplits: 1, omittingEmptySubsequences: true)
            .first
            .map(String.init) ?? ""
        guard !host.isEmpty else { throw Failure.invalidEndpoint }

        if let ipv6 = IPv6Address(host) {
            let raw = ipv6.rawValue
            if let loopback = IPv6Address("::1")?.rawValue, raw == loopback {
                throw Failure.invalidEndpoint
            }
            if let unspecified = IPv6Address("::")?.rawValue, raw == unspecified {
                throw Failure.invalidEndpoint
            }
            return host
        }

        if let ipv4 = IPv4Address(host) {
            let canonical = ipv4.rawValue.map { String($0) }.joined(separator: ".")
            guard canonical != "0.0.0.0" else { throw Failure.invalidEndpoint }
            return canonical
        }

        throw Failure.invalidEndpoint
    }

    /// 局部 `text(_:_:maximum:) -> Parameter`（@0x1000a0600）。
    ///
    /// 校验：
    /// - UTF-8 字节数 ≤ `maximum`（`cmp x3,x8; b.lt → invalidEndpoint` @0x1000a064c）；
    /// - 不含 NUL 字节（`contains(where: $0 == 0)`，谓词 @0x1000a19b8，@0x1000a0680）；
    /// - 失败抛 `Failure.invalidEndpoint`（tag 0）。
    ///
    /// 返回值：`Data(UTF-8 字节 + [0x00])`（`Data(String.utf8)` @0x1000a06cc，
    /// 追加静态 `[0x00]` 数组 @0x10029fe00，@0x1000a08e4 `append(contentsOf:)`）。
    private static func text(_ identifier: UInt16, _ value: String, maximum: Int) throws -> IAP2ControlParameter {
        let bytes = Array(value.utf8)
        guard bytes.count <= maximum, !bytes.contains(0x00) else {
            throw Failure.invalidEndpoint
        }
        return IAP2ControlParameter(identifier: identifier, value: Data(bytes + [0x00]))
    }
}
