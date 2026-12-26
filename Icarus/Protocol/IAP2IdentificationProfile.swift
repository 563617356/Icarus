import Foundation

/// 识别状态机（`IAP2Identification` @0x1000a9f04）。
///
/// 反射元数据：
/// - `IAP2Identification fields(2): state, rejectedFields`
/// - `IAP2Identification.State fields(4): awaitingRequest, awaitingResult, accepted, rejected`
///   （`RawRepresentable` 字符串 rawValue，raw 值经 `0x1000a9d50` 拼装确认：`"awaitingRequest"` /
///   `"awaitingResult"` / `"accepted"` / `"rejected"`，`String`+`Codable`）
/// - `IAP2Identification.Failure fields(4): unauthenticated, unexpectedMessage, malformedResult, invalidProfile`
struct IAP2Identification {
    enum State: String, Codable, Equatable, Hashable {
        case awaitingRequest
        case awaitingResult
        case accepted
        case rejected
    }

    /// `Failure` tag 0…3 与字段顺序一致（`unauthenticated`, `unexpectedMessage`, `malformedResult`, `invalidProfile`）。
    /// 文案逐字节来自 `errorDescription` @0x1000a9e90 的 4 个字符串常量。
    enum Failure: Error, LocalizedError, Equatable, Hashable {
        case unauthenticated
        case unexpectedMessage
        case malformedResult
        case invalidProfile

        var errorDescription: String? {
            switch self {
            case .unauthenticated:
                return "配件身份认证尚未通过，不能提交识别信息。"
            case .unexpectedMessage:
                return "配件识别消息顺序不符合当前会话状态。"
            case .malformedResult:
                return "系统识别结果的参数格式无效。"
            case .invalidProfile:
                return "本地配件识别字段无效。"
            }
        }
    }

    static let requestIdentifier: UInt16 = 0x1D00
    static let reportIdentifier: UInt16 = 0x1D01
    static let acceptedIdentifier: UInt16 = 0x1D02
    static let rejectedIdentifier: UInt16 = 0x1D03

    var state: State
    var rejectedFields: [UInt16]

    /// `IAP2Identification.init()` @0x1000aa200：`state = 0`（awaitingRequest）、`rejectedFields = []`（空数组单例）。
    init() {
        state = .awaitingRequest
        rejectedFields = []
    }

    /// `IAP2Identification.receive(_:authenticated:profile:) throws -> IAP2ControlMessage?` @0x1000a9f04（764 字节）。
    ///
    /// 逐指令：
    /// 1. `tbz w2,#0 → Failure.unauthenticated`（tag 0）：认证未通过时**无条件**先抛，不看消息 ID；
    /// 2. 取 `identifier = w0 & 0xFFFF`，`parameters` 数组指针在 `x1`（`[x1,#0x10]` = 数组 count）；
    /// 3. `0x1D00`（识别请求）：
    ///    - `[x20] == 0`（state 必须 awaitingRequest），否则 `unexpectedMessage`（tag 1）；
    ///    - `parameters.count == 0`，否则 `unexpectedMessage`；
    ///    - 调 `profile.message()` 构造 `0x1D01` 上报；抛出时原样透传（`cbnz x21 → ret`）；
    ///    - 成功：`state = awaitingResult(1)`，返回该 `0x1D01` 消息（x0 = identifier `0x1D01`、x1 = 参数数组）；
    /// 4. `0x1D02`（接受）：
    ///    - state 必须 `awaitingResult(1)`，否则 `unexpectedMessage`；
    ///    - `parameters.count == 0`，否则 `malformedResult`（tag 2）；
    ///    - `state = accepted(2)`，返回 `nil`（x0 = x1 = 0）；
    /// 5. `0x1D03`（拒绝）：
    ///    - state 必须 `awaitingResult(1)`，否则 `unexpectedMessage`；
    ///    - 逐个校验参数 `value` 的 `Data` 计数为 0（Data 表示三分支：inline 计数字节 bits48–55 == 0；
    ///      inline 两半之差为 0；large 的 `[storage+0x10] == [storage+0x18]`），否则 `malformedResult`；
    ///    - 收集参数 `identifier` 列表并做去重校验（`Set(ids).count == ids.count`，否则 `malformedResult`）；
    ///    - `rejectedFields = ids`，`state = rejected(3)`，返回 `nil`；
    /// 6. 其它任何 identifier（含 0x1D01 自身）→ `unexpectedMessage`。
    mutating func receive(_ message: IAP2ControlMessage,
                          authenticated: Bool,
                          profile: IAP2IdentificationProfile) throws -> IAP2ControlMessage? {
        guard authenticated else { throw Failure.unauthenticated }

        switch message.identifier {
        case Self.requestIdentifier:
            guard state == .awaitingRequest, message.parameters.isEmpty else {
                throw Failure.unexpectedMessage
            }
            let report = try profile.message()
            state = .awaitingResult
            return report

        case Self.acceptedIdentifier:
            guard state == .awaitingResult else { throw Failure.unexpectedMessage }
            guard message.parameters.isEmpty else { throw Failure.malformedResult }
            state = .accepted
            return nil

        case Self.rejectedIdentifier:
            guard state == .awaitingResult else { throw Failure.unexpectedMessage }
            guard message.parameters.allSatisfy({ $0.value.isEmpty }) else {
                throw Failure.malformedResult
            }
            let identifiers = message.parameters.map { $0.identifier }
            guard Set(identifiers).count == identifiers.count else {
                throw Failure.malformedResult
            }
            rejectedFields = identifiers
            state = .rejected
            return nil

        default:
            throw Failure.unexpectedMessage
        }
    }
}

/// 识别上报 `0x1D01` 的配置（`IAP2IdentificationProfile`，反射元数据 6 字段：
/// `serialNumber, accessoryName, requestsNowPlayingUpdates, requestsWiFiInformation, probesCarPlayStartup, bluetoothIdentifier`）。
///
/// 全部取值来自 `IAP2IdentificationProfile.message()` @0x1000a7538 的逐指令还原。
struct IAP2IdentificationProfile: Equatable {
    var serialNumber: String
    var accessoryName: String
    var requestsNowPlayingUpdates: Bool
    var requestsWiFiInformation: Bool
    var probesCarPlayStartup: Bool
    var bluetoothIdentifier: String

    /// `VehicleText.defaultName` 全局变量 @0x10021d448：small-string `"iCarry"`（count 6）。
    static let defaultAccessoryName = "iCarry"

    init(serialNumber: String = "",
         accessoryName: String = IAP2IdentificationProfile.defaultAccessoryName,
         requestsNowPlayingUpdates: Bool = false,
         requestsWiFiInformation: Bool = false,
         probesCarPlayStartup: Bool = false,
         bluetoothIdentifier: String = "") {
        self.serialNumber = serialNumber
        self.accessoryName = accessoryName
        self.requestsNowPlayingUpdates = requestsNowPlayingUpdates
        self.requestsWiFiInformation = requestsWiFiInformation
        self.probesCarPlayStartup = probesCarPlayStartup
        self.bluetoothIdentifier = bluetoothIdentifier
    }

    // MARK: 固定文本常量（__cstring / 内联 small-string，地址为字面量文本地址）

    /// `"iCarry-Prototype"` @0x1002074c0（16 字节）
    static let modelName = "iCarry-Prototype"
    /// `"iCarry Development"` @0x1002074e0（18 字节）
    static let configurationName = "iCarry Development"
    /// `"0.1.0"`（`mov w1,#0x2e30; movk #0x2e31,lsl16; movk #0x30,lsl32` + `x2=0xE5…`）
    static let firmwareVersion = "0.1.0"
    /// `"1.0"`（`mov w1,#0x2e31; movk #0x30,lsl16` + `x2=0xE3…`）
    static let hardwareVersion = "1.0"
    /// `"en"`（`mov w1,#0x6e65` + `x2=0xE2…`），参数 0x0C 与 0x0D 各一份
    static let language = "en"
    /// `"iCarry Software Transport"` @0x1002074a0（25 字节）——组 `0x10` 参数 1
    static let softwareTransportName = "iCarry Software Transport"
    /// `"iCarry Bluetooth Transport"` @0x100207520（27 字节）——组 `0x11` 参数 1
    static let bluetoothTransportName = "iCarry Bluetooth Transport"
    /// `"iCarry Wi-Fi Transport"` @0x100207500（22 字节）——组 `0x18` 参数 1
    static let wifiTransportName = "iCarry Wi-Fi Transport"

    /// `text(_:_:)` 的上限：`cmp x24,#0x80; b.gt → invalidProfile`（@0x1000a977c）。
    static let maximumTextLength = 0x80

    // MARK: 消息构造

    /// `targeting(_ endpoint: RemoteReceiverEndpoint) -> IAP2IdentificationProfile` @0x1000a7440。
    ///
    /// 逐指令还原（63 条指令，返回 0x38 字节结构）：
    /// - 参数 `x0` 指向 `RemoteReceiverEndpoint`，只读取其前 16 字节 = `name`（`ldr q0,[x0]` @0x1000a7480）；
    /// - 把 `self` 的 6 个字段按值复制（`ldp q1,q0,[x20]` 取 serialNumber/accessoryName、
    ///   `ldr x8,[x20,#0x20]` 取 3 个 Bool、`ldur q0,[x20,#0x28]` 取 bluetoothIdentifier，
    ///   经 `IAP2IdentificationProfile.WOc` @0x100024ab4 做值见证拷贝）；
    /// - 唯一改动：**把偏移 0x10 的 `accessoryName` 替换成 `endpoint.name`**
    ///   （`ldr q0,[sp,#0x70]; str q0,[sp,#0x50]` → `stp q0,q1,[x22,#0x10]` → `stp q0,q1,[x19]`）；
    /// - 其余字段（`serialNumber` @0x00、三个 Bool @0x20–0x22、`bluetoothIdentifier` @0x28）保持原值
    ///   （`ldp q0,q1,[x22,#0x10]; stp q0,q1,[x19]`、`ldr q0,[x22,#0x30]; str q0,[x19,#0x20]`、
    ///   `ldr x8,[sp,#0xd0]; str x8,[x19,#0x30]`）。
    ///
    /// 调用点：`EndpointSession.start` @0x100110fc4（0x38 字节结果存入会话的 profile 槽位）。
    /// 语义：给某个对端生成一份「以对端名称作为展示名（accessoryName）」的识别档案副本，供定向识别/调试。
    func targeting(_ endpoint: RemoteReceiverEndpoint) -> IAP2IdentificationProfile {
        var targeted = self
        targeted.accessoryName = endpoint.name
        return targeted
    }

    /// `IAP2IdentificationProfile.message() -> IAP2ControlMessage` @0x1000a7538（抛出 `Failure.invalidProfile`）。
    ///
    /// 顶层 `IAP2ControlMessage(identifier: 0x1D01, parameters:)`，参数按构建顺序：
    ///
    /// | # | id | 值 |
    /// |---|---|---|
    /// | 0 | `0x00` | 文本 `accessoryName` |
    /// | 1 | `0x01` | 文本 `"iCarry-Prototype"` |
    /// | 2 | `0x02` | 文本 `"iCarry Development"` |
    /// | 3 | `0x03` | 文本 `serialNumber` |
    /// | 4 | `0x04` | 文本 `"0.1.0"` |
    /// | 5 | `0x05` | 文本 `"1.0"` |
    /// | 6 | `0x06` | 字节串 `AA01 AA03` +（nowPlaying→`5000 5002`）（wifi→`5700`）（carplay→`4301`） |
    /// | 7 | `0x07` | 字节串 `AA00 AA02 AA04 AA05` +（nowPlaying→`5001`）（wifi→`5701`）（carplay→`4300`） |
    /// | 8 | `0x08` | `00` |
    /// | 9 | `0x09` | `00 00` |
    /// | 10 | `0x0C` | 文本 `"en"` |
    /// | 11 | `0x0D` | 文本 `"en"` |
    /// | 12 | `0x10` | 嵌套组（见下） |
    /// | 13* | `0x11` | 仅 `bluetoothIdentifier` 非空：蓝牙地址组（见下） |
    /// | 14* | `0x18` | 仅 `probesCarPlayStartup`：Wi‑Fi 传输组（见下） |
    ///
    /// 三个嵌套组均为 `IAP2ControlMessage(identifier: 0, parameters: …).encoded()` 去掉 6 字节消息头
    /// （`Data.dropFirst(6)` @0x100037708）作为外层 `Data` 值：
    ///
    /// - 组 `0x10`（传输/软件信息）：`0:[00 00]`、`1:"iCarry Software Transport"`、`2:空`；
    ///   `probesCarPlayStartup` 时追加 `3:[01]`、`4:空`（@0x1000a7668 `ldrb w25,[x20,#0x22]; tbz`）。
    /// - 组 `0x11`（蓝牙）：`0:[00 02]`、`1:"iCarry Bluetooth Transport"`、`2:空`、`3:Data(6 字节地址)`。
    /// - 组 `0x18`（Wi‑Fi 传输）：`0:[00 03]`、`1:"iCarry Wi-Fi Transport"`、`2:空`、`4:空`（注意没有 3）。
    func message() throws -> IAP2ControlMessage {
        // 组 0x10
        var softwareTransportParameters: [IAP2ControlParameter] = [
            IAP2ControlParameter(identifier: 0, value: Data([0x00, 0x00])),
            try Self.text(1, Self.softwareTransportName),
            IAP2ControlParameter(identifier: 2, value: Data()),
        ]
        if probesCarPlayStartup {
            softwareTransportParameters.append(IAP2ControlParameter(identifier: 3, value: Data([0x01])))
            softwareTransportParameters.append(IAP2ControlParameter(identifier: 4, value: Data()))
        }
        let softwareTransportGroup = try Self.groupPayload(softwareTransportParameters)

        // 能力/消息 ID 列表（原始字节，参考静态数组 @0x10029ff00 / 0x10029ff30 等）
        var outgoingList: [UInt8] = [0xAA, 0x01, 0xAA, 0x03]
        if requestsNowPlayingUpdates { outgoingList += [0x50, 0x00, 0x50, 0x02] }
        if requestsWiFiInformation { outgoingList += [0x57, 0x00] }
        if probesCarPlayStartup { outgoingList += [0x43, 0x01] }

        var incomingList: [UInt8] = [0xAA, 0x00, 0xAA, 0x02, 0xAA, 0x04, 0xAA, 0x05]
        if requestsNowPlayingUpdates { incomingList += [0x50, 0x01] }
        if requestsWiFiInformation { incomingList += [0x57, 0x01] }
        if probesCarPlayStartup { incomingList += [0x43, 0x00] }

        var parameters: [IAP2ControlParameter] = [
            try Self.text(0, accessoryName),
            try Self.text(1, Self.modelName),
            try Self.text(2, Self.configurationName),
            try Self.text(3, serialNumber),
            try Self.text(4, Self.firmwareVersion),
            try Self.text(5, Self.hardwareVersion),
            IAP2ControlParameter(identifier: 6, value: Data(outgoingList)),
            IAP2ControlParameter(identifier: 7, value: Data(incomingList)),
            IAP2ControlParameter(identifier: 8, value: Data([0x00])),
            IAP2ControlParameter(identifier: 9, value: Data([0x00, 0x00])),
            try Self.text(0x0C, Self.language),
            try Self.text(0x0D, Self.language),
            IAP2ControlParameter(identifier: 0x10, value: softwareTransportGroup),
        ]

        // 组 0x11（蓝牙地址）
        if !bluetoothIdentifier.isEmpty {
            let address = try Self.bluetoothAddressBytes(bluetoothIdentifier)
            let bluetoothGroup = try Self.groupPayload([
                IAP2ControlParameter(identifier: 0, value: Data([0x00, 0x02])),
                try Self.text(1, Self.bluetoothTransportName),
                IAP2ControlParameter(identifier: 2, value: Data()),
                IAP2ControlParameter(identifier: 3, value: Data(address)),
            ])
            parameters.append(IAP2ControlParameter(identifier: 0x11, value: bluetoothGroup))
        }

        // 组 0x18（Wi‑Fi 传输）
        if probesCarPlayStartup {
            let wifiTransportGroup = try Self.groupPayload([
                IAP2ControlParameter(identifier: 0, value: Data([0x00, 0x03])),
                try Self.text(1, Self.wifiTransportName),
                IAP2ControlParameter(identifier: 2, value: Data()),
                IAP2ControlParameter(identifier: 4, value: Data()),
            ])
            parameters.append(IAP2ControlParameter(identifier: 0x18, value: wifiTransportGroup))
        }

        return IAP2ControlMessage(identifier: IAP2Identification.reportIdentifier, parameters: parameters)
    }

    /// 分组参数值 = 嵌套 `IAP2ControlMessage(identifier: 0, parameters:).encoded()` 的 `dropFirst(6)`。
    private static func groupPayload(_ parameters: [IAP2ControlParameter]) throws -> Data {
        let encoded = try IAP2ControlMessage(identifier: 0, parameters: parameters).encoded()
        return Data(encoded.dropFirst(6))
    }

    /// 局部 `text(_ id: UInt16, _ value: String) throws -> Parameter` @0x1000a96f4。
    ///
    /// 校验（失败均抛 `IAP2Identification.Failure.invalidProfile`，tag 3）：
    /// - UTF‑8 字节数非 0（`cbz x24` @0x1000a9734）；
    /// - 不含 NUL 字节（`contains(where: $0 == 0)`，谓词 @0x1000a19b8，捕获字节 0 @0x1000a9744）；
    /// - UTF‑8 字节数 ≤ 0x80（`cmp x24,#0x80; b.gt` @0x1000a977c）。
    ///
    /// 返回值 `value = UTF‑8 字节 + 0x00`（先 `Data(string.utf8)`，再追加静态数组 `[0x00]` @0x1002a0218，
    /// `append(contentsOf:)` @0x1001ff77c；@0x1000a99fc 交给 `Parameter.init`）。
    private static func text(_ identifier: UInt16, _ value: String) throws -> IAP2ControlParameter {
        let bytes = Array(value.utf8)
        guard !bytes.isEmpty, !bytes.contains(0x00), bytes.count <= maximumTextLength else {
            throw IAP2Identification.Failure.invalidProfile
        }
        return IAP2ControlParameter(identifier: identifier, value: Data(bytes + [0x00]))
    }

    /// 蓝牙地址解析（`split(separator: ":", omittingEmptySubsequences: false)` @0x1000a8b30–0x1000a8b6c，
    /// 分隔符 `":"`=0x3A；必须恰 6 段、每段 UTF‑8 长度 2（`distance(from:to:) == 2` x6），
    /// 逐段 `UInt8(_:radix: 16)` @0x10007e7f4；任一不满足 → `invalidProfile`）。
    static func bluetoothAddressBytes(_ identifier: String) throws -> [UInt8] {
        let components = identifier.split(separator: ":", omittingEmptySubsequences: false)
        guard components.count == 6 else {
            throw IAP2Identification.Failure.invalidProfile
        }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(6)
        for component in components {
            guard component.utf8.count == 2, let byte = UInt8(component, radix: 16) else {
                throw IAP2Identification.Failure.invalidProfile
            }
            bytes.append(byte)
        }
        return bytes
    }
}
