import Foundation

/// iAP2 识别（Identification）状态机相关常量与失败枚举。
///
/// 反射元数据：
/// - `IAP2Identification fields(2): state, rejectedFields`
/// - `IAP2Identification.State fields(4): awaitingRequest, awaitingResult, accepted, rejected`
/// - `IAP2Identification.Failure fields(4): unauthenticated, unexpectedMessage, malformedResult, invalidProfile`
enum IAP2Identification {
    static let requestIdentifier: UInt16 = 0x1D00
    static let reportIdentifier: UInt16 = 0x1D01
    static let acceptedIdentifier: UInt16 = 0x1D02
    static let rejectedIdentifier: UInt16 = 0x1D03

    /// `Failure` tag 0…3 与字段顺序一致（`unauthenticated`, `unexpectedMessage`, `malformedResult`, `invalidProfile`）。
    enum Failure: Error, LocalizedError, Equatable {
        case unauthenticated
        case unexpectedMessage
        case malformedResult
        case invalidProfile

        var errorDescription: String? {
            switch self {
            case .unauthenticated:
                return "识别前必须先完成链路认证"
            case .unexpectedMessage:
                return "识别状态机收到了意外消息"
            case .malformedResult:
                return "0x1D02/0x1D03 结果消息格式错误"
            case .invalidProfile:
                return "识别配置字段非法（文本超长/空/含 NUL，或蓝牙地址不是 6 组 2 位十六进制）"
            }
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
