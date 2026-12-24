import Foundation

/// iAP2 Wi‑Fi 凭证交换状态机。
///
/// 证据：
/// - `request(authenticated:identified:)` @0x1000adba0：`tbz w0,#0` / `tbz w1,#0` / `ldrb w8,[x20]; cbz w8`
///   → 前置「已认证 且 已识别 且 state == idle」否则 `prerequisitesMissing`；置 `state = awaitingResponse`，
///   返回 `IAP2ControlMessage(identifier: 0x5700, parameters: [])`。
/// - `receive(_:)` @0x1000adc1c：入口 `ldrb w8,[x20]; cmp w8,#1` 且 `mov w8,#0x5701; cmp w8,w0,uxth`，
///   不满足抛 `unexpectedMessage`（**不**改 state）。
///   随后按 `parameters` 建 `fields: [FieldShape{identifier, length}]`，对参数 ID 去重比对（数量不等 →
///   `malformedResponse`）；`param 0` 必须恰好 1 字节；`parse(2, max: 0x20)` 取 SSID、`parse(3, max: 0x80)`
///   取 passphrase；状态码 `0` 可用 / `1` declined / `2` unavailable / 其它 unknownStatus；
///   启动失败前先置 `state = invalidResponse(7)` 再 throw。
/// - `parse(string:identifier:maximum:)` @0x1000af280：找第一条匹配参数；`len ≤ maximum`；
///   **最后 1 字节必须为 `0x00`**；`dropLast(1)` 后不得含 `0x00`；UTF-8 解码失败也抛 `malformedResponse`。
/// - `requireAvailable()` @0x1000ae0e8：`state == available` 才通过；`state ∈ 3…6` 时抛出的 Failure
///   tag 等于该 state（declined / unavailable / unknownStatus / timedOut），其余抛 `unexpectedMessage`。
/// - `takeNetworkCredentials()` @0x1000ae150：仅 `available` 可取；取走后用
///   `movi v0.16b,#0; stp q0,q0,[x20,#0x10]` 擦除内存中的名称与密码。
/// - `finish()` @0x1000ae194：`awaitingResponse` → `timedOut(6)` 并清空明文字段。
/// - `summary` @0x1000adb3c：打包 `state | statusCode<<8 | … | hasNetworkName<<24 | hasPassphrase<<32` + `fields`。
///
/// 证据未逐字节确认的部分：`Error.tag` 到枚举名的对应（由 `errorDescription` @0x1000ada6c 的文案表反推）。
struct IAP2WiFiInformationExchange {
    enum State: String, CaseIterable, Equatable {
        case idle
        case awaitingResponse
        case available
        case declined
        case unavailable
        case unknownStatus
        case timedOut
        case invalidResponse
    }

    enum Failure: Error, LocalizedError, Equatable {
        case prerequisitesMissing
        case unexpectedMessage
        case malformedResponse
        case sharingDeclined
        case networkUnavailable
        case unknownStatus
        case responseTimedOut

        var errorDescription: String? {
            switch self {
            case .prerequisitesMissing:
                return "网络共享前的认证或识别尚未完成。"
            case .unexpectedMessage:
                return "收到与当前网络共享阶段不符的回复。"
            case .malformedResponse:
                return "系统网络共享回复格式无效。"
            case .sharingDeclined:
                return "未允许共享网络，连接已结束。可重试并确认共享，或先手动配置当前Wi-Fi。"
            case .networkUnavailable:
                return "系统未提供当前Wi-Fi信息，连接已结束。请确认已加入Wi-Fi，或手动配置当前网络后重试。"
            case .unknownStatus:
                return "系统返回无法识别的网络共享结果，连接已结束。请重试或手动配置当前Wi-Fi。"
            case .responseTimedOut:
                return "等待系统共享网络超时，连接已结束。请重试并确认共享，或手动配置当前Wi-Fi。"
            }
        }
    }

    struct FieldShape: Equatable, Codable {
        var identifier: UInt16
        var length: Int
    }

    struct Summary: Equatable {
        var state: State
        var statusCode: UInt8
        var hasNetworkName: Bool
        var hasPassphrase: Bool
        var fields: [FieldShape]
    }

    static let requestIdentifier: UInt16 = 0x5700
    static let responseIdentifier: UInt16 = 0x5701
    static let statusParameter: UInt16 = 0
    static let networkNameParameter: UInt16 = 2
    static let passphraseParameter: UInt16 = 3
    /// `parse(id: 2, max: 0x20)` —— 含结尾 NUL 的 32 字节上限。
    static let maximumNetworkNameBytes = 32
    /// `parse(id: 3, max: 0x80)` —— 含结尾 NUL 的 128 字节上限。
    static let maximumPassphraseBytes = 128

    private(set) var state: State = .idle
    private(set) var statusCode: UInt8 = 0
    private(set) var fields: [FieldShape] = []
    private(set) var hasNetworkName = false
    private(set) var hasPassphrase = false
    /// 明文按字节保存，便于 `takeNetworkCredentials()` 后原地擦除。
    private var nameBytes: [UInt8] = []
    private var passphraseBytes: [UInt8] = []

    /// 明文视图（只读；不提供写接口）。
    var networkName: String? {
        nameBytes.isEmpty ? nil : String(bytes: nameBytes, encoding: .utf8)
    }

    var passphrase: String? {
        passphraseBytes.isEmpty ? nil : String(bytes: passphraseBytes, encoding: .utf8)
    }

    var summary: Summary {
        Summary(state: state,
                statusCode: statusCode,
                hasNetworkName: hasNetworkName,
                hasPassphrase: hasPassphrase,
                fields: fields)
    }

    // MARK: - 请求

    /// 发出 `0x5700`（要求已认证、已识别、且处于 idle）。
    mutating func request(authenticated: Bool, identified: Bool) throws -> IAP2ControlMessage {
        guard authenticated, identified, state == .idle else {
            throw Failure.prerequisitesMissing
        }
        state = .awaitingResponse
        return IAP2ControlMessage(identifier: Self.requestIdentifier, parameters: [])
    }

    // MARK: - 响应

    /// 处理 `0x5701` 响应（也可用于处理其它控制消息：会抛 `unexpectedMessage` 且不改 state）。
    mutating func receive(_ message: IAP2ControlMessage) throws {
        guard state == .awaitingResponse, message.identifier == Self.responseIdentifier else {
            throw Failure.unexpectedMessage
        }
        do {
            fields = message.parameters.map { FieldShape(identifier: $0.identifier, length: $0.value.count) }
            // 参数 ID 必须互不重复（原版：去重后数量 ≠ 原始数量 → malformedResponse）。
            guard Set(fields.map { $0.identifier }).count == fields.count else {
                throw Failure.malformedResponse
            }
            // param 0 必须存在且恰好 1 字节。
            guard let statusField = fields.first(where: { $0.identifier == Self.statusParameter }),
                  statusField.length == 1,
                  let statusParameter = message.parameters.first(where: { $0.identifier == Self.statusParameter }) else {
                throw Failure.malformedResponse
            }
            // 原版在读取状态码之前就先解析 2 / 3 号参数（缺省为 nil，不抛错；存在但不合法才抛错）。
            let networkName = try parseString(message, identifier: Self.networkNameParameter, maximum: Self.maximumNetworkNameBytes)
            let passphrase = try parseString(message, identifier: Self.passphraseParameter, maximum: Self.maximumPassphraseBytes)

            let statusByte = [UInt8](statusParameter.value)[0]
            statusCode = statusByte
            switch statusByte {
            case 0:
                break
            case 1:
                state = .declined
                return
            case 2:
                state = .unavailable
                return
            default:
                state = .unknownStatus
                return
            }

            guard let networkName = networkName, !networkName.isEmpty else {
                throw Failure.malformedResponse
            }
            nameBytes = Array(networkName.utf8)
            passphraseBytes = passphrase.map { Array($0.utf8) } ?? []
            hasNetworkName = true
            hasPassphrase = !passphraseBytes.isEmpty
            state = .available
        } catch let failure as Failure {
            if failure == .malformedResponse {
                state = .invalidResponse
            }
            throw failure
        }
    }

    /// `parse(string:identifier:maximum:)` @0x1000af280。
    private func parseString(_ message: IAP2ControlMessage, identifier: UInt16, maximum: Int) throws -> String? {
        guard let parameter = message.parameters.first(where: { $0.identifier == identifier }) else {
            return nil
        }
        let bytes = [UInt8](parameter.value)
        guard bytes.count <= maximum else { throw Failure.malformedResponse }
        guard let last = bytes.last, last == 0x00 else { throw Failure.malformedResponse }
        let body = Array(bytes.dropLast())
        guard !body.contains(0x00) else { throw Failure.malformedResponse }
        guard let text = String(bytes: body, encoding: .utf8) else { throw Failure.malformedResponse }
        return text
    }

    // MARK: - 结果

    /// `requireAvailable()` @0x1000ae0e8。
    func requireAvailable() throws {
        switch state {
        case .available:
            return
        case .declined:
            throw Failure.sharingDeclined
        case .unavailable:
            throw Failure.networkUnavailable
        case .unknownStatus:
            throw Failure.unknownStatus
        case .timedOut:
            throw Failure.responseTimedOut
        default:
            throw Failure.unexpectedMessage
        }
    }

    /// `takeNetworkCredentials()` @0x1000ae150：仅在 available 时返回，并擦除内存明文。
    mutating func takeNetworkCredentials() -> WiFiNetworkCredentials? {
        guard state == .available, !nameBytes.isEmpty,
              let name = String(bytes: nameBytes, encoding: .utf8) else { return nil }
        let pass: String? = passphraseBytes.isEmpty ? nil : String(bytes: passphraseBytes, encoding: .utf8)
        wipePlaintext()
        return WiFiNetworkCredentials(name: name, passphrase: pass)
    }

    /// `finish()` @0x1000ae194：等待中视为超时，并清空明文字段。
    mutating func finish() {
        if state == .awaitingResponse {
            state = .timedOut
        }
        wipePlaintext()
    }

    private mutating func wipePlaintext() {
        for index in nameBytes.indices { nameBytes[index] = 0 }
        for index in passphraseBytes.indices { passphraseBytes[index] = 0 }
        nameBytes.removeAll(keepingCapacity: false)
        passphraseBytes.removeAll(keepingCapacity: false)
    }
}
