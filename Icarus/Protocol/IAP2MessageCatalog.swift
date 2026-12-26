import Foundation

/// 已知控制消息目录。ID 值来自反汇编中对消息构造函数的立即数比对
/// （`IAP2Identification.receive` @0x1000a9f04、`IAP2WiFiInformationExchange` @0x1000adba0 /
///  @0x1000adc1c、`NowPlayingSubscription.request` @0x1000b0e1c、`IAP2CarPlayStartup` @0x1000a0998 等）。
struct IAP2MessageInfo: Equatable {
    let identifier: UInt16
    let name: String
    let direction: String
    let note: String
}

enum IAP2MessageCatalog {
    static let all: [IAP2MessageInfo] = [
        IAP2MessageInfo(identifier: 0x1D00, name: "RequestIdentification", direction: "主机 → 配件",
                        note: "请求识别信息；必须 0 参数（totalLength = 6）。仅 state==awaitingRequest 时接受（否则 unexpectedMessage）；成功后回 0x1D01 并转 awaitingResult。"),
        IAP2MessageInfo(identifier: 0x1D01, name: "IdentificationInformation", direction: "配件 → 主机",
                        note: "识别上报。13 个基础参数：0 名称 / 1 型号 / 2 配置名 / 3 序列号 / 4 固件 / 5 硬件 / 6-7 消息 ID 字节列表 / 8-9 固定字节 / 12-13 语言 / 0x10 传输组；可选 0x11 蓝牙组、0x18 Wi‑Fi 传输组。文本值 = UTF‑8 + NUL。"),
        IAP2MessageInfo(identifier: 0x1D02, name: "IdentificationAccepted", direction: "主机 → 配件",
                        note: "识别被接受；必须 0 参数且 state==awaitingResult（否则 unexpectedMessage / malformedResult）；state → accepted。"),
        IAP2MessageInfo(identifier: 0x1D03, name: "IdentificationRejected", direction: "主机 → 配件",
                        note: "识别被拒绝；参数 = 被拒字段：每个 value 必须为空 Data、identifier 不可重复（否则 malformedResult）；state → rejected 并记录 rejectedFields（UInt16 列表）。"),
        IAP2MessageInfo(identifier: 0xAA04, name: "AuthenticationFailed", direction: "双向",
                        note: "认证失败。"),
        IAP2MessageInfo(identifier: 0xAA05, name: "AuthenticationSucceeded", direction: "双向",
                        note: "认证成功。"),
        IAP2MessageInfo(identifier: 0x5000, name: "NowPlayingSubscription", direction: "配件 → 主机",
                        note: "NowPlaying 订阅。两个分组参数 ID 0/1：组 0 属性 [0,1,4,6,12]、组 1 属性 [0,2,7,16]；组值为嵌套 IAP2ControlMessage.encoded() 去掉 6 字节头（NowPlayingSubscription.request）。"),
        IAP2MessageInfo(identifier: 0x5700, name: "WiFiInformationRequest", direction: "配件 → 主机",
                        note: "配件请求设备共享当前 Wi-Fi 信息；无参数。须在已认证、已识别且状态机 idle 时发出。"),
        IAP2MessageInfo(identifier: 0x5701, name: "WiFiInformationResponse", direction: "主机 → 配件",
                        note: "返回 Wi-Fi 凭证。参数 0 = 状态码（1B：0 可用/1 拒绝/2 不可用/其它未知）；参数 2 = SSID（≤ 32B，NUL 结尾）；参数 3 = passphrase（≤ 128B，NUL 结尾）。"),
        IAP2MessageInfo(identifier: 0x4300, name: "CarPlayAvailability", direction: "配件 → 主机",
                        note: "通告 CarPlay 可用性。参数 ID 不可重复；参数 0 = wired、参数 1 = wireless（各 1 字节 0/1，缺失为 nil；>1 → malformedAvailability）。"),
        IAP2MessageInfo(identifier: 0x4301, name: "CarPlayStartupRequest", direction: "主机 → 配件",
                        note: "CarPlay 启动请求。地址先去 %zone 并做 IPv4/IPv6 校验；无线分支 id0=网络名（≤32B）、id1=口令（≤128B）；有线分支 id2=端口 00 00 HI LO；hints 存在时 id2=channel、id4=securityType（各 1B），否则 id4=receiverPublicKey；id3=deviceIdentifier（≤45B）；id5=常量 \"509.11\"；includesWiredAddress 时附加 id1=嵌套消息 encoded().dropFirst(6)。"),
    ]

    static func info(for identifier: UInt16) -> IAP2MessageInfo? {
        all.first { $0.identifier == identifier }
    }

    /// 显示名，例如 `0x1D01 IdentificationInformation`。
    static func label(for identifier: UInt16) -> String {
        let hex = String(format: "0x%04X", identifier)
        if let info = info(for: identifier) {
            return "\(hex) \(info.name)"
        }
        return "\(hex) 未知消息"
    }

    /// 已知参数标签（各消息分支常量见 `IAP2CarPlayStartup` / `IAP2WiFiInformationExchange` / `NowPlayingSubscription`）。
    static func parameterLabel(message: UInt16, parameter: UInt16) -> String? {
        switch message {
        case 0x5701:
            return wifiParameterLabel(parameter: parameter)
        case 0x4300:
            switch parameter {
            case 0: return "wired（1B，0/1）"
            case 1: return "wireless（1B，0/1）"
            default: return nil
            }
        case 0x4301:
            switch parameter {
            case 0: return "网络名/地址（text ≤0x20）"
            case 1: return "口令（text ≤0x80）或嵌套消息 dropFirst(6)"
            case 2: return "端口 00 00 HI LO 或 channel（1B）"
            case 3: return "deviceIdentifier（text ≤0x2d）"
            case 4: return "receiverPublicKey 或 securityType（1B）"
            case 5: return "常量 \"509.11\""
            default: return nil
            }
        case 0x1D01:
            switch parameter {
            case 0: return "accessoryName（文本）"
            case 1: return "型号（\"iCarry-Prototype\"）"
            case 2: return "配置名（\"iCarry Development\"）"
            case 3: return "serialNumber（文本）"
            case 4: return "固件版本（\"0.1.0\"）"
            case 5: return "硬件版本（\"1.0\"）"
            case 6: return "消息 ID 列表 A"
            case 7: return "消息 ID 列表 B"
            case 8: return "固定字节 00"
            case 9: return "固定字节 00 00"
            case 0x0C: return "语言（\"en\"）"
            case 0x0D: return "语言（\"en\"）"
            case 0x10: return "软件传输组（嵌套）"
            case 0x11: return "蓝牙传输组（嵌套）"
            case 0x18: return "Wi‑Fi 传输组（嵌套）"
            default: return nil
            }
        case 0x5000:
            switch parameter {
            case 0: return "分组 0（属性 0/1/4/6/12）"
            case 1: return "分组 1（属性 0/2/7/16）"
            default: return nil
            }
        default:
            return nil
        }
    }

    private static func wifiParameterLabel(parameter: UInt16) -> String? {
        switch parameter {
        case 0: return "状态码"
        case 2: return "SSID（≤ 32B）"
        case 3: return "passphrase（≤ 128B）"
        default: return nil
        }
    }
}
