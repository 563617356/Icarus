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
                        note: "请求识别信息；无参数（totalLength = 6）。"),
        IAP2MessageInfo(identifier: 0x1D01, name: "IdentificationInformation", direction: "配件 → 主机",
                        note: "识别上报；顶层参数 0,2,3,4,6,7,8,9,0x10,0x11,0x18，部分为嵌套分组。"),
        IAP2MessageInfo(identifier: 0x1D02, name: "IdentificationAccepted", direction: "主机 → 配件",
                        note: "识别被接受；无参数。"),
        IAP2MessageInfo(identifier: 0x1D03, name: "IdentificationRejected", direction: "主机 → 配件",
                        note: "识别被拒绝。"),
        IAP2MessageInfo(identifier: 0xAA04, name: "AuthenticationFailed", direction: "双向",
                        note: "认证失败。"),
        IAP2MessageInfo(identifier: 0xAA05, name: "AuthenticationSucceeded", direction: "双向",
                        note: "认证成功。"),
        IAP2MessageInfo(identifier: 0x5000, name: "NowPlayingSubscription", direction: "配件 → 主机",
                        note: "NowPlaying 订阅，两个参数分组（ID 0、1）；本身无参数（totalLength = 6）。"),
        IAP2MessageInfo(identifier: 0x5700, name: "WiFiInformationRequest", direction: "配件 → 主机",
                        note: "配件请求设备共享当前 Wi-Fi 信息；无参数。须在已认证、已识别且状态机 idle 时发出。"),
        IAP2MessageInfo(identifier: 0x5701, name: "WiFiInformationResponse", direction: "主机 → 配件",
                        note: "返回 Wi-Fi 凭证。参数 0 = 状态码（1B：0 可用/1 拒绝/2 不可用/其它未知）；参数 2 = SSID（≤ 32B，NUL 结尾）；参数 3 = passphrase（≤ 128B，NUL 结尾）。"),
        IAP2MessageInfo(identifier: 0x4300, name: "CarPlayAvailability", direction: "配件 → 主机",
                        note: "通告 CarPlay 可用性。"),
        IAP2MessageInfo(identifier: 0x4301, name: "CarPlayStartupRequest", direction: "主机 → 配件",
                        note: "CarPlay 启动请求（携带地址等参数）。"),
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

    /// WiFi 响应已知参数标签（`IAP2WiFiInformationExchange.receive` 分支常量）。
    static func parameterLabel(message: UInt16, parameter: UInt16) -> String? {
        guard message == 0x5701 else { return nil }
        switch parameter {
        case 0: return "状态码"
        case 2: return "SSID（≤ 32B）"
        case 3: return "passphrase（≤ 128B）"
        default: return nil
        }
    }
}
