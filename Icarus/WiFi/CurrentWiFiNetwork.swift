import Foundation
#if canImport(SystemConfiguration.CaptiveNetwork)
import SystemConfiguration.CaptiveNetwork
#elseif canImport(SystemConfiguration)
import SystemConfiguration
#endif

/// 本机当前 Wi‑Fi 名称。
///
/// 证据（`iCarry` 反向地址）：`CurrentWiFiNetwork.name()` @0x1001d8648
///
/// ```
/// 0x1001d865c: mov  w0, #0x6e65          ; 小字符串 "en0"
/// 0x1001d8660: movk w0, #0x30, lsl #16
/// 0x1001d8668: bl   String._bridgeToObjectiveC()
/// 0x1001d8670: bl   _CNCopyCurrentNetworkInfo
/// 0x1001d8698: bl   _swift_dynamicCastObjCClass   ; 判决 NSDictionary
/// 0x1001d86e0: bl   _swift_dynamicCast            ; Any -> String
/// 0x1001d8760: 长度 != 0 才返回，否则 nil
/// ```
///
/// 还原后的 Swift 语义：
///
/// ```swift
/// guard let info = CNCopyCurrentNetworkInfo("en0") as? [String: Any],
///       let ssid = info[kCNNetworkInfoKeySSID as String] as? String,
///       !ssid.isEmpty else { return nil }
/// return ssid
/// ```
///
/// 注意（静态推断）：iOS 13 起 `CNCopyCurrentNetworkInfo` 通常要求调用方声明
/// Access Wi‑Fi Information 能力（entitlement `com.apple.developer.networking.wifi-info`）
/// 并具备定位授权；原版 IPA 的 entitlements 中**没有**该项，因此真机上很可能返回 `nil`。
/// 该接口只能给出 SSID，**永远拿不到密码**——密码只能来自对端 iPhone 的 iAP2
/// `0x5701` 响应（见 `IAP2WiFiInformationExchange`）或用户手动录入。
enum CurrentWiFiNetwork {
    /// 硬编码接口名 **`en0`**（未遍历 `CNCopySupportedInterfaces()`），键为 `kCNNetworkInfoKeySSID`。
    static func name() -> String? {
#if canImport(SystemConfiguration.CaptiveNetwork)
        guard let info = CNCopyCurrentNetworkInfo("en0" as CFString) as? [String: Any] else {
            return nil
        }
        guard let ssid = info[kCNNetworkInfoKeySSID as String] as? String, !ssid.isEmpty else {
            return nil
        }
        return ssid
#else
        // 当前 SDK 未导出 CaptiveNetwork 子模块时无法读取 SSID（按 nil 处理，交由手动录入降级）。
        return nil
#endif
    }
}
