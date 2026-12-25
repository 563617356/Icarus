import Foundation

/// `NowPlayingSubscription.request()` @0x1000b0e1c（`0x5000` 订阅）。
///
/// 反汇编还原（纯二进制）：
/// - 两个分组参数，外层 `IAP2ControlParameter.identifier` 分别为 **0 / 1**；
/// - 每个分组的属性 ID 列表来自静态 `[UInt16]` 对象：
///   - 组 0 @0x1002a0538：count = 5，元素 `[0, 1, 4, 6, 12]`
///   - 组 1 @0x1002a0570：count = 4，元素 `[0, 2, 7, 16]`
/// - `group(_ id: UInt16, attributes: [UInt16])` @0x1000b0f0c：把每个属性 ID 包成
///   `IAP2ControlParameter(identifier: attr, value: Data())`（空值），再组成
///   `IAP2ControlMessage(identifier: id, parameters: [...])`，调用 `encoded()` 后
///   **`dropFirst(6)` 去掉 6 字节消息头**，剩余 TLV 串即该分组参数的值；
/// - 最终消息：`IAP2ControlMessage(identifier: 0x5000, parameters: [group0, group1])`。
///
/// 因此线上字节（TLV）等价于：
///
///     40 40 <totalLength BE16> 50 00
///       参数 0：00 18（len=24） 00 00  值 = 5 × (00 04 <attr BE16>)
///       参数 1：00 14（len=20） 00 01  值 = 4 × (00 04 <attr BE16>)
enum NowPlayingSubscription {
    static let messageIdentifier: UInt16 = 0x5000
    static let groupAttributes: [[UInt16]] = [
        [0, 1, 4, 6, 12],
        [0, 2, 7, 16],
    ]

    static func request() throws -> IAP2ControlMessage {
        var parameters: [IAP2ControlParameter] = []
        for (groupIndex, attributes) in groupAttributes.enumerated() {
            let groupID = UInt16(groupIndex)
            let nested = IAP2ControlMessage(
                identifier: groupID,
                parameters: attributes.map { IAP2ControlParameter(identifier: $0, value: Data()) }
            )
            let encoded = try nested.encoded()
            // 原版：encoded().dropFirst(6) —— 去掉 40 40 totalLength identifier 的 6 字节头。
            let value = Data(encoded.dropFirst(6))
            parameters.append(IAP2ControlParameter(identifier: groupID, value: value))
        }
        return IAP2ControlMessage(identifier: messageIdentifier, parameters: parameters)
    }
}
