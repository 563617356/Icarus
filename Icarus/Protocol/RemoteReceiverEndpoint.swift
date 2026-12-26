import Foundation

/// 对端控制通道描述（`PeerControlDescriptor{port: UInt16, fingerprint: String}`）。
///
/// 反汇编/元数据依据：
/// - 反射字段顺序 `port, fingerprint`（`swift_meta.txt`）；
/// - `init(port:fingerprint:)` @0x1000860f8，`advertised(in:)` @0x100085c78；
/// - 字段 `fingerprint` 为 Base64 编码的证书/公钥指纹，随 `_icarplay._tcp` 的 TXT 记录
///   （`dev.icarplay.peer-control` / `peer-tls-verify`）一起广播；`port` 为对端控制监听端口。
struct PeerControlDescriptor: Equatable {
    var port: UInt16
    var fingerprint: String

    init(port: UInt16 = 0, fingerprint: String = "") {
        self.port = port
        self.fingerprint = fingerprint
    }
}

/// 远端接收端（`RemoteReceiverEndpoint`，5 字段：`name, address, port, deviceIdentifier, controlDescriptor`）。
///
/// 反汇编依据：
/// - `init(name:address:port:deviceIdentifier:controlDescriptor:)` @0x10013c944（0x50 字节布局：
///   name String @0x00、address String @0x10、port UInt16 @0x20、deviceIdentifier String @0x28、
///   controlDescriptor Optional<PeerControlDescriptor> @0x38）；
/// - `init(name:host:port:deviceIdentifier:controlDescriptor:)` @0x10013c650：把 `Network.NWEndpoint.Host`
///   解析成 IPv4 字面量（`rawValue` 按字节转十进制并以 `.` 连接）后转调上面的 String 构造；
/// - 构造时 `deviceIdentifier` 取端点地址小写形式（`lowercased()` @0x10013cee0）；
/// - `IAP2IdentificationProfile.targeting(_:)` 只读取本结构的首字段 `name`（`ldr q0,[x0]` @0x1000a7480）。
struct RemoteReceiverEndpoint: Equatable {
    var name: String
    var address: String
    var port: UInt16
    var deviceIdentifier: String
    var controlDescriptor: PeerControlDescriptor?

    init(name: String = "",
         address: String = "",
         port: UInt16 = 0,
         deviceIdentifier: String = "",
         controlDescriptor: PeerControlDescriptor? = nil) {
        self.name = name
        self.address = address
        self.port = port
        self.deviceIdentifier = deviceIdentifier
        self.controlDescriptor = controlDescriptor
    }
}
