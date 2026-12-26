import SwiftUI

struct MessageLabView: View {
    @State private var hexInput: String = MessageLabView.sampleHex
    @State private var decoded: IAP2ControlMessage?
    @State private var status: String = "点击「解析」拆分 40 40 控制消息"
    @State private var identificationStatus: String = "识别状态机：0x1D00 请求 → 0x1D01 上报 → 0x1D02 接受 / 0x1D03 拒绝"
    @State private var endpointStatus: String = "targeting：复制识别档案并把 accessoryName 替换为 endpoint.name"
    @State private var isError = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    SectionTitle("控制消息（十六进制）")
                    TextField("40 40 ...", text: $hexInput)
                        .font(.system(.footnote, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                        .padding(10)
                        .background(Color.gray.opacity(0.12))
                        .cornerRadius(8)

                    HStack(spacing: 8) {
                        Button("解析") { run() }
                            .buttonStyle(.borderedProminent)
                        Button("0x1D00") {
                            hexInput = MessageLabView.messageHex(for: 0x1D00, parameters: [])
                            run()
                        }
                        .buttonStyle(.bordered)
                        Button("0x5701 示例") {
                            hexInput = MessageLabView.wifiSampleHex
                            run()
                        }
                        .buttonStyle(.bordered)
                    }

                    HStack(spacing: 8) {
                        Button("0x5000 订阅") {
                            hexInput = MessageLabView.nowPlayingSubscriptionHex
                            run()
                        }
                        .buttonStyle(.bordered)
                        Button("0x4300 可用性") {
                            hexInput = MessageLabView.availabilitySampleHex
                            run()
                        }
                        .buttonStyle(.bordered)
                        Button("0x1D01 识别") {
                            hexInput = MessageLabView.identificationSampleHex
                            run()
                        }
                        .buttonStyle(.bordered)
                    }

                    HStack(spacing: 8) {
                        Button("识别 1D00→1D02") { runIdentificationAccepted() }
                            .buttonStyle(.bordered)
                        Button("识别 1D00→1D03") { runIdentificationRejected() }
                            .buttonStyle(.bordered)
                    }

                    HStack(spacing: 8) {
                        Button("0x4301 启动请求") {
                            hexInput = MessageLabView.startupSampleHex
                            run()
                        }
                        .buttonStyle(.bordered)
                        Button("targeting 演示") { runTargeting() }
                            .buttonStyle(.bordered)
                    }

                    Text(identificationStatus)
                        .font(.footnote)
                        .foregroundColor(.secondary)

                    Text(endpointStatus)
                        .font(.footnote)
                        .foregroundColor(.secondary)

                    Text(status)
                        .font(.footnote)
                        .foregroundColor(isError ? .red : .secondary)

                    if let message = decoded {
                        SectionTitle("解析结果")
                        VStack(alignment: .leading, spacing: 6) {
                            KeyValueRow(key: "identifier", value: IAP2MessageCatalog.label(for: message.identifier))
                            KeyValueRow(key: "参数数量", value: "\(message.parameters.count)")
                            ForEach(Array(message.parameters.enumerated()), id: \.offset) { pair in
                                let parameter = pair.element
                                let name = IAP2MessageCatalog.parameterLabel(message: message.identifier, parameter: parameter.identifier) ?? "参数"
                                KeyValueRow(key: "#\(parameter.identifier) \(name)",
                                            value: parameter.value.isEmpty ? "（空）" : "\(Hex.encode(parameter.value))  \(MessageLabView.ascii(parameter.value))")
                            }
                        }
                        .padding(10)
                        .background(Color.gray.opacity(0.10))
                        .cornerRadius(8)
                    }

                    SectionTitle("消息格式")
                    CodeBlock("""
                    0   2    0x40 0x40 魔数
                    2   2    totalLength BE16 = 6 + Σ(4 + |value|)
                    4   2    identifier BE16
                    6   ...  参数 TLV：
                               tlvLength BE16 = 4 + |value|
                               paramID   BE16
                               value     |value| 字节
                    totalLength == 6 → 无参数消息（0x5000 / 0x1D02）
                    """)

                    SectionTitle("已知消息 ID")
                    ForEach(IAP2MessageCatalog.all, id: \.identifier) { info in
                        VStack(alignment: .leading, spacing: 3) {
                            Text(String(format: "0x%04X", info.identifier) + "  " + info.name)
                                .font(.system(.footnote, design: .monospaced))
                            Text(info.direction + " · " + info.note)
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                        .padding(.vertical, 2)
                    }
                }
                .padding(16)
            }
            .navigationTitle("iAP2 控制消息")
        }
    }

    static var sampleHex: String {
        messageHex(for: 0x1D00, parameters: [])
    }

    static var wifiSampleHex: String {
        let params = [
            IAP2ControlParameter(identifier: 0, value: Data([0x00])),
            IAP2ControlParameter(identifier: 2, value: Data("IcarusLab".utf8)),
            IAP2ControlParameter(identifier: 3, value: Data("demo-passphrase".utf8)),
        ]
        return messageHex(for: 0x5701, parameters: params)
    }

    /// 0x5000 订阅：由 `NowPlayingSubscription.request()` 现算出的真实编码。
    static var nowPlayingSubscriptionHex: String {
        guard let data = try? NowPlayingSubscription.request().encoded() else { return "" }
        return Hex.encodeSpaced(data)
    }

    /// 0x4300 可用性：wired = true（参数 0 = 01）、wireless = false（参数 1 = 00）。
    static var availabilitySampleHex: String {
        let params = [
            IAP2ControlParameter(identifier: 0, value: Data([0x01])),
            IAP2ControlParameter(identifier: 1, value: Data([0x00])),
        ]
        return messageHex(for: 0x4300, parameters: params)
    }

    /// 0x1D01 识别上报：由 `IAP2IdentificationProfile.message()` 现算出的真实编码
    /// （3 个布尔全开 + 蓝牙地址，覆盖全部 15 个参数：13 基础 + 0x11 + 0x18）。
    static var identificationSampleHex: String {
        let profile = IAP2IdentificationProfile(
            serialNumber: "IC24-0001",
            accessoryName: "Icarus",
            requestsNowPlayingUpdates: true,
            requestsWiFiInformation: true,
            probesCarPlayStartup: true,
            bluetoothIdentifier: "01:02:03:04:05:06"
        )
        guard let message = try? profile.message(), let data = try? message.encoded() else { return "" }
        return Hex.encodeSpaced(data)
    }

    static func messageHex(for identifier: UInt16, parameters: [IAP2ControlParameter]) -> String {
        let message = IAP2ControlMessage(identifier: identifier, parameters: parameters)
        guard let data = try? message.encoded() else { return "" }
        return Hex.encodeSpaced(data)
    }

    /// 0x4301 启动请求：无线 + compatibilityHints + includesWiredAddress 分支的现算编码。
    static var startupSampleHex: String {
        let credentials = WiFiNetworkCredentials(name: "IcarusCar", passphrase: "icarplay-demo")
        let message = try? IAP2CarPlayStartup.request(
            address: "192.168.5.188",
            port: 7000,
            deviceIdentifier: "AA:BB:CC:DD:EE:FF",
            wireless: credentials,
            compatibilityHints: IAP2CarPlayStartup.WirelessCompatibilityHints(channel: 6, securityType: 4),
            receiverPublicKey: nil,
            includesWiredAddress: true
        )
        guard let message, let data = try? message.encoded() else { return "" }
        return Hex.encodeSpaced(data)
    }

    /// `IAP2IdentificationProfile.targeting(_:)` 演示（@0x1000a7440）。
    private func runTargeting() {
        let endpoint = RemoteReceiverEndpoint(
            name: "客厅 Apple TV",
            address: "192.168.5.20",
            port: 7000,
            deviceIdentifier: "aa:bb:cc:dd:ee:ff",
            controlDescriptor: PeerControlDescriptor(port: 7001, fingerprint: "ZGV2")
        )
        let base = IAP2IdentificationProfile(serialNumber: "IC24-0001", accessoryName: "Icarus")
        let targeted = base.targeting(endpoint)
        let changed = targeted.accessoryName == endpoint.name && targeted.serialNumber == base.serialNumber
        endpointStatus = "targeting：accessoryName \"\(base.accessoryName)\" → \"\(targeted.accessoryName)\"，serialNumber 保留=\(changed)"
    }

    static func ascii(_ data: Data) -> String {
        let bytes = [UInt8](data)
        let printable = bytes.allSatisfy { $0 >= 0x20 && $0 <= 0x7E }
        guard printable, !bytes.isEmpty else { return "" }
        return "\"\(String(decoding: bytes, as: UTF8.self))\""
    }

    private func runIdentificationAccepted() {
        var machine = IAP2Identification()
        let profile = MessageLabView.identificationProfile()
        do {
            let request = IAP2ControlMessage(identifier: IAP2Identification.requestIdentifier)
            let report = try machine.receive(request, authenticated: true, profile: profile)
            let accepted = IAP2ControlMessage(identifier: IAP2Identification.acceptedIdentifier)
            _ = try machine.receive(accepted, authenticated: true, profile: profile)
            let reply = report.map { "0x" + String(format: "%04X", $0.identifier) + "（\($0.parameters.count) 参数）" } ?? "nil"
            identificationStatus = "识别 0x1D00 → 回包 \(reply) → 0x1D02 → state=\(machine.state.rawValue)，rejectedFields=\(machine.rejectedFields)"
        } catch {
            identificationStatus = "识别状态机失败：\(error.localizedDescription)"
        }
    }

    private func runIdentificationRejected() {
        var machine = IAP2Identification()
        let profile = MessageLabView.identificationProfile()
        do {
            _ = try machine.receive(IAP2ControlMessage(identifier: IAP2Identification.requestIdentifier),
                                    authenticated: true, profile: profile)
            let rejected = IAP2ControlMessage(identifier: IAP2Identification.rejectedIdentifier, parameters: [
                IAP2ControlParameter(identifier: 4),
                IAP2ControlParameter(identifier: 0x10),
            ])
            _ = try machine.receive(rejected, authenticated: true, profile: profile)
            identificationStatus = "识别 0x1D03 → state=\(machine.state.rawValue)，rejectedFields=\(machine.rejectedFields)"
        } catch {
            identificationStatus = "识别状态机失败：\(error.localizedDescription)"
        }
    }

    static func identificationProfile() -> IAP2IdentificationProfile {
        IAP2IdentificationProfile(serialNumber: "IC24-0001", accessoryName: "Icarus")
    }

    private func run() {
        guard let bytes = Hex.decode(hexInput) else {
            decoded = nil
            isError = true
            status = "十六进制输入非法"
            return
        }
        do {
            let message = try IAP2ControlMessage.decode(Data(bytes))
            decoded = message
            isError = false
            var detail = ""
            if message.identifier == IAP2CarPlayStartup.availabilityIdentifier,
               let availability = try? IAP2CarPlayStartup.availability(from: message) {
                let wired = availability.wired.map { $0 ? "true" : "false" } ?? "nil"
                let wireless = availability.wireless.map { $0 ? "true" : "false" } ?? "nil"
                detail = " · wired=\(wired) wireless=\(wireless)"
            }
            status = "解析成功：共 \(bytes.count) 字节，\(message.parameters.count) 个参数" + detail
        } catch {
            decoded = nil
            isError = true
            status = error.localizedDescription
        }
    }
}
