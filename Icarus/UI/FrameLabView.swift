import SwiftUI

struct FrameLabView: View {
    @State private var hexInput: String = FrameLabView.sampleHex
    @State private var parsed: IAP2Frame?
    @State private var totalLength: Int = 0
    @State private var status: String = "点击「解码帧」验证 iAP2 帧格式"
    @State private var isError = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    SectionTitle("输入（十六进制）")
                    TextField("FF 5A ...", text: $hexInput)
                        .font(.system(.footnote, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                        .padding(10)
                        .background(Color.gray.opacity(0.12))
                        .cornerRadius(8)

                    HStack(spacing: 10) {
                        Button("解码帧") { decode() }
                            .buttonStyle(.borderedProminent)
                        Button("填充示例帧") {
                            hexInput = FrameLabView.sampleHex
                            decode()
                        }
                        .buttonStyle(.bordered)
                    }

                    Text(status)
                        .font(.footnote)
                        .foregroundColor(isError ? .red : .secondary)

                    if let frame = parsed {
                        SectionTitle("解析结果")
                        VStack(alignment: .leading, spacing: 6) {
                            KeyValueRow(key: "帧总长", value: "\(totalLength) 字节")
                            KeyValueRow(key: "control", value: String(format: "0x%02X", frame.control))
                            KeyValueRow(key: "sequence", value: "\(frame.sequence)")
                            KeyValueRow(key: "acknowledgement", value: "\(frame.acknowledgement)")
                            KeyValueRow(key: "sessionID", value: "\(frame.sessionID)")
                            KeyValueRow(key: "payload 长度", value: "\(frame.payload.count) 字节")
                            KeyValueRow(key: "payload", value: frame.payload.isEmpty ? "（空）" : Hex.encode(frame.payload))
                        }
                        .padding(10)
                        .background(Color.gray.opacity(0.10))
                        .cornerRadius(8)

                        if frame.control == IAP2FrameCodec.syncControl, let params = try? IAP2LinkParameters.decode(frame.payload) {
                            SectionTitle("链路参数（control = 0x80）")
                            VStack(alignment: .leading, spacing: 6) {
                                KeyValueRow(key: "version", value: "\(params.version)")
                                KeyValueRow(key: "outstanding", value: "\(params.outstandingPackets)")
                                KeyValueRow(key: "maxPacketLength", value: "\(params.maximumPacketLength)")
                                KeyValueRow(key: "retransmit(ms)", value: "\(params.retransmissionMilliseconds)")
                                KeyValueRow(key: "ack(ms)", value: "\(params.acknowledgementMilliseconds)")
                                KeyValueRow(key: "retransmissions", value: "\(params.retransmissions)")
                                KeyValueRow(key: "cumulativeAcks", value: "\(params.cumulativeAcknowledgements)")
                                KeyValueRow(key: "sessions", value: params.sessions.map { "t\($0.type)/v\($0.version)/id\($0.identifier)" }.joined(separator: ", "))
                            }
                            .padding(10)
                            .background(Color.gray.opacity(0.10))
                            .cornerRadius(8)
                        }
                    }

                    SectionTitle("帧格式说明")
                    CodeBlock("""
                    0     1    0xFF  SOF1
                    1     1    0x5A  SOF2
                    2     2    totalLength BE16 = payload + 10
                    4     1    control       0x80 同步 / 0xC0 链路参数
                    5     1    sequence
                    6     1    acknowledgement
                    7     1    sessionID
                    8     1    headerChecksum = -(FF+5A+lenHi+lenLo+ctl+seq+ack+sid)
                    9     N    payload（上限 0xFFF5）
                    9+N   1    payloadChecksum = -(Σ payload)
                    """)
                }
                .padding(16)
            }
            .navigationTitle("iAP2 帧解析")
        }
    }

    static var sampleHex: String {
        let payload = (try? IAP2LinkParameters.sample.encoded()) ?? Data()
        let frame = IAP2Frame(control: IAP2FrameCodec.syncControl,
                              sequence: 0,
                              acknowledgement: 0,
                              sessionID: 0,
                              payload: payload)
        guard let data = try? IAP2FrameCodec.encode(frame) else { return "" }
        return Hex.encodeSpaced(data)
    }

    private func decode() {
        guard let bytes = Hex.decode(hexInput) else {
            parsed = nil
            isError = true
            status = "十六进制输入非法（需要偶数个 0-9 / A-F 字符）"
            return
        }
        do {
            let frame = try IAP2FrameCodec.decode(Data(bytes))
            parsed = frame
            totalLength = bytes.count
            isError = false
            status = "解码成功：帧长 \(bytes.count) 字节，头校验与负载校验均通过"
        } catch {
            parsed = nil
            isError = true
            status = error.localizedDescription
        }
    }
}
