import SwiftUI

struct CipherLabView: View {
    @State private var plaintext: String = "Icarus iAP2 control channel"
    @State private var secretHex: String = String(repeating: "11", count: 32)
    @State private var output: String = ""
    @State private var status: String = "输入 32 字节共享密钥，跑 HKDF-SHA512 → ChaChaPoly 往返"
    @State private var isError = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    SectionTitle("明文")
                    TextField("明文", text: $plaintext)
                        .font(.system(.footnote, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                        .padding(10)
                        .background(Color.gray.opacity(0.12))
                        .cornerRadius(8)

                    SectionTitle("共享密钥（HKDF inputKeyMaterial，32 字节 hex）")
                    TextField("64 个 hex 字符", text: $secretHex)
                        .font(.system(.footnote, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                        .padding(10)
                        .background(Color.gray.opacity(0.12))
                        .cornerRadius(8)

                    Button("运行往返演示") { runDemo() }
                        .buttonStyle(.borderedProminent)

                    Text(status)
                        .font(.footnote)
                        .foregroundColor(isError ? .red : .secondary)

                    if !output.isEmpty {
                        SectionTitle("结果")
                        CodeBlock(output)
                    }

                    SectionTitle("通道帧格式（ControlChannelCipher）")
                    CodeBlock("""
                    0   2    length LE16 = 密文长度 N（不含 tag）
                    2   N    ciphertext（ChaChaPoly）
                    2+N 16   Poly1305 tag
                    nonce = counter LE64 ‖ 00 00 00 00（12 字节）
                    总长 = N + 18，上限 0x2000；读 / 写计数器独立 +1
                    """)

                    SectionTitle("密钥派生表（HKDF-SHA512，32 字节）")
                    ForEach(KeyPurpose.allCases) { purpose in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(purpose.label)
                                .font(.footnote)
                            Text("salt: " + purpose.salt)
                                .font(.system(.caption, design: .monospaced))
                                .foregroundColor(.secondary)
                            Text("info: " + purpose.info)
                                .font(.system(.caption, design: .monospaced))
                                .foregroundColor(.secondary)
                        }
                        .padding(.vertical, 3)
                    }
                }
                .padding(16)
            }
            .navigationTitle("加密通道")
        }
    }

    private func runDemo() {
        guard let secretBytes = Hex.decode(secretHex), secretBytes.count == 32 else {
            output = ""
            isError = true
            status = "共享密钥必须是 32 字节十六进制（64 个字符）"
            return
        }
        do {
            let secret = Data(secretBytes)
            let readKey = KeySchedule.derive(sharedSecret: secret, purpose: .controlRead)
            let writeKey = KeySchedule.derive(sharedSecret: secret, purpose: .controlWrite)
            var sender = try ChannelCipher(readKey: readKey, writeKey: writeKey)
            var receiver = try ChannelCipher(readKey: writeKey, writeKey: readKey)
            let plaintextData = Data(plaintext.utf8)
            let wire = try sender.seal(plaintextData)
            let opened = try receiver.open(wire)
            guard let text = String(data: opened, encoding: .utf8) else {
                output = ""
                isError = true
                status = "解封成功，但明文不是合法 UTF-8"
                return
            }
            output = "writeKey = " + Hex.encode(writeKey) + "\n"
                + "readKey  = " + Hex.encode(readKey) + "\n"
                + "nonce(0) = " + Hex.encode(ChannelCipher.nonceBytes(counter: 0)) + "\n"
                + "线帧     = " + Hex.encode(wire) + "\n"
                + "解封结果 = " + text
            status = "往返成功：明文 \(plaintextData.count) 字节 → 线帧 \(wire.count) 字节"
            isError = false
        } catch {
            output = ""
            isError = true
            status = error.localizedDescription
        }
    }
}
