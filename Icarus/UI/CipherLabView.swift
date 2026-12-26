import SwiftUI
import CryptoKit

struct CipherLabView: View {
    @State private var plaintext: String = "Icarus iAP2 control channel"
    @State private var secretHex: String = String(repeating: "11", count: 32)
    @State private var output: String = ""
    @State private var status: String = "输入 32 字节共享密钥，跑 HKDF-SHA512 → ChaChaPoly 往返"
    @State private var isError = false
    @State private var mfiOutput: String = ""
    @State private var mfiStatus: String = "MFi SAP：生成 33 字节 auth-setup 请求（模式 0x01 + 对端 X25519 公钥），走 MfiSapSession.handle"
    @State private var mfiIsError = false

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

                    SectionTitle("MFi SAP 桥接（MfiSapSession / MfiSapAuthSetup）")
                    HStack(spacing: 8) {
                        Button("MFi SAP 握手演示") { runMfiSapDemo() }
                            .buttonStyle(.borderedProminent)
                        Button("失败路径（非 33 字节）") { runMfiSapFailureDemo() }
                            .buttonStyle(.bordered)
                    }
                    Text(mfiStatus)
                        .font(.footnote)
                        .foregroundColor(mfiIsError ? .red : .secondary)
                    if !mfiOutput.isEmpty {
                        CodeBlock(mfiOutput)
                    }
                    CodeBlock("""
                    auth-setup 请求：mode(1B ∈ 01/02/10) ‖ clientPub(32B X25519)
                    sharedSecret = ECDH(临时私钥, clientPub)（32B，原样存入 Result）
                    签名摘要 = SHA256(serverPub ‖ clientPub) → identity.signChallenge → 64B r‖s
                    AES-128-CTR：key = SHA1("AES-KEY" ‖ sharedSecret)[0..<16]
                                 iv  = SHA1("AES-IV"  ‖ sharedSecret)[0..<16]
                    Reply.body = serverPub(32) ‖ BE32(cert.count) ‖ cert ‖ BE32(enc.count) ‖ enc
                    成功 → phase "mfiResponseSent" / 200 / close=false；失败 → "mfiFailed" / 500 / close=true
                    """)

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

    /// `MfiSapSession.handle` 演示：合成 33 字节 auth-setup 请求 + 演示用 `AccessoryIdentityProvider`。
    private func runMfiSapDemo() {
        let clientKey = Curve25519.KeyAgreement.PrivateKey()
        var request = Data([0x01])
        request.append(clientKey.publicKey.rawRepresentation)
        let provider = DemoAccessoryIdentityProvider()
        let session = MfiSapSession(identityFactory: { provider })
        Task { @MainActor in
            guard let reply = await session.handle(request) else {
                mfiOutput = ""
                mfiIsError = true
                mfiStatus = "MfiSapSession.handle 返回 nil"
                return
            }
            guard let stored = await session.result else {
                mfiOutput = ""
                mfiIsError = true
                mfiStatus = "session.result 为空"
                return
            }
            var lines: [String] = []
            lines.append("请求 (\(request.count)B) = " + Hex.encode(request))
            lines.append("phase = \(reply.phase)  status = \(reply.statusCode)  close = \(reply.close)")
            lines.append("contentType = \(reply.contentType)")
            lines.append("result.encryptionMode = 0x" + String(format: "%02x", stored.encryptionMode))
            let serverPub = Data(reply.body.prefix(32))
            let certLen = mfiReadBE32(reply.body, at: 32)
            let sigLenOffset = 32 + 4 + certLen
            let encLen = mfiReadBE32(reply.body, at: sigLenOffset)
            lines.append("body (\(reply.body.count)B) = serverPub(32) ‖ BE32(\(certLen)) ‖ cert(\(certLen)) ‖ BE32(\(encLen)) ‖ encSig(\(encLen))")
            lines.append("  serverPub = " + Hex.encode(serverPub))
            lines.append("  cert      = " + Hex.encode(reply.body.dropFirst(36).prefix(certLen)))
            lines.append("  encSig    = " + Hex.encode(reply.body.suffix(encLen)))

            // 独立复算：由 serverPub 与客户端临时私钥重建 sharedSecret，解出 64 字节签名并验摘要
            if let serverKey = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: serverPub),
               let shared = try? clientKey.sharedSecretFromKeyAgreement(with: serverKey) {
                let sharedData = shared.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> Data in Data(Array(raw)) }
                let key = MfiSapAuthSetup.deriveAESField(label: MfiSapAuthSetup.aesKeyLabel, sharedSecret: sharedData)
                let iv = MfiSapAuthSetup.deriveAESField(label: MfiSapAuthSetup.aesIVLabel, sharedSecret: sharedData)
                let enc = Data(reply.body.suffix(encLen))
                let plain = (try? AESCounterMode.transform(enc, key: key, iv: iv)) ?? Data()
                let digest = Data(SHA256.hash(data: serverPub + clientKey.publicKey.rawRepresentation))
                lines.append("复算 sharedSecret 与 result.sharedSecret 一致 = \(sharedData == stored.sharedSecret)")
                lines.append("复算摘要 SHA256(serverPub‖clientPub) = " + Hex.encode(digest))
                lines.append("解密签名 (\(plain.count)B) = " + Hex.encode(plain))
                lines.append("解密签名 == 摘要 ‖ 摘要 = \(plain == digest + digest)")
                lines.append("provider 收到摘要 == 复算摘要 = \(provider.lastDigest == digest)")
            }
            mfiOutput = lines.joined(separator: "\n")
            mfiIsError = false
            mfiStatus = "成功：\(reply.phase)，body \(reply.body.count) 字节"
            await session.finish()
        }
    }

    private func runMfiSapFailureDemo() {
        let provider = DemoAccessoryIdentityProvider()
        let session = MfiSapSession(identityFactory: { provider })
        Task { @MainActor in
            let reply = await session.handle(Data([0x01, 0x02, 0x03]))
            mfiOutput = "reply.phase = \(reply?.phase ?? "nil")\nreply.statusCode = \(reply?.statusCode ?? -1)\nreply.close = \(reply?.close ?? false)\nreply.body.count = \(reply?.body.count ?? -1)"
            mfiIsError = false
            mfiStatus = "失败路径：" + (reply?.phase ?? "nil")
            // handled 已置 true，再次 handle 直接返回 nil（不改状态）
            let again = await session.handle(Data([0x01, 0x02, 0x03]))
            mfiOutput += "\n再次 handle（handled=true）= \(again == nil ? "nil" : "非 nil")"
        }
    }

    private func mfiReadBE32(_ data: Data, at offset: Int) -> Int {
        guard offset >= 0, offset + 4 <= data.count else { return 0 }
        let slice = [UInt8](data[data.startIndex + offset..<data.startIndex + offset + 4])
        return (Int(slice[0]) << 24) | (Int(slice[1]) << 16) | (Int(slice[2]) << 8) | Int(slice[3])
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

/// 演示用 `AccessoryIdentityProvider`：不依赖真实 MFi 证书 / SecKey，
/// 仅用「64 字节确定性签名 = SHA256 摘要 ‖ SHA256 摘要」展示 `MfiSapAuthSetup` 的摘要 /
/// AES-CTR 加密 / body 拼装链路（真实实现见 `OfflineAccessoryIdentity`）。
final class DemoAccessoryIdentityProvider: AccessoryIdentityProvider {
    let certificateBlob = Data((0..<48).map { UInt8(truncatingIfNeeded: $0 * 7 + 3) })
    private(set) var lastDigest: Data?

    func certificateData() throws -> Data {
        certificateBlob
    }

    func signChallenge(_ challenge: Data) throws -> Data {
        guard challenge.count == 32 else {
            throw OfflineAccessoryIdentity.ValidationError.invalidChallenge
        }
        lastDigest = challenge
        return challenge + challenge
    }
}
