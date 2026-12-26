import SwiftUI

struct AboutView: View {
    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    SectionTitle("Icarus 是什么")
                    Text("Icarus 是对 iCarry IPA 做本机静态逆向之后，按还原出的协议规格重建的可编译 Swift 工程。它不包含原版二进制、资源文件或私有框架调用，只把可验证的协议层（iAP2 帧 / 控制消息 / TLV8 / HKDF / ChaChaPoly / RTSP / RTP / HID）写成可读、可测试的 Swift 代码，并在界面上提供解析与往返演示。")
                        .font(.footnote)

                    SectionTitle("已实现（均由反汇编逐指令核对）")
                    CodeBlock("""
                    • iAP2 帧编解码 + 补码校验 + 流扫描（control 0x80/0xC0）
                    • IAP2LinkParameters 解码/编码 + 握手状态机
                    • iAP2 控制消息 40 40 编解码 + 控制流解码器（上限 0x1FFFE）
                    • 已知控制消息 ID 目录（0x1D00/1D01/1D02/1D03/AA04/AA05/5000/5700/5701/4300/4301）
                    • 0x5000 NowPlaying 订阅构造（两组属性 [0,1,4,6,12] / [0,2,7,16]）
                    • 0x4300 CarPlay 可用性解析（参数 0/1 → wired/wireless，ID 去重与取值校验）
                    • 0x1D01 识别上报（IAP2IdentificationProfile.message：13 基础参数 + 嵌套组 0x10/0x11/0x18、文本 = UTF‑8 + NUL、消息 ID 列表）
                    • 0x1D00/1D02/1D03 识别状态机（IAP2Identification.receive：先认证、0x1D00→回 0x1D01→awaitingResult、0x1D02 accepted、0x1D03 空值+ID 去重校验→rejected 记录 rejectedFields）
                    • IAP2IdentificationProfile.targeting(endpoint)（@0x1000a7440：复制档案并把 accessoryName 替换为 endpoint.name；含 RemoteReceiverEndpoint / PeerControlDescriptor 建模）
                    • 0x4301 CarPlay 启动请求（@0x10009dcfc：地址 %zone 截断 + IPv4/IPv6 校验、id0 网络名/地址 ≤0x20、id1 口令 ≤0x80 或 includesWiredAddress 嵌套消息 dropFirst(6)、id2 端口 00 00 HI LO / channel、id3 deviceIdentifier ≤0x2d、id4 securityType / receiverPublicKey、id5 常量 "509.11"）
                    • TLV8 编解码（0xFF 续片合并 + 同类型重复检查）
                    • HKDF-SHA512 10 组密钥派生表（salt/info 全部来自二进制常量）
                    • ControlChannelCipher：ChaChaPoly 线帧 + 计数器 nonce
                    • PairingMessageCrypto：8 字符标签 nonce + 无 AAD 加解密
                    • SRP-6a 3072 位群常量（N = RFC 5054 素数、g = 5，来自二进制字符串/静态数组）
                    • AES-128-CTR（CCCrypt ECB 单块生成密钥流 + XOR；计数器拼装为中置信度）
                    • RTSP 请求解析 / 501 兜底响应
                    • 视频包解码器（128B 头）+ VideoFrameDecryptor（nonce = 00000000‖counter LE64，失败即 invalidated）
                    • 音频 RTP 解析 + AudioPacketDecryptor/Sealer（8B nonceTail 尾随、AAD = header.dropFirst(4)、nonce 去重）
                    • HID 触摸报告 5 字节布局 + 完整报告描述符（36B 前缀 + X/Y + C0 C0）
                    • WiFi 模块：CurrentWiFiNetwork（CNCopyCurrentNetworkInfo("en0") 只读名称）
                    • WiFi 模块：WiFiConfigurationValidation（名称 1–32B / 密码 8–63B 或 64 位 hex）
                    • WiFi 模块：SavedWiFiArchive（JSON 归档 + 旧 [String:String] 迁移）
                    • WiFi 模块：WiFiConfigurationStore（钥匙串单条目 network-archive-v2）
                    • WiFi 模块：IAP2WiFiInformationExchange（0x5700/0x5701 状态机 + 明文擦除）
                    • CoreAccessoriesProbe（+[ICPCoreAccessoriesProbe inspect] 1:1：框架加载探测 + 6 个诊断键）
                    • AccessoryIdentityArchive（4 字段 Codable，二进制 plist 编码 / bplist00·JSON 双解码 / 版本与尺寸自检）
                    • MFi SAP 桥接：MfiSapAuthSetup.response(to:identity:privateKey:)（33B 请求校验、Curve25519 ECDH、SHA256(serverPub‖clientPub)、certificateData ≤ 0xfa00、signChallenge 64B、SHA1("AES-KEY"/"AES-IV"‖ss).prefix(16) + AES-128-CTR、body = serverPub‖BE32(cert)‖cert‖BE32(encSig)‖encSig）
                    • MfiSapSession（actor：identityFactory / result / handled；handle 成功 → "mfiResponseSent"/200/close=false，失败 → "mfiFailed"/500/close=true；finish 重置）
                    • OfflineAccessoryIdentity（P256 DER 私钥、SecCertificate 叶证书公钥一致性校验、SecKeyCreateWithData、SecKeyCreateSignature × kSecKeyAlgorithmECDSASignatureDigestX962SHA256 → DER→raw 64B）+ AccessoryIdentityProvider 协议；AccessoryIdentityArchive.validated() 返回 OfflineAccessoryIdentity
                    """)

                    SectionTitle("未纳入（需要设备/私有框架或尚未逐字节坐实）")
                    CodeBlock("""
                    • CoreAccessories 传输桥接（ACCTransportClient 实际连接/收发私有方法调用）
                    • PairingSession 主体状态机（setup / verify / auth-setup 路由与 TLV 分派；目前仅重建 Reply 与 PairingControlKeys）
                    • SRP-6a 大数模幂（原版运行时 dlopen/dlsym 调 CoreCrypto CCBigNum* 私有符号，未移植；群常量已固化）
                    • 对端 iPhone 的真实 0x5701 响应 / 系统共享弹窗（需真机联调；本工程只做本地状态机与样例解析）
                    • CNCopyCurrentNetworkInfo 在缺少 wifi-info entitlement 的签名下可能返回 nil（需真机确认）
                    """)

                    SectionTitle("SRP-6a 群参数（SRPGroup）")
                    CodeBlock("N = \(SRPGroup.primeBitCount) bit / \(SRPGroup.primeByteCount) 字节（\(SRPGroup.primeHex.count) 个十六进制字符）\n"
                              + "  \(SRPGroup.primeHex.prefix(32))…\n"
                              + "  …\(SRPGroup.primeHex.suffix(32))\n"
                              + "g = \(SRPGroup.generator)\n"
                              + "来源：modulus_WZ @0x100079318 ← __cstring 0x100206ed0；generator_WZ @0x100079734 ← 静态 [UInt8] @0x10029f200")

                    SectionTitle("逆向依据")
                    Text("全部规格来自对 iCarry-0.1.0-beta.1-193.ipa 的静态分析：Mach-O 解析、Swift 类型字段元数据还原、1,150 个函数的 ARM64 反汇编核对。仓库 docs 目录附带协议规格摘要，详细报告见上游逆向工作区。")
                        .font(.footnote)

                    SectionTitle("免责声明")
                    Text("本项目仅用于安全研究与互操作性学习，不提供任何绕过授权、破解或分发原版内容的能力；请勿将其用于商业用途或侵犯第三方权利。")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
                .padding(16)
            }
            .navigationTitle("关于 Icarus")
        }
    }
}
