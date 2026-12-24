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
                    • TLV8 编解码（0xFF 续片合并 + 同类型重复检查）
                    • HKDF-SHA512 10 组密钥派生表（salt/info 全部来自二进制常量）
                    • ControlChannelCipher：ChaChaPoly 线帧 + 计数器 nonce
                    • PairingMessageCrypto：8 字符标签 nonce + 无 AAD 加解密
                    • RTSP 请求解析 / 501 兜底响应
                    • 视频包解码器（128B 头）与参数化 ChaChaPoly 解封
                    • 音频 RTP 解析 + ChaChaPoly 解封/封装 + 防重放
                    • HID 触摸报告 5 字节布局 + 完整报告描述符（36B 前缀 + X/Y + C0 C0）
                    • WiFi 模块：CurrentWiFiNetwork（CNCopyCurrentNetworkInfo("en0") 只读名称）
                    • WiFi 模块：WiFiConfigurationValidation（名称 1–32B / 密码 8–64B）
                    • WiFi 模块：SavedWiFiArchive（JSON 归档 + 旧 [String:String] 迁移）
                    • WiFi 模块：WiFiConfigurationStore（钥匙串单条目 network-archive-v2）
                    • WiFi 模块：IAP2WiFiInformationExchange（0x5700/0x5701 状态机 + 明文擦除）
                    """)

                    SectionTitle("未纳入（需要设备/私有框架或尚未逐字节坐实）")
                    CodeBlock("""
                    • CoreAccessories 私有框架桥接（dlopen / NSClassFromString）
                    • MFi SAP 认证（AES-128-CTR / 证书库）与 SRP-6a 完整大数模幂
                    • 视频帧 nonce 的具体字节拼装（当前要求调用方显式提供 12 字节 nonce）
                    • 识别上报 0x1D01 的参数树逐字段取值
                    • 音频 RTP 解密 nonce 的精确构造规则
                    • 对端 iPhone 的真实 0x5701 响应 / 系统共享弹窗（需真机联调；本工程只做本地状态机与样例解析）
                    • CNCopyCurrentNetworkInfo 在缺少 wifi-info entitlement 的签名下可能返回 nil（需真机确认）
                    """)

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
