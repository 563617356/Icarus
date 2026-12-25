import SwiftUI

/// Wi‑Fi 模块演示页：
/// 1. 读取本机当前 SSID（`CurrentWiFiNetwork`，仅名称）；
/// 2. 手动保存 / 选择 / 删除 Wi‑Fi 档案（`WiFiConfigurationStore` + `SavedWiFiArchive`）；
/// 3. iAP2 `0x5700 → 0x5701` 凭证交换实验（`IAP2WiFiInformationExchange`）。
struct WiFiLabView: View {
    @StateObject private var store = WiFiConfigurationStore()

    @State private var nameInput: String = ""
    @State private var passwordInput: String = ""
    @State private var statusMessage: String = "名称 1–32 字节；密码 8–63 字节可打印 ASCII，或 64 位十六进制；仅保存到本 App 的钥匙串。"
    @State private var statusIsError = false
    @State private var currentNetwork: String?
    @State private var didProbeNetwork = false

    @State private var exchange = IAP2WiFiInformationExchange()
    @State private var responseHex: String = WiFiLabView.sampleResponseHex
    @State private var exchangeLog: [String] = []
    @State private var takenCredentials: WiFiNetworkCredentials?

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    currentNetworkSection
                    manualSaveSection
                    savedRecordsSection
                    exchangeSection
                    notesSection
                }
                .padding(16)
            }
            .navigationTitle("Wi-Fi")
        }
    }

    // MARK: - 当前网络

    private var currentNetworkSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionTitle("本机当前 Wi-Fi（只读名称）")
            HStack(spacing: 8) {
                Button("读取当前 SSID") {
                    currentNetwork = CurrentWiFiNetwork.name()
                    didProbeNetwork = true
                }
                .buttonStyle(.borderedProminent)
                if didProbeNetwork {
                    Text(currentNetwork ?? "nil（可能缺少 wifi-info 能力或未授权定位）")
                        .font(.system(.footnote, design: .monospaced))
                        .foregroundColor(currentNetwork == nil ? .secondary : .primary)
                }
            }
            Text("CNCopyCurrentNetworkInfo(\"en0\")[kCNNetworkInfoKeySSID] 只能给出名称，iOS 不提供读取本机 Wi-Fi 密码的 API。")
                .font(.caption)
                .foregroundColor(.secondary)
        }
    }

    // MARK: - 手动保存

    private var manualSaveSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionTitle("手动保存（模拟「保存当前 Wi-Fi 信息」）")
            TextField("Wi-Fi 名称", text: $nameInput)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled(true)
                .padding(10)
                .background(Color.gray.opacity(0.12))
                .cornerRadius(8)
            TextField("Wi-Fi 密码（8–63 字节 / 64 位 hex）", text: $passwordInput)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled(true)
                .padding(10)
                .background(Color.gray.opacity(0.12))
                .cornerRadius(8)
            HStack(spacing: 8) {
                Button("校验并保存") {
                    do {
                        try store.save(name: nameInput, password: passwordInput)
                        report("已保存「\(nameInput)」到钥匙串归档")
                    } catch {
                        report(describe(error), error: true)
                    }
                }
                .buttonStyle(.borderedProminent)
                Button("保存并选为连接") {
                    do {
                        try store.saveForConnection(name: nameInput, password: passwordInput)
                        report("已保存并选为连接网络：\(nameInput)")
                    } catch {
                        report(describe(error), error: true)
                    }
                }
                .buttonStyle(.bordered)
            }
            Text(statusMessage)
                .font(.footnote)
                .foregroundColor(statusIsError ? .red : .secondary)
            if let errorMessage = store.errorMessage {
                Text("store.errorMessage：\(errorMessage)")
                    .font(.caption)
                    .foregroundColor(.orange)
            }
        }
    }

    // MARK: - 已保存档案

    private var savedRecordsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionTitle("已保存的 Wi-Fi（钥匙串 network-archive-v2）")
            if store.records.isEmpty {
                Text("暂无保存的网络")
                    .font(.footnote)
                    .foregroundColor(.secondary)
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(store.records) { record in
                        HStack(spacing: 8) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(record.name).font(.footnote)
                                Text(WiFiLabView.dateText(record.updatedAt))
                                    .font(.caption2)
                                    .foregroundColor(.secondary)
                            }
                            Spacer()
                            if store.selectedNetworkName == record.name {
                                Text("已选为连接网络")
                                    .font(.caption2)
                                    .foregroundColor(.accentColor)
                            }
                            Button("选为连接") {
                                do {
                                    try store.selectNetwork(name: record.name)
                                    report("已将「\(record.name)」选为连接网络")
                                } catch {
                                    report(describe(error), error: true)
                                }
                            }
                            .buttonStyle(.bordered)
                            .font(.caption)
                            Button("删除") {
                                do {
                                    try store.delete(name: record.name)
                                    report("已删除「\(record.name)」（不影响系统 Wi-Fi 记录）")
                                } catch {
                                    report(describe(error), error: true)
                                }
                            }
                            .buttonStyle(.bordered)
                            .font(.caption)
                        }
                        .padding(8)
                        .background(Color.gray.opacity(0.10))
                        .cornerRadius(8)
                    }
                }
            }
            if let selected = store.selectedNetworkName {
                KeyValueRow(key: "已选网络", value: selected)
            }
            if let matched = store.networkName {
                KeyValueRow(key: "当前网络档案", value: matched)
            }
        }
    }

    // MARK: - 协议实验

    private var exchangeSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionTitle("iAP2 凭证交换实验（0x5700 → 0x5701）")
            HStack(spacing: 8) {
                Button("① 发 0x5700") {
                    takenCredentials = nil
                    do {
                        let message = try exchange.request(authenticated: true, identified: true)
                        exchangeLog.append("→ 0x5700（\(message.parameters.count) 参数）state=\(exchange.state.rawValue)")
                    } catch {
                        exchangeLog.append("✗ request: \(describe(error))")
                    }
                }
                .buttonStyle(.borderedProminent)
                Button("② 解析 0x5701") {
                    parseResponse()
                }
                .buttonStyle(.bordered)
                Button("重置") {
                    exchange = IAP2WiFiInformationExchange()
                    takenCredentials = nil
                    exchangeLog = []
                }
                .buttonStyle(.bordered)
            }

            TextField("0x5701 十六进制", text: $responseHex)
                .font(.system(.footnote, design: .monospaced))
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled(true)
                .padding(10)
                .background(Color.gray.opacity(0.12))
                .cornerRadius(8)

            HStack(spacing: 8) {
                Button("③ 取走凭据并清零") {
                    if let credentials = exchange.takeNetworkCredentials() {
                        takenCredentials = credentials
                        exchangeLog.append("✓ takeNetworkCredentials → name=\(credentials.name) passphrase=\(credentials.passphrase == nil ? "nil" : "已取到")")
                    } else {
                        exchangeLog.append("✗ takeNetworkCredentials → nil（state=\(exchange.state.rawValue)）")
                    }
                }
                .buttonStyle(.bordered)
                Button("模拟超时 finish()") {
                    exchange.finish()
                    exchangeLog.append("finish() → state=\(exchange.state.rawValue)")
                }
                .buttonStyle(.bordered)
            }

            let summary = exchange.summary
            VStack(alignment: .leading, spacing: 6) {
                KeyValueRow(key: "state", value: summary.state.rawValue)
                KeyValueRow(key: "statusCode", value: "\(summary.statusCode)")
                KeyValueRow(key: "hasNetworkName", value: summary.hasNetworkName ? "true" : "false")
                KeyValueRow(key: "hasPassphrase", value: summary.hasPassphrase ? "true" : "false")
                KeyValueRow(key: "fields", value: summary.fields.isEmpty ? "（空）" : summary.fields.map { "#\($0.identifier)(\($0.length)B)" }.joined(separator: " "))
            }
            .padding(10)
            .background(Color.gray.opacity(0.10))
            .cornerRadius(8)

            if let credentials = takenCredentials {
                HStack(spacing: 8) {
                    Button("把取到的凭据保存到钥匙串") {
                        do {
                            try store.saveForConnection(name: credentials.name, password: credentials.passphrase ?? "")
                            report("已把「\(credentials.name)」保存并选为连接网络")
                        } catch {
                            report(describe(error), error: true)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    Button("构造满足条件的 0x5701 示例") {
                        responseHex = WiFiLabView.sampleResponseHex
                    }
                    .buttonStyle(.bordered)
                }
            }

            if !exchangeLog.isEmpty {
                CodeBlock(exchangeLog.joined(separator: "\n"))
            }
        }
    }

    private var notesSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionTitle("实现要点（来自 IPA 反汇编）")
            CodeBlock("""
            • 0x5700 需已认证、已识别且 state == idle；成功后 state = awaitingResponse。
            • 0x5701 只接受 awaitingResponse；参数 ID 不可重复；param 0 必须 1 字节：
              0 可用 / 1 用户拒绝 / 2 网络不可用 / 其它 未知状态。
            • param 2 = SSID（≤ 32B）、param 3 = passphrase（≤ 128B），
              均为 NUL 结尾 UTF-8，去尾后不得含 NUL；长度上限含结尾 NUL。
            • 解析失败 → state = invalidResponse 并抛错；状态码非 0 属正常返回。
            • takeNetworkCredentials() 仅在 available 有效，取走后擦除内存明文。
            """)
            Text("保存介质：kSecClassGenericPassword，service = dev.icarplay.connection.wifi，account = network-archive-v2（旧 configured-network 自动迁移），归档整体编码为 JSON，写入后优先 SecItemUpdate，-25300 回退 SecItemAdd。")
                .font(.caption)
                .foregroundColor(.secondary)
        }
    }

    // MARK: - 动作

    private func parseResponse() {
        do {
            guard let bytes = Hex.decode(responseHex) else {
                exchangeLog.append("✗ 十六进制解析失败")
                return
            }
            let message = try IAP2ControlMessage.decode(Data(bytes))
            do {
                try exchange.receive(message)
                takeCredentialsIfAvailable()
                exchangeLog.append("✓ 0x5701 → state=\(exchange.state.rawValue) status=\(exchange.statusCode)")
            } catch {
                exchangeLog.append("✗ receive: \(describe(error))（state=\(exchange.state.rawValue)）")
            }
        } catch {
            exchangeLog.append("✗ 控制消息解码失败：\(describe(error))")
        }
    }

    private func takeCredentialsIfAvailable() {
        // 原版由 receiveControl 在 available 时立即 takeNetworkCredentials 并交给保存闭包。
        if exchange.state == .available, let credentials = exchange.takeNetworkCredentials() {
            takenCredentials = credentials
            exchangeLog.append("✓ 自动取走凭据：name=\(credentials.name)，passphrase=\(credentials.passphrase == nil ? "nil" : "已取到")")
        }
    }

    private func report(_ text: String, error: Bool = false) {
        statusMessage = text
        statusIsError = error
    }

    private func describe(_ error: Error) -> String {
        (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
    }

    private static func dateText(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd HH:mm"
        return formatter.string(from: date)
    }

    /// `0x5701` 示例：status = 0，SSID = "HomeLab"，passphrase = "hunter2-please"（均以 NUL 结尾）。
    static var sampleResponseHex: String {
        let ssid = [UInt8]("HomeLab".utf8) + [0x00]
        let passphrase = [UInt8]("hunter2-please".utf8) + [0x00]
        let message = IAP2ControlMessage(identifier: 0x5701, parameters: [
            IAP2ControlParameter(identifier: 0, value: Data([0x00])),
            IAP2ControlParameter(identifier: 2, value: Data(ssid)),
            IAP2ControlParameter(identifier: 3, value: Data(passphrase)),
        ])
        guard let data = try? message.encoded() else { return "" }
        return Hex.encodeSpaced([UInt8](data))
    }
}
