import Foundation
import Combine
import Security

/// Wi‑Fi 归档的钥匙串存储。
///
/// 证据（单条目整包 JSON，而非每条一个 item）：
/// - `.init` @0x10014fb38：三个常量
///   `service = "dev.icarplay.connection.wifi"`、`account = "network-archive-v2"`、
///   `legacyAccount = "configured-network"`，末尾 `bl reload`
/// - `query(_:)` @0x10015030c：`kSecClass = kSecClassGenericPassword` + `kSecAttrService = service` + `kSecAttrAccount = account`
/// - `read(_:)` @0x100150454：`kSecReturnData = true`、`kSecMatchLimit = kSecMatchLimitOne` → `SecItemCopyMatching`，
///   状态 `-25300`（`errSecItemNotFound`）视为「无记录」
/// - `archive()` @0x100150728：先读 `network-archive-v2`，失败/缺失回退读 `configured-network` 并 `migrating` 回写
/// - `write(_:)` @0x1001509b4：`kSecValueData` + `kSecAttrAccessible(AfterFirstUnlockThisDeviceOnly)` +
///   `kSecAttrSynchronizable(false)`，先 `SecItemUpdate`，`-25300` 时回退 `SecItemAdd`
/// - `reload()` @0x10014fd58：成功取 `selectedNetwork` 与 `entries`，失败把错误文案写入 `errorMessage`
///   （归档解码失败固定为「已保存的Wi-Fi记录无法解析，请通过使用问题反馈导出诊断。」）
/// - `keychainFailure(_:operation:)` @0x1001531d8：诊断记录 `wifi-keychain-latest.json`
///   （`KeychainFailureRecord{capturedAt, operation, status, build}`），写失败置
///   `UserDefaults["support.keychainDiagnosticWriteFailed"] = true`
///
/// 非关键字段语义（`networkName`）为近似：取「当前系统网络对应的已存条目名」。
final class WiFiConfigurationStore: ObservableObject {
    struct NetworkRecord: Identifiable, Equatable {
        let id: UUID
        let name: String
        let updatedAt: Date
    }

    enum StoreFailure: Error, LocalizedError, Equatable {
        case corruptedArchive(String)
        case accessFailed(OSStatus)
        case protectedDataUnavailable(OSStatus)
        case missingEntitlement(OSStatus)
        case unavailable(OSStatus)

        var errorDescription: String? {
            switch self {
            case .corruptedArchive:
                return "已保存的Wi-Fi记录无法解析，请通过使用问题反馈导出诊断。"
            case .accessFailed:
                return "Wi-Fi保存记录访问失败"
            case .protectedDataUnavailable:
                return "设备暂时无法访问WiFi保存记录"
            case .missingEntitlement:
                return "此安装包缺少钥匙串访问权限"
            case .unavailable:
                return "Wi-Fi保存记录不可用"
            }
        }
    }

    /// 诊断用失败记录（不含任何明文）。
    struct KeychainFailureRecord: Codable, Equatable {
        var capturedAt: Date
        var operation: String
        var status: Int32
        var build: String
    }

    static let service = "dev.icarplay.connection.wifi"
    static let account = "network-archive-v2"
    static let legacyAccount = "configured-network"
    static let diagnosticFilename = "wifi-keychain-latest.json"
    static let diagnosticWriteFailedKey = "support.keychainDiagnosticWriteFailed"

    @Published private(set) var records: [NetworkRecord] = []
    @Published private(set) var selectedNetworkName: String?
    @Published private(set) var networkName: String?
    @Published var errorMessage: String?

    init() {
        reload()
    }

    // MARK: - 查询接口

    /// 归档中当前可用的条目对应的名称（近似语义，见类型注释）。
    var selectedEntryName: String? {
        selectedNetworkName
    }

    // MARK: - 公共操作

    func reload() {
        do {
            let archive = try loadArchive()
            apply(archive)
            errorMessage = nil
        } catch {
            let message = (error as? LocalizedError)?.errorDescription
                ?? "已保存的Wi-Fi记录无法解析，请通过使用问题反馈导出诊断。"
            errorMessage = message
        }
    }

    /// 手动保存一条网络（校验由 `SavedWiFiArchive.save` 内的 `validate` 完成）。
    func save(name: String, password: String) throws {
        var archive = try loadArchive()
        try archive.save(name: name, password: password)
        try write(archive)
        apply(archive)
        errorMessage = nil
    }

    /// 保存并设为「已选为连接网络」（`saveForConnection(name:password:)` @0x100151860）。
    func saveForConnection(name: String, password: String) throws {
        var archive = try loadArchive()
        try archive.save(name: name, password: password)
        try archive.selectNetwork(name: name)
        try write(archive)
        apply(archive)
        errorMessage = nil
    }

    func selectNetwork(name: String) throws {
        var archive = try loadArchive()
        try archive.selectNetwork(name: name)
        try write(archive)
        apply(archive)
    }

    func delete(name: String) throws {
        var archive = try loadArchive()
        archive.delete(name: name)
        try write(archive)
        apply(archive)
    }

    /// `credentials(for:)` @0x100151204：按名称取凭据，无则 nil。
    func credentials(for name: String?) -> WiFiNetworkCredentials? {
        guard let name = name, !name.isEmpty else { return nil }
        guard let archive = try? loadArchive(), let entry = archive.entry(for: name) else { return nil }
        return WiFiNetworkCredentials(name: entry.name, passphrase: entry.password)
    }

    /// `connectionCredentials(currentNetwork:)` @0x100151670：当前网络（或已选网络）对应的凭据。
    func connectionCredentials(currentNetwork: String?) -> WiFiNetworkCredentials? {
        guard let archive = try? loadArchive(),
              let entry = archive.connectionEntry(currentNetwork: currentNetwork) else { return nil }
        return WiFiNetworkCredentials(name: entry.name, passphrase: entry.password)
    }

    /// `recordSaveFailure(_:)` @0x1001519c4：保存失败不阻断连接，只写提示。
    func recordSaveFailure(_ error: Error?) {
        let detail = (error as? LocalizedError)?.errorDescription ?? error?.localizedDescription ?? ""
        errorMessage = "本次网络可继续连接，但信息未能保存到本机。请重试或反馈。\(detail.isEmpty ? "" : "（\(detail)）")"
    }

    // MARK: - 内部：归档读写

    private func apply(_ archive: SavedWiFiArchive) {
        records = archive.entries
            .sorted { $0.updated > $1.updated }
            .map { NetworkRecord(id: $0.id, name: $0.name, updatedAt: $0.updated) }
        selectedNetworkName = archive.selectedNetwork?.name
        let current = CurrentWiFiNetwork.name()
        networkName = archive.connectionEntry(currentNetwork: current)?.name ?? archive.entry(for: current ?? "")?.name
    }

    private func loadArchive() throws -> SavedWiFiArchive {
        if let data = try read(Self.account) {
            do {
                return try SavedWiFiArchive(data: data)
            } catch {
                // 主格式损坏：尝试旧账号，仍不可用则报「无法解析」。
                if let legacyData = try read(Self.legacyAccount),
                   let legacy = try? JSONDecoder().decode([String: String].self, from: legacyData) {
                    let migrated = try SavedWiFiArchive.migrating(legacy)
                    try write(migrated)
                    return migrated
                }
                throw StoreFailure.corruptedArchive("network-archive-v2")
            }
        }
        if let legacyData = try read(Self.legacyAccount),
           let legacy = try? JSONDecoder().decode([String: String].self, from: legacyData) {
            let migrated = try SavedWiFiArchive.migrating(legacy)
            try write(migrated)
            return migrated
        }
        return SavedWiFiArchive()
    }

    private func baseQuery(_ account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: account,
        ]
    }

    private func read(_ account: String) throws -> Data? {
        var query = baseQuery(account)
        query[kSecReturnData as String] = kCFBooleanTrue as Any
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else {
            let record = keychainFailure(status, operation: "read")
            _ = record
            throw mapFailure(status)
        }
        return result as? Data
    }

    private func write(_ archive: SavedWiFiArchive) throws {
        let data = try archive.encoded()
        let query = baseQuery(Self.account)
        var attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecAttrSynchronizable as String: false,
        ]
        var status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            attributes[kSecClass as String] = kSecClassGenericPassword
            attributes[kSecAttrService as String] = Self.service
            attributes[kSecAttrAccount as String] = Self.account
            status = SecItemAdd(attributes as CFDictionary, nil)
        }
        guard status == errSecSuccess else {
            let record = keychainFailure(status, operation: "write")
            _ = record
            throw mapFailure(status)
        }
    }

    private func mapFailure(_ status: OSStatus) -> StoreFailure {
        switch status {
        case errSecMissingEntitlement:
            return .missingEntitlement(status)
        case errSecInteractionNotAllowed, errSecNotAvailable:
            return .protectedDataUnavailable(status)
        default:
            return .accessFailed(status)
        }
    }

    // MARK: - 诊断

    /// 记录钥匙串失败（无明文）。返回记录本身，便于调试。
    @discardableResult
    func keychainFailure(_ status: OSStatus, operation: String) -> KeychainFailureRecord {
        let info = Bundle.main.infoDictionary
        let version = info?["CFBundleShortVersionString"] as? String ?? "unknown"
        let buildNumber = info?["CFBundleVersion"] as? String ?? "unknown"
        let record = KeychainFailureRecord(capturedAt: Date(),
                                           operation: operation,
                                           status: status,
                                           build: "\(version) (\(buildNumber))")
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(record) else { return record }
        do {
            let base = try FileManager.default.url(for: .documentDirectory,
                                                   in: .userDomainMask,
                                                   appropriateFor: nil,
                                                   create: true)
            let directory = base.appendingPathComponent("Diagnostics", isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            try data.write(to: directory.appendingPathComponent(Self.diagnosticFilename), options: .atomic)
        } catch {
            UserDefaults.standard.set(true, forKey: Self.diagnosticWriteFailedKey)
        }
        return record
    }
}
