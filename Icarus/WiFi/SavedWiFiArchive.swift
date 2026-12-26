import Foundation

/// 交给连接层的 Wi‑Fi 凭据（原版 `WiFiNetworkCredentials{networkName: String, passphrase: String?}`）。
struct WiFiNetworkCredentials: Equatable {
    var name: String
    var passphrase: String?

    /// 原版二进制里的字段名是 `networkName`（`swift_meta.txt`：`WiFiNetworkCredentials fields(2): networkName, passphrase`）。
    /// 这里保留既有存储属性 `name`（多处调用点已使用），用计算属性做同名映射。
    var networkName: String {
        get { name }
        set { name = newValue }
    }
}

/// 钥匙串里保存的 Wi‑Fi 归档（整个归档序列化为一个 JSON `Data`）。
///
/// 证据：
/// - `SavedWiFiArchive.encoded()` @0x1000b21f0（`JSONEncoder` + `dateEncodingStrategy`）
/// - `SavedWiFiArchive.save(name:password:now:)` @0x1000b2510（先 `WiFiConfigurationValidation.validate`，
///   `UUID()` 作 `id`、`Date()` 作 `updated`，同名替换、否则追加）
/// - `SavedWiFiArchive.entry(for:)` @0x1000b2ecc（线性按名称匹配）
/// - `SavedWiFiArchive.selectedNetwork` @0x1000b3004（按 `selectedNetworkID` 匹配 `id`）
/// - `SavedWiFiArchive.connectionEntry(currentNetwork:)` @0x1000b3144（有当前网络名按名匹配，
///   否则回退到「已选网络」）
/// - `SavedWiFiArchive.selectNetwork(name:)` @0x1000b2a48（找不到抛 `Failure.entryNotFound`）
/// - `SavedWiFiArchive.migrating(_:now:)` @0x1000b2308（旧格式 `[String: String]` 逐项迁移）
/// - `SavedWiFiArchive.saveForConnection(name:password:)` @0x1000b2a14（`save` 后 `selectNetwork`）
///
/// JSON 形状（`CodingKeys` 与二进制中的 `CodingKeys` 符号一致）：
///
/// ```json
/// {
///   "version": 2,
///   "entries": [
///     { "id": "<UUID>", "name": "HomeLab", "password": "……", "updated": "2026-12-24T06:00:00Z" }
///   ],
///   "selectedNetworkID": "<UUID>"
/// }
/// ```
struct SavedWiFiArchive: Codable, Equatable {
    struct Entry: Codable, Equatable, Identifiable {
        var id: UUID
        var name: String
        var password: String
        var updated: Date
    }

    enum Failure: Error, LocalizedError, Equatable {
        case entryNotFound(String)
        case malformedArchive(String)

        var errorDescription: String? {
            switch self {
            case .entryNotFound(let name):
                return "已保存的Wi-Fi记录中找不到「\(name)」"
            case .malformedArchive(let reason):
                return "已保存的Wi-Fi记录无法解析，请通过使用问题反馈导出诊断。（\(reason)）"
            }
        }
    }

    static let currentVersion = 2

    var version: Int
    var entries: [Entry]
    var selectedNetworkID: UUID?

    init(version: Int = SavedWiFiArchive.currentVersion,
         entries: [Entry] = [],
         selectedNetworkID: UUID? = nil) {
        self.version = version
        self.entries = entries
        self.selectedNetworkID = selectedNetworkID
    }

    // MARK: - 编解码

    init(data: Data) throws {
        do {
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601
            self = try decoder.decode(SavedWiFiArchive.self, from: data)
        } catch {
            throw Failure.malformedArchive(error.localizedDescription)
        }
    }

    func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(self)
    }

    // MARK: - 查询

    /// 按名称线性查找（`entry(for:)`）。同名取第一条。
    func entry(for name: String) -> Entry? {
        entries.first { $0.name == name }
    }

    /// 已选为连接网络的条目（`selectedNetwork`）。
    var selectedNetwork: Entry? {
        guard let id = selectedNetworkID else { return nil }
        return entries.first { $0.id == id }
    }

    /// 本次连接应使用的条目（`connectionEntry(currentNetwork:)`）：
    /// 传入当前网络名时按名称匹配（找不到即 nil，不静默回退）；
    /// 当前网络名为 nil 时回退到已选网络。
    func connectionEntry(currentNetwork: String?) -> Entry? {
        if let currentNetwork = currentNetwork, !currentNetwork.isEmpty {
            return entry(for: currentNetwork)
        }
        return selectedNetwork
    }

    // MARK: - 修改

    /// `save(name:password:now:)`：校验 → 同名替换（保留原 `id`）或追加（新 `UUID`）。
    @discardableResult
    mutating func save(name: String, password: String, now: Date = Date()) throws -> Entry {
        try WiFiConfigurationValidation.validate(name: name, password: password)
        if let index = entries.firstIndex(where: { $0.name == name }) {
            entries[index].password = password
            entries[index].updated = now
            return entries[index]
        }
        let entry = Entry(id: UUID(), name: name, password: password, updated: now)
        entries.append(entry)
        return entry
    }

    /// `selectNetwork(name:)`：把同名条目标记为已选；找不到抛 `Failure.entryNotFound`。
    mutating func selectNetwork(name: String) throws {
        guard let entry = entry(for: name) else {
            throw Failure.entryNotFound(name)
        }
        selectedNetworkID = entry.id
    }

    /// 删除同名条目；若删的是已选网络，同时清空选择。
    @discardableResult
    mutating func delete(name: String) -> Bool {
        guard let index = entries.firstIndex(where: { $0.name == name }) else { return false }
        let removed = entries.remove(at: index)
        if selectedNetworkID == removed.id {
            selectedNetworkID = nil
        }
        return true
    }

    // MARK: - 旧格式迁移

    /// `migrating(_:now:)`：旧格式是 `[String: String]`（名称 → 密码），逐项保存。
    static func migrating(_ legacy: [String: String], now: Date = Date()) throws -> SavedWiFiArchive {
        var archive = SavedWiFiArchive()
        for name in legacy.keys.sorted() {
            guard let password = legacy[name] else { continue }
            do {
                try archive.save(name: name, password: password, now: now)
            } catch {
                // 旧记录可能不满足当前校验（如过短的密码）：跳过，不阻断整个迁移。
                continue
            }
        }
        return archive
    }
}
