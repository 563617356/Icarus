# Icarus Wi‑Fi 模块（`Icarus/WiFi/`）

> 全部结论来自 `iCarry-0.1.0-beta.1-193.ipa` 的本机静态逆向（地址为模块 VA，`__TEXT` 基址 `0x100000000`）。
> 演示界面：App 的「Wi‑Fi」标签页（`Icarus/UI/WiFiLabView.swift`）。

## 1. 模块边界

| 文件 | 对应原版符号 | 职责 |
| --- | --- | --- |
| `CurrentWiFiNetwork.swift` | `CurrentWiFiNetwork.name()` @0x1001d8648 | 读取本机当前 SSID（**仅名称**） |
| `WiFiConfigurationValidation.swift` | `WiFiConfigurationValidation.validate(name:password:)` @0x1000b5338 | 名称 / 密码本地校验 |
| `SavedWiFiArchive.swift` | `SavedWiFiArchive` @0x1000b21f0 / 0x1000b2308 / 0x1000b2510 / 0x1000b2ecc / 0x1000b3004 / 0x1000b3144 / 0x1000b2a48 | JSON 归档数据模型与迁移 |
| `WiFiConfigurationStore.swift` | `WiFiConfigurationStore` @0x10014fb38 / 0x10014fd58 / 0x10015030c / 0x100150454 / 0x100150728 / 0x1001509b4 / 0x100151204 / 0x100151670 / 0x100151860 / 0x1001519c4 / 0x100151aac / 0x1001531d8 | 钥匙串单条目读写、诊断、发布状态 |
| `IAP2WiFiInformationExchange.swift` | `IAP2WiFiInformationExchange` @0x1000adba0 / 0x1000adc1c / 0x1000ae0e8 / 0x1000ae150 / 0x1000ae194 / 0x1000ada6c / 0x1000af280 | iAP2 `0x5700` / `0x5701` 状态机 |

原版里还有两条外部接线，本工程**未**搭（没有真实 `EndpointSession`）：

- `EndpointSession.transport` @0x10010e808 创建 `IAP2WiFiInformationExchange` 存入 `wifiInformation` 字段，`receiveControl` @0x10011dee8 分派 `0x5701` 并触发 `request`；
- `EndpointSession.queueStartupProbe` @0x100122d24 把 `takeNetworkCredentials()` 的返回值塞进 `IAP2CarPlayStartup.request(..., wireless:)`（`0x4301`）。

## 2. 三条输入路径

```
本机 Wi-Fi 名称（路径 A）              手动录入（路径 C）
CurrentWiFiNetwork.name()              WiFiSetupView.save()
  CNCopyCurrentNetworkInfo("en0")        → WiFiConfigurationValidation.validate
  [kCNNetworkInfoKeySSID]                │
        │ 仅名称，永远没有密码            │
        │                                  ▼
        │                        WiFiConfigurationStore.save / saveForConnection
        │                                  ▲
        │                                  │
        │              路径 B：iAP2 0x5700 → 对端 iPhone 同意 → 0x5701
        │              IAP2WiFiInformationExchange.request(authenticated:identified:)
        │              receive(0x5701) → takeNetworkCredentials()
        ▼                                  │
CurrentWiFiNetwork.name() → connectionCredentials(currentNetwork:) → 0x4301 wireless
```

关键结论：**「从系统获取并保存」拿到的密码来自对端 iPhone 的 `0x5701` 响应（系统弹窗同意后）**，不是从本机钥匙串 / 系统设置里读出来的；本机侧 `CNCopyCurrentNetworkInfo` 只能给出 SSID。

## 3. 协议规则（`IAP2WiFiInformationExchange`）

### 3.1 `0x5700` 请求

- 前置：`authenticated && identified && state == .idle`，否则 `Failure.prerequisitesMissing`
  （`tbz w0,#0` / `tbz w1,#0` / `ldrb w8,[x20]; cbz w8` @0x1000adbb0..0x1000adbc0）；
- 成功：`state = .awaitingResponse`，返回 `IAP2ControlMessage(identifier: 0x5700, parameters: [])`。

### 3.2 `0x5701` 响应

入口守卫（@0x1000adc3c..0x1000adc50）：`state == awaitingResponse` 且 `identifier == 0x5701`，否则 `Failure.unexpectedMessage`，**不修改 state**（`b.ne 0x1000add34` 分支跳过 `state = invalidResponse`）。

解析顺序（与反汇编一致）：

1. `fields = parameters.map { FieldShape(identifier: UInt16, length: Int) }`；
2. 参数 ID 去重后数量必须等于原数量，否则 `malformedResponse`；
3. `param 0`（状态码）必须存在且**恰好 1 字节**，否则 `malformedResponse`；
4. `parse(identifier: 2, maximum: 32)` → SSID；`parse(identifier: 3, maximum: 128)` → passphrase；
5. 读取状态码：
   - `0` → 继续；
   - `1` → `state = .declined`，正常返回；
   - `2` → `state = .unavailable`，正常返回；
   - 其它 → `state = .unknownStatus`，正常返回；
6. 状态码为 `0` 时要求 SSID 非空，否则 `malformedResponse`；通过后 `state = .available`，`hasNetworkName = true`，`hasPassphrase = (len > 0)`。

`parse(string:identifier:maximum:)`（@0x1000af280）：首条匹配参数；`len ≤ maximum`；**最后 1 字节必须是 `0x00`**；`dropLast(1)` 后不得含 `0x00`；UTF-8 解码失败也抛错。所以 SSID 实际内容 ≤ 31 字节、passphrase ≤ 127 字节。

任何 `malformedResponse` 都先把 `state` 置 `.invalidResponse` 再抛出（`0x1000adf30`）。

### 3.3 其它成员

| 成员 | 原版地址 | 语义 |
| --- | --- | --- |
| `requireAvailable()` | 0x1000ae0e8 | 仅 `available` 通过；`state ∈ 3…6` 时抛出的 Failure 与状态同名（declined / unavailable / unknownStatus / timedOut），其它抛 `unexpectedMessage` |
| `takeNetworkCredentials()` | 0x1000ae150 | 仅 `available` 返回 `WiFiNetworkCredentials`；取走后用 `movi v0.16b,#0; stp q0,q0,[x20,#0x10]` 擦掉内存明文 |
| `finish()` | 0x1000ae194 | `awaitingResponse → timedOut`，并清空明文字段 |
| `summary` | 0x1000adb3c | `state(1B) │ statusCode(1B) │ 1B │ hasNetworkName(bit24) │ hasPassphrase(bit32)` + `fields` |

`Failure.errorDescription` 文案（`0x1000ada6c` 内联字符串）：

| case | 文案 |
| --- | --- |
| `prerequisitesMissing` | 网络共享前的认证或识别尚未完成。 |
| `unexpectedMessage` | 收到与当前网络共享阶段不符的回复。 |
| `malformedResponse` | 系统网络共享回复格式无效。 |
| `sharingDeclined` | 未允许共享网络，连接已结束。可重试并确认共享，或先手动配置当前Wi-Fi。 |
| `networkUnavailable` | 系统未提供当前Wi-Fi信息，连接已结束。请确认已加入Wi-Fi，或手动配置当前网络后重试。 |
| `unknownStatus` | 系统返回无法识别的网络共享结果，连接已结束。请重试或手动配置当前Wi-Fi。 |
| `responseTimedOut` | 等待系统共享网络超时，连接已结束。请重试并确认共享，或手动配置当前Wi-Fi。 |

## 4. 钥匙串归档（`WiFiConfigurationStore` / `SavedWiFiArchive`）

| 项 | 值 | 证据 |
| --- | --- | --- |
| `kSecClass` | `kSecClassGenericPassword` | `query` @0x10015030c |
| `kSecAttrService` | `dev.icarplay.connection.wifi` | `.init` @0x10014fb38 常量 `0x10020a8d0` |
| `kSecAttrAccount` | `network-archive-v2`（旧：`configured-network`） | `0x10020a8f0` / `0x10020a910` |
| `kSecAttrAccessible` | `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` | `write` @0x1001509b4 |
| `kSecAttrSynchronizable` | `false`（不进 iCloud 钥匙串） | 同上 |
| 写入方式 | `SecItemUpdate`；返回 `-25300` 时 `SecItemAdd` | 同上 |
| 读取 | `SecItemCopyMatching` + `kSecReturnData` + `kSecMatchLimitOne`，`-25300` 视为无记录 | `read` @0x100150454 |
| 值 | `SavedWiFiArchive` 整体 JSON `Data` | `encoded()` @0x1000b21f0 |

`SavedWiFiArchive` 字段（与二进制 `CodingKeys` 符号一致）：

```json
{
  "version": 2,
  "entries": [
    { "id": "<UUID>", "name": "HomeLab", "password": "……", "updated": "2026-12-24T06:00:00Z" }
  ],
  "selectedNetworkID": "<UUID>"
}
```

行为要点：

- `save(name:password:now:)`：先校验；同名 → 更新密码与 `updated`（保留原 `id`）；否则追加（新 `UUID`）。
- `migrating(_:now:)`：旧账号 `configured-network` 里是 `[String: String]`（名称 → 密码），逐项迁移后回写新账号。
- `connectionEntry(currentNetwork:)`：当前网络名非空 → 按名匹配（找不到返回 `nil`，不回退）；为 `nil` → 回退 `selectedNetwork`。
- `selectNetwork(name:)`：找不到抛 `Failure.entryNotFound`。
- 删除只动本 App 归档：「不会删除系统Wi-Fi记录。」（原版文案）
- 失败诊断：`KeychainFailureRecord{capturedAt, operation, status, build}` → `Documents/Diagnostics/wifi-keychain-latest.json`（不含任何明文）；
  写失败置 `UserDefaults["support.keychainDiagnosticWriteFailed"] = true`。
- `reload()` 失败文案：归档损坏 → 「已保存的Wi-Fi记录无法解析，请通过使用问题反馈导出诊断。」；钥匙串状态按 `StoreFailure` 映射（访问失败 / 设备暂时无法访问 / 缺少钥匙串访问权限 / 不可用）。

### 存储失败状态映射

| `OSStatus` | `StoreFailure` | 文案 |
| --- | --- | --- |
| 归档解码失败 | `.corruptedArchive` | 已保存的Wi-Fi记录无法解析，请通过使用问题反馈导出诊断。 |
| `errSecMissingEntitlement`（-34018） | `.missingEntitlement` | 此安装包缺少钥匙串访问权限 |
| `errSecInteractionNotAllowed` / `errSecNotAvailable` | `.protectedDataUnavailable` | 设备暂时无法访问WiFi保存记录 |
| 其它非 0、非 `errSecItemNotFound` | `.accessFailed` | Wi-Fi保存记录访问失败 |

## 5. 与原版的差异（实现取舍）

| 项 | 原版 | Icarus 实现 | 理由 |
| --- | --- | --- | --- |
| `WiFiConfigurationValidation` 字符谓词 | 两个谓词函数（`0x1000a19b8` / `0x1000b5764`）逐字符过滤：名称/8…63 字节分支 → 可打印 ASCII（`0x20…0x7E`）；64 字节分支 → 十六进制字符 `0-9A-Fa-f`（`allSatisfy` 谓词 @0x1000b554c） | 可打印 ASCII / 十六进制 | 长度规则（名称 1–32、密码 8…63 或 **恰为 64**）由 `cmp` 立即数证实；字符集精确边界为中置信度 |
| JSON 日期策略 | `dateEncodingStrategy` 显式设置（具体值未取） | 编解码统一 `.iso8601` | 自洽往返；与旧版数据无关 |
| `version` 当前值 | 未逐字节核对 | `2`（对齐 `network-archive-v2`） | 见逆向报告置信度表 |
| `migrating` 中校验失败的旧条目 | 旧路径异常传播未完全展开 | 跳过该条，不阻断迁移 | 避免一条坏记录让整个归档不可用 |
| `networkName`（`@Published`） | 取值来源未完全展开 | 取「当前系统网络匹配到的条目名」 | 仅影响 UI 展示 |
| `0x5700` 发送时机 / `0x4301` 接线 | `EndpointSession` 内部控制循环 | 由演示界面手动触发 | 本工程没有真实传输层 |
| `CNCopyCurrentNetworkInfo` 可用性 | 原包无 `wifi-info` entitlement | 同（未添加能力声明） | 只复刻调用方式；真机可能返回 `nil` 属预期 |

## 6. 合规说明

- 本模块不读取、也不尝试读取系统保存的 Wi‑Fi 密码；`0x5701` 的语义依赖对端 iPhone 系统弹窗同意。
- 归档仅保存在本 App 的钥匙串访问组（`AfterFirstUnlockThisDeviceOnly`，不参与同步），不写入日志或诊断文件；明文只在 `available → takeNetworkCredentials()` 之间驻留内存。
