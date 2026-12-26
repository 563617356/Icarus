# Icarus

对 `iCarry-0.1.0-beta.1-193.ipa` 做**本机静态逆向**之后，按还原出的协议规格重建的可编译 Swift 工程。
原版上游仓库只有 README、没有代码，因此全部规格都来自 IPA 二进制的反汇编证据（见 `docs/`）。

Icarus 不包含原版二进制、资源文件或私有框架调用，只把可验证的协议层写成可读、可测试的 Swift 代码，并提供一个 SwiftUI 演示 App：

| 标签页 | 演示内容 |
| --- | --- |
| 帧解析 | 输入 hex → 解析 iAP2 链路帧（`FF 5A` 头 / control / 序列 / 双校验和 / 链路参数） |
| 控制消息 | 输入 hex → 拆分 `40 40` 控制消息与参数 TLV；展示已证实的消息 ID 目录 |
| 加密通道 | 输入共享密钥 → HKDF-SHA512 派生 → ChaChaPoly `seal → open` 往返；展示 10 组 salt/info |
| Wi-Fi | 读取当前 SSID（只读名称）、手动保存/选择/删除 Wi‑Fi 档案（钥匙串单条目归档）、iAP2 `0x5700 → 0x5701` 凭证交换状态机实验 |
| 关于 | 逆向结论、已实现项、未纳入项与免责声明 |

## 云编译（未签名 IPA）

推送到 `main` 或手动触发 **Actions → Cloud Build iOS**：

1. `macos-15` runner 安装 XcodeGen 并生成 `Icarus.xcodeproj`
2. 先编 iOS Simulator（编译检查），再编 iOS Device（`CODE_SIGNING_ALLOWED=NO`）
3. 打包 `Payload/Icarus.app` → `Icarus-unsigned.ipa`，同时保留 `Icarus-simulator.zip`
4. 作为 artifact 上传，并挂到 `ci-latest` 预发布

本地复现（macOS）：

```bash
brew install xcodegen
xcodegen generate
xcodebuild -project Icarus.xcodeproj -scheme Icarus -configuration Release \
  -sdk iphoneos -destination 'generic/platform=iOS' \
  -derivedDataPath build-device \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" build
```

## 目录

```
Icarus/
├── App/        IcarusApp.swift, RootView.swift
├── Protocol/   IAP2Frame.swift, IAP2Link.swift, IAP2ControlMessage.swift, IAP2MessageCatalog.swift,
│               NowPlayingSubscription.swift, IAP2CarPlayStartup.swift, IAP2IdentificationProfile.swift
├── Crypto/     Hex.swift, TLV8.swift, KeySchedule.swift, ChannelCipher.swift, PairingCrypto.swift,
│               AESCounterMode.swift, SRPGroup.swift, AccessoryIdentityArchive.swift
├── Transport/  CoreAccessoriesProbe.swift
├── AirPlay/    RTSPRequest.swift, VideoPacket.swift, RTPPacket.swift, HIDTouch.swift
├── WiFi/       CurrentWiFiNetwork.swift, WiFiConfigurationValidation.swift,
│               SavedWiFiArchive.swift, WiFiConfigurationStore.swift, IAP2WiFiInformationExchange.swift
└── UI/         FrameLabView.swift, MessageLabView.swift, CipherLabView.swift, WiFiLabView.swift, AboutView.swift
docs/
├── PROTOCOL_BLUEPRINT.md   协议逆向蓝皮书（逐指令证据）
├── WIFI_MODULE.md          Wi‑Fi 模块：0x5700/0x5701 状态机 + 钥匙串归档规则
└── APP_ANALYSIS.md         应用画像与 Mach-O / Swift 元数据逆向
```

## 协议规格速查

**iAP2 链路帧**（`IAP2FrameCodec`）

```
0   1   0xFF              SOF1
1   1   0x5A              SOF2
2   2   totalLength BE16  = payload.count + 10
4   1   control           0x80 同步请求 / 0xC0 链路参数帧
5   1   sequence
6   1   acknowledgement
7   1   sessionID
8   1   headerChecksum    = -(0xFF + 0x5A + lenHi + lenLo + ctl + seq + ack + sid) mod 256
9   N   payload           ≤ 0xFFF5
9+N 1   payloadChecksum   = -(Σ payload) mod 256
```

**iAP2 控制消息**（`IAP2ControlMessage`）

```
0      2   0x40 0x40
2      2   totalLength BE16 = 6 + Σ(4 + |value|)
4      2   identifier BE16
6      …   [ tlvLength BE16 (=4+|value|) │ paramID BE16 │ value ]*
```

`totalLength == 6` 表示无参数消息。控制流解码缓冲上限 `0x1FFFE`。

**已知消息 ID**：`0x1D00` 请求识别 / `0x1D01` 识别上报 / `0x1D02` 接受 / `0x1D03` 拒绝 / `0xAA04` 认证失败 / `0xAA05` 认证成功 / `0x5000` NowPlaying 订阅 / `0x5700` WiFi 请求 / `0x5701` WiFi 响应（参数 0 状态码、2 SSID ≤ 32B、3 passphrase ≤ 128B）/ `0x4300` CarPlay 可用性 / `0x4301` CarPlay 启动请求。

**密钥派生**（`KeySchedule`，HKDF-SHA512，32 字节）

| 用途 | salt | info |
| --- | --- | --- |
| 控制读 | `Control-Salt` | `Control-Read-Encryption-Key` |
| 控制写 | `Control-Salt` | `Control-Write-Encryption-Key` |
| 事件读 | `Events-Salt` | `Events-Read-Encryption-Key` |
| 事件写 | `Events-Salt` | `Events-Write-Encryption-Key` |
| 视频输出 | `Control-Salt` | `DataStream-Output-Encryption-Key` |
| 音频输入 | `Control-Salt` | `DataStream-Input-Encryption-Key` |
| Pair-Setup 加密 | `Pair-Setup-Encrypt-Salt` | `Pair-Setup-Encrypt-Info` |
| 控制器签名 | `Pair-Setup-Controller-Sign-Salt` | `Pair-Setup-Controller-Sign-Info` |
| 配件签名 | `Pair-Setup-Accessory-Sign-Salt` | `Pair-Setup-Accessory-Sign-Info` |
| Pair-Verify 加密 | `Pair-Verify-Encrypt-Salt` | `Pair-Verify-Encrypt-Info` |

**控制 / 事件通道**（`ChannelCipher`）：`length LE16 │ ciphertext │ tag16`，总长 `N + 18 ≤ 0x2000`；nonce = `counter LE64 ‖ 00000000`；读写计数器独立递增。

**配对消息**（`PairingMessageCrypto`）：nonce = 8 字节标签（如 `PS-Msg05`）`‖ 00000000`；ChaChaPoly 无 AAD；密文 = `ciphertext ‖ tag16`；TLV8 用 `0xFF` 续片。

**0x5000 NowPlaying 订阅**（`NowPlayingSubscription.request()`）：两个分组参数（外层 ID 0/1），组 0 属性 `[0,1,4,6,12]`、组 1 属性 `[0,2,7,16]`，组值 = 嵌套 `IAP2ControlMessage(id: 组号, parameters: 属性空值参数).encoded()` 去掉 6 字节头。

**0x4300 CarPlay 可用性**（`IAP2CarPlayStartup.availability(from:)`）：参数 ID 不可重复；参数 0 → `wired`、参数 1 → `wireless`（值必须恰为 1 字节且 ≤ 1，缺失为 nil）。

**0x1D01 识别上报**（`IAP2IdentificationProfile.message()`）：13 个基础参数（`0` 名称、`1` "iCarry-Prototype"、`2` "iCarry Development"、`3` 序列号、`4` "0.1.0"、`5` "1.0"、`6`/`7` 能力消息 ID 字节列表、`8` `00`、`9` `00 00`、`0x0C`/`0x0D` "en"、`0x10` 软件传输组）；`0x11` 蓝牙组（蓝牙地址 `XX:XX:XX:XX:XX:XX` 6 字节）与 `0x18` Wi‑Fi 传输组（`probesCarPlayStartup`）为可选追加。文本参数 = `UTF-8 + 0x00`，非空、无 NUL、≤ 128 字节；组值 = 嵌套 `IAP2ControlMessage(identifier: 0, …).encoded().dropFirst(6)`。列表 A = `AA01 AA03` +（nowPlaying `5000 5002`）（wifi `5700`）（carplay `4301`）；列表 B = `AA00 AA02 AA04 AA05` +（nowPlaying `5001`）（wifi `5701`）（carplay `4300`）。

**0x1D00 / 0x1D02 / 0x1D03 识别状态机**（`IAP2Identification.receive(_:authenticated:profile:)`）：`state: awaitingRequest(0) → awaitingResult(1) → accepted(2) / rejected(3)`，`rejectedFields: [UInt16]`。必须先 `authenticated == true`（否则 `unauthenticated`）。`0x1D00` 仅在 `awaitingRequest` 且 0 参数时接受 → 调 `profile.message()` 返回 `0x1D01` 并转 `awaitingResult`；`0x1D02` 仅在 `awaitingResult` 且 0 参数时 → `accepted`（否则 `unexpectedMessage` / `malformedResult`）；`0x1D03` 仅在 `awaitingResult`，每个参数 `value` 必须为空 `Data`、参数 `identifier` 不得重复（`Set(ids).count == ids.count`），通过后把 ID 列表写入 `rejectedFields` 并转 `rejected`，否则 `malformedResult`；其它 identifier → `unexpectedMessage`。四个失败文案（`LocalizedError`）与二进制字符串一致。

**MFi 身份归档**（`AccessoryIdentityArchive`）：`version` / `privateKeyDER` / `certificatePKCS7` / `validationLeafDER`；`encodedForStorage()` = `PropertyListEncoder` 二进制 plist；`decode(_:)` 限定 `1…0x20000` 字节，`bplist00` 前缀走 plist 解码、否则 JSON；`validated()` 要求 `version == 1`、私钥 `1…0x1000`、validationLeaf `1…0x4000`。

**MFi SAP 桥接**（`MfiSapAuthSetup` / `MfiSapSession` / `OfflineAccessoryIdentity`）：`MfiSapAuthSetup.response(to:identity:privateKey:)` @0x100066d10 —— 33 字节请求（模式 ∈ `{0x01,0x02,0x10}` + 32 字节 X25519 公钥）→ `Curve25519` ECDH 得 32 字节原始 `sharedSecret` → `message = serverPub ‖ clientPub` → `SHA256(message)` → `identity.certificateData()`（≤ 0xfa00）→ `identity.signChallenge(digest)`（恰 64 字节）→ `key = SHA1("AES-KEY"‖sharedSecret).prefix(16)`、`iv = SHA1("AES-IV"‖sharedSecret).prefix(16)` → `AESCounterMode.transform` → `body = serverPub ‖ BE32(cert.count) ‖ cert ‖ BE32(enc.count) ‖ enc`；`MfiSapSession`（actor：`identityFactory` / `result` / `handled`）`handle(_:)` 成功返回 `Reply(phase: "mfiResponseSent", statusCode: 200, close: false)`、失败返回 `Reply(body: empty, phase: "mfiFailed", statusCode: 500, close: true)`，`finish()` 重置并置 `handled = true`；`OfflineAccessoryIdentity`（`privateKey: SecKey` + `container: Data`）用 P256 DER 私钥 + `SecCertificate` 叶证书公钥校验、`SecKeyCreateSignature(kSecKeyAlgorithmECDSASignatureDigestX962SHA256)` 签 32 字节摘要并转 64 字节 raw；`AccessoryIdentityArchive.validated()` 返回 `OfflineAccessoryIdentity`。

**AirPlay 接收端**：`POST /command RTSP/1.0` + 二进制 plist；视频包 = 128 字节头（`[0..3]` payloadLen LE32、`[4]` type 0…5、`[8..15]` timestamp LE64）+ payload，ChaChaPoly AAD = 整段头； **视频帧 nonce** = `00 00 00 00 ‖ counter LE64`（`VideoFrameDecryptor{key, counter, invalidated}`：counter 每次成功 `+= 1`，`== UInt64.max` 或任一校验/解密失败 → `invalidated` 永久失败，AAD = 128B 头，ciphertext = `body.dropLast(16)`、tag = `body.suffix(16)`）；**音频 RTP** = 标准 RTP 头（12B）+ `ciphertext ‖ tag16 ‖ nonceTail8`，`nonce = 00 00 00 00 ‖ nonceTail8`、AAD = `header.dropFirst(4)`（即 timestamp BE32 ‖ 00 00 00 00），`AudioPacketDecryptor{key, acceptedNonces}` 以 nonce 去重防重放，`AudioPacketSealer{key, nonce, sequence, timestamp}` 生成 `[0x80, payloadType, seq BE16, ts BE32, 00 00 00 00]` 并递增三字段（payload ≤ 0x1000、`samples != 0`、payloadType bit7 必须为 0）；HID 触摸报告 5 字节 + 描述符（36B 前缀 + X/Y 逻辑最大值 + `C0 C0`）。

## 实现边界

已实现且逐指令核对：帧编解码 / 链路参数 / 控制消息 / 控制流 / TLV8 / HKDF / 通道 cipher / 配对 nonce 与加解密 / 0x5000 订阅构造 / 0x4300 可用性解析 / 0x1D01 识别上报（逐字段：3 个嵌套组 + 能力列表 + 蓝牙地址解析）/ 0x1D00·0x1D02·0x1D03 识别状态机（`IAP2Identification.receive`：认证前置、空参数校验、0x1D03 空值与 ID 去重 → `rejectedFields`）/ `IAP2IdentificationProfile.targeting(_:)`（复制档案并替换 `accessoryName` 为 `endpoint.name`；含 `RemoteReceiverEndpoint` / `PeerControlDescriptor` 建模）/ `0x4301` 启动请求（地址校验 + 无线/有线、compatibilityHints、includesWiredAddress 全部分支）/ SRP-6a 群常量（N、g=5）/ AES-128-CTR（`CCCrypt` ECB 单块生成密钥流，计数器字段拼装为中置信度）/ RTSP 解析 / 视频帧（128B 头 + nonce = `00000000‖counter_LE64` + invalidated 语义）/ 音频 RTP（8B nonceTail、AAD = header.dropFirst(4)、nonce 去重、sealer 状态机）/ HID 描述符 / **Wi‑Fi 模块**（`CNCopyCurrentNetworkInfo` 只读名称、`0x5700→0x5701` 状态机与严格参数校验、钥匙串单条目 JSON 归档 `network-archive-v2` 与旧格式迁移）/ `CoreAccessoriesProbe`（`+[ICPCoreAccessoriesProbe inspect]` 1:1：框架加载探测 + 6 个诊断键，仅探测不调用私有 API）/ `AccessoryIdentityArchive`（4 字段 Codable、二进制 plist 编码、`bplist00`·JSON 双解码、版本与尺寸自检）/ **MFi SAP 桥接**（`MfiSapAuthSetup.response` 全流程、`MfiSapSession` actor 状态、`OfflineAccessoryIdentity` 与 `AccessoryIdentityProvider` 协议）。详见 `docs/WIFI_MODULE.md`。

未纳入（需要设备或尚未坐实）：`ACCTransportClient` 实际连接/收发桥接、`PairingSession` 主体状态机（setup / verify / auth-setup 路由与 TLV 分派；目前仅重建 `Reply` 与 `PairingControlKeys`）、SRP-6a 大数模幂（原版 `PairingIntegerMath.calculate` 通过 `dlopen(NULL)` + `dlsym` 调用 CoreCrypto 私有 `CCBigNum*` 符号，未移植）、对端 iPhone 的真实 `0x5701` 响应与系统共享弹窗（需真机联调）。

## 免责声明

仅供安全研究与互操作性学习。仓库不包含原版 IPA 及其资源，不提供绕过授权或分发受版权保护内容的能力；请自备合法副本，勿用于商业用途或侵犯第三方权利。
