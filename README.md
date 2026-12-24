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
├── Protocol/   IAP2Frame.swift, IAP2Link.swift, IAP2ControlMessage.swift, IAP2MessageCatalog.swift
├── Crypto/     Hex.swift, TLV8.swift, KeySchedule.swift, ChannelCipher.swift, PairingCrypto.swift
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

**AirPlay 接收端**：`POST /command RTSP/1.0` + 二进制 plist；视频包 = 128 字节头（`[0..3]` payloadLen LE32、`[4]` type 0…5、`[8..15]` timestamp LE64）+ payload（尾 16B tag），ChaChaPoly AAD = 整段头；音频 = 标准 RTP + ChaChaPoly；HID 触摸报告 5 字节 + 描述符（36B 前缀 + X/Y 逻辑最大值 + `C0 C0`）。

## 实现边界

已实现且逐指令核对：帧编解码 / 链路参数 / 控制消息 / 控制流 / TLV8 / HKDF / 通道 cipher / 配对 nonce 与加解密 / RTSP 解析 / 视频头解析 / RTP / HID 描述符 / **Wi‑Fi 模块**（`CNCopyCurrentNetworkInfo` 只读名称、`0x5700→0x5701` 状态机与严格参数校验、钥匙串单条目 JSON 归档 `network-archive-v2` 与旧格式迁移）。详见 `docs/WIFI_MODULE.md`。

未纳入（需要设备或尚未坐实）：`CoreAccessories` 私有框架桥接、MFi SAP 的 AES-128-CTR 与证书库、SRP-6a 大数模幂、视频帧 nonce 的 12 字节拼装（`VideoFrameDecryptor.open` 要求调用方显式传入）、`0x1D01` 参数树逐字段取值、音频 nonce 精确构造、对端 iPhone 的真实 `0x5701` 响应与系统共享弹窗（需真机联调）。

## 免责声明

仅供安全研究与互操作性学习。仓库不包含原版 IPA 及其资源，不提供绕过授权或分发受版权保护内容的能力；请自备合法副本，勿用于商业用途或侵犯第三方权利。
