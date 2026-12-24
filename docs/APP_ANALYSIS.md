# iCarry 0.1.0-beta.1 (Build 193) IPA 逆向分析报告

> 样本：`D:\1\iCarry-0.1.0-beta.1-193.ipa`  
> 分析日期：2026-12-24  
> 分析方式：静态逆向（解包 + Mach-O / CodeSignature / dyld chained fixups / ObjC 元数据 / Swift 符号与反射元数据 / 字符串与反汇编），未运行、未修改原 IPA。

---

## 1. 结论速览

**iCarry 是一个以「iPhone / iPad 充当 CarPlay 接收端（车机显示屏）」为目标的原型应用**，通过 TrollStore 安装，在用户态完整实现了无线 CarPlay 所需的协议栈：iAP2 链路/认证/识别、HomeKit 风格 SRP 配对与加密、AirPlay 2 音视频接收（H.264 + Opus/PCM）、HID 触控回传、Wi-Fi 凭据配置与本地对等控制。

它**没有链接任何官方 CarPlay 框架**（无 `CarPlay.framework` / `CarPlayDashboard.framework`），而是：

1. 通过 `dlopen` 动态加载私有框架 `/System/Library/PrivateFrameworks/CoreAccessories.framework`，用 `NSClassFromString` / `NSSelectorFromString` + `class_getClassMethod` / `method_getTypeEncoding` 运行时核验并调用 `ACCTransportClient`；
2. 自研 iAP2 / AirPlay 2 / 配对加密协议栈，借助 `Network.framework`、`CryptoKit`、`VideoToolbox`、`AVFAudio` 完成传输与编解码；
3. 源码与上游项目为 **`https://github.com/Artist-x/iCarry`**（二进制内直接内含 GitHub、抖音、QQ 群与作者邮箱链接）。

符号表**完全未剥离**（44,619 个符号，其中 33,202 个属于 `iCarry` 模块），且 `LC_ENCRYPTION_INFO_64.cryptid = 0`（无 FairPlay 加密），连同 DWARF/STAB 源文件路径，可高保真还原出 199 个编译单元、26 个源码目录和 259 个 Swift 类型。

---

## 2. 基础信息与签名

| 项目 | 值 |
|---|---|
| IPA 大小 / SHA-256 | 15,697,143 B / `a46112ee280a7238f1a325ec48900c2b723c6bcac65310bad5a07f8f50964e0f` |
| Bundle ID | `dev.icarplay.mj889lxn4z.prototype` |
| 显示名 / 可执行文件名 | `iCarry` / `iCarry` |
| 版本 | `0.1.0` (Build `193`) |
| 架构 / 最低系统 / 设备 | `arm64` 单架构 / iOS 15.0+ / iPhone + iPad (`UIDeviceFamily [1,2]`) |
| 构建环境 | Xcode 26.6 (`17F113`), iOS 26.5 SDK (`23F81a`), BuildMachineOSBuild `25G72` |
| 编译路径 | `/Volumes/External SSD/Codex/Apple-Dev/Tools/iCarry-Config193/Build/...` |
| 源码根路径 | `/Volumes/External SSD/Codex/Apple-Dev/iOS/iCarPlay/iCarPlay/` |
| 加密状态 | `cryptid = 0`（未加密 / 可直接静态分析） |
| 签名方式 | **TrollStore 签名**：`application-identifier = TROLLTROLL.dev.icarplay.mj889lxn4z.prototype`，`com.apple.developer.team-identifier = TROLLTROLL`，CMS Signature 槽为空，无 `embedded.mobileprovision` |
| Entitlements | `application-identifier`, `com.apple.developer.team-identifier`, `get-task-allow = false`, `keychain-access-groups = [TROLLTROLL.dev.icarplay.mj889lxn4z.prototype]`；**无** `com.apple.developer.carplay-video` 等官方 CarPlay 授权 |
| 二进制 / UUID | 7,132,592 B / `52c914ec-c39f-38d7-ad11-57891cc2c548` |
| 包内文件 | `iCarry`、`Info.plist`、`PkgInfo`、`Assets.car` (14.58 MB)、2 张图标 PNG、`_CodeSignature/CodeResources`；**无 Frameworks / nib / storyboard / 本地化 .lproj**，UI 全 SwiftUI 代码构建 |
| 入口 | `0x100034e54`（`__TEXT` 偏移 `0x34e54`），`DYLD_CHAINED_FIXUPS` + `DYLD_EXPORTS_TRIE`，2,034 个导入绑定 |

### Info.plist 中的网络与隐私声明

| Key | 值 / 用途 |
|---|---|
| `NSBonjourServices` | `['_airplay._tcp']` — 浏览 AirPlay 设备 |
| `NSLocalNetworkUsageDescription` | 用于发现并连接 CarPlay 发送设备、接收画面和回传触控 |
| `NSFaceIDUsageDescription` | 用于验证设备身份后查看本机保存的 Wi-Fi 密码 |
| `NSMicrophoneUsageDescription` | 仅在作为显示端的 CarPlay 请求 Siri 或通话语音输入时使用麦克风 |
| `CFBundleIcons` | 主图标 `AppIconAuto` + 4 个可切换备用图标：`AppIconCarPlay` / `AppIconDark` / `AppIconLight` / `AppIconPurple` |
| `UIApplicationSceneManifest` | 单 Scene；另有 `PlayerOrientationSceneDelegate`（独立横屏播放窗场景） |
| 语言 | `CFBundleDevelopmentRegion = zh_CN`；界面文案为中文，i18n key 内嵌于二进制 |

---

## 3. 源码架构还原

符号表泄露的源码目录（26 个）与 199 个编译单元清晰呈现了分层架构：

| 层 | 目录 | 代表模块 |
|---|---|---|
| App 层 | `App/` | `iCarryApp`、`AppServices`、`SupportCrashCollector`、`DiagnosticFileStore`、`SupportFeedbackModel`、`DiagnosticsModel` |
| Core 协议层 | `Core/Protocol/` | `IAP2Frame`、`IAP2FrameCodec`、`IAP2LinkHandshake`、`IAP2LinkParameters`、`IAP2ControlChannel`、`IAP2ControlMessage` |
| Core 认证/配对 | `Core/Authentication/`, `Core/Pairing/` | `IAP2Authentication`、`SRPPairSetup`、`PairingSession`、`PairVerifySession`、`PairingTLV8`、`PairingIntegerMath`、`PairingMessageCrypto`、`PairingControlKeys` |
| Core 接收端 | `Core/Receiver/`, `Core/Session/` | `ReceiverBrowser`、`ReceiverProbeListener`、`ReceiverAdvertisement`、`ReceiverCapabilities`、`ReceiverSetupRequest`、`ReceiverCommandRequest`、`ReceiverDisplayConfiguration`、`EndpointSession`、`ConnectionRouter`、`SessionReportObserver` |
| Core 音视频 | `Core/Video/`, `Core/Audio/` | `AirPlayVideoPacketDecoder`、`AirPlayTimingPacket`、`H264AccessUnit`、`VideoFrameDecryptor`、`AudioRTPPacket`、`AudioPacketDecryptor`、`AudioSetupShape`、`AudioStreamConfiguration` |
| Core 输入 | `Core/Input/` | `HIDEventCommand`、`HIDTouchReport`、`HIDMediaReport`、`TouchGestureTracker`、`TouchReportQueue` |
| Core 传输/对等 | `Core/Transport/`, `Core/PeerControl/`, `Core/Diagnostics/` | `AccessoryTransport`、`CoreAccessoriesClient`、`SoftwareAccessoryTransport`、`PeerControlClient/Server/Socket/Decoder/Message`、`DiagnosticReport`、`SupportLogArchive` |
| Platform 适配 | `Platform/CoreAccessories/`, `Platform/Authentication/`, `Platform/Video/`, `Platform/Audio/`, `Platform/Network/`, `Platform/PeerConnection/`, `Platform/Session/`, `Platform/Vehicle/`, `Platform/Media/` | `ICPCoreAccessoriesProbe`、`ICPTransportClientAdapter`、`MfiSapSession`、`MfiSapAuthSetup`、`H264VideoRenderer`、`VideoSurfaceHost`、`OpusVoiceEncoder`、`MicrophoneAudioInput`、`WiFiConfigurationStore`、`SavedWiFiArchive`、`PeerTLSIdentity`、`IAP2CarPlayStartup` |
| Features UI | `Features/Home/`, `Features/Connection/`, `Features/Player/`, `Features/Settings/`, `Features/Shared/` | `HomeScreen`、`ConnectionGuideView`、`CarPlayPlayerView`、`SettingsView`、`GeneralSettingsView`、`DisplaySettingsView`、`VehicleSettingsView`、`DeveloperDiagnosticsView`、`LegacySettingsPopover` |

共还原 **259 个 Swift 类型**（48 class / ~150 struct / ~55 enum / 9 protocol），69 个 ObjC 类名（含 2 个手写 ObjC 类 + 55 个 Swift `@objc` 导出类）。

---

## 4. 核心技术栈与依赖

### 4.1 链接的系统框架（Load Commands）

| 分类 | 框架 |
|---|---|
| UI | `SwiftUI`, `UIKit`, `Combine`, `QuartzCore`, `CoreGraphics`, `CoreImage` |
| 音视频 | `AVFoundation`, `AVFAudio`, `CoreMedia`, `CoreVideo`, `VideoToolbox`, `MetricKit` |
| 安全与加密 | `CryptoKit`, `Security`, `LocalAuthentication` |
| 网络与系统 | `Foundation`, `CoreFoundation`, `SystemConfiguration`, `MessageUI`, `libobjc.A.dylib`, `libSystem.B.dylib`, `libc++.1.dylib` |
| Swift 运行时 | `libswiftCore`, `libswiftFoundation`, `libswiftNetwork`, `libswift_Concurrency`, `libswiftDispatch`, `libswiftOSLog`, `libswiftUIKit`（weak）等 |

### 4.2 关键运行时 API 绑定（dyld chained fixups，2,034 个）

- **密码学**：`CryptoKit` — `Curve25519.KeyAgreement.PrivateKey`、`Curve25519.Signing.PrivateKey`、`P256.Signing.PrivateKey`、`SymmetricKey`；`CCCrypt` (CommonCrypto，AES-CTR)；`dlsym` 动态解析 `CCCreateBigNum` / `CCBigNumFromData` / `CCBigNumByteCount` / `CCBigNumToData` / `CCBigNumAdd` / `CCBigNumMod` / `CCBigNumFree`（SRP 大数运算）；`SecItemAdd/CopyMatching/Update/Delete`、`SecCertificateCreateWithData/CopyData/CopyKey`、`sec_protocol_options_set_min_tls_protocol_version`。
- **网络**：`Network.framework` — `NWBrowser.Descriptor.bonjourWithTXTRecord`、`NWParameters.tls(tcp:)`、`NWProtocolTLS.Options`；`SystemConfiguration` — `CNCopyCurrentNetworkInfo`、`kCNNetworkInfoKeySSID`；`getifaddrs` / `freeifaddrs` / `getnameinfo` / `mach_continuous_time`。
- **视频**：`VTDecompressionSessionCreate` / `DecodeFrameWithOutputHandler` / `WaitForAsynchronousFrames` / `Invalidate`、`CMVideoFormatDescriptionCreateFromH264ParameterSets`、`AVSampleBufferDisplayLayer`、`kCVPixelBufferIOSurfacePropertiesKey`。
- **音频**：`AVAudioEngine`、`AVAudioConverter`、`AVAudioCompressedBuffer`、`AVAudioPlayerNode`、`AVAudioSession`（`CategoryPlayAndRecord` / `VoiceChat` / `setVoiceProcessingEnabled:`）。
- **动态与私有能力**：`dlopen` / `dlsym` / `dlclose`、`NSClassFromString` / `NSSelectorFromString`、`class_getClassMethod` / `class_getInstanceMethod` / `method_getTypeEncoding` / `signatureWithObjCTypes:`、`LAContext.evaluatePolicy:localizedReason:reply:`（Face ID）、`MFMailComposeViewController`、`MXMetricManager` / `MXDiagnosticPayload`。

---

## 5. 核心协议栈与关键机制

### 5.1 私有 CoreAccessories 框架桥接（最关键的绕行点）

由两个手写 Objective-C 类 `ICPCoreAccessoriesProbe` 与 `ICPTransportClientAdapter` 实现，配套 Swift 类 `CoreAccessoriesClient` / `SoftwareAccessoryTransport`。

加载与调用路径：

```
dlopen("/System/Library/PrivateFrameworks/CoreAccessories.framework")
  → NSClassFromString("ACCTransportClient")
  → +sharedClient
  → +createConnectionWithType:andIdentifier:
  → +createEndpointWithTransportType:andProtocol:andIdentifier:andDataOutHandler:forConnectionWithUUID:publishConnection:
  → -processIncomingData:forEndpointWithUUID:
  → -sendData:toEndpoint:error: (适配层封装)
  → -destroyEndpointWithUUID: / -destroyConnectionWithUUID:
```

运行时诊断字典键（`+[ICPCoreAccessoriesProbe inspect]` 返回）：`frameworkLoaded`、`classAvailable`、`loadError`、`sharedClientAvailable`、`connectionMethodAvailable`、`endpointMethodAvailable`、`dev.local.icarplay.transport`；对应 18 条中文错误提示（如「此系统未找到 CoreAccessories 框架」「系统方法签名与已核实版本不同」「系统拒绝了配件输入数据」）。

`_ICPValidateClientClass` / `_ICPValidateMethod` 会先用 `method_getTypeEncoding` 核对方法签名，避免不同 iOS 版本私有 API 变化导致崩溃——这是一个**带版本指纹校验的私有框架适配层**。ObjC 方法名中还出现 `setDelegateClass:`、`verifiedSecret`、`verifier` 等成员。

### 5.2 iAP2 协议栈（车机 ↔ iPhone 初始握手）

完整实现了 iAP2 over Bluetooth / Wi-Fi 的链路层与控制层：

- 帧编解码：`IAP2Frame`、`IAP2FrameCodec`、`IAP2LinkHandshake`、`IAP2LinkParameters`、`IAP2CodecError`、`IAP2StreamEvent`
- 认证与识别：`IAP2Authentication`、`IAP2Identification`、`IAP2IdentificationProfile`、`IAP2WiFiInformationExchange`
- 控制消息：`IAP2ControlChannel`、`IAP2ControlMessage`、`IAP2ControlStreamDecoder`
- 诊断日志中出现的关键 iAP2 命令码：`0x1D01`、`0x1D02` (`IdentificationAccepted`)、`0x1D03`、`0x4300`、`0x4301`、`0x5000`、`0x5700`、`0xAA04` (`AuthenticationFailed`)、`0xAA05` (`AuthenticationSucceeded`)；以及 `SYN` / `SYN-ACK` / `ACK` 链路握手标记。
- MFi 相关：`MfiSapSession`、`MfiSapAuthSetup`、`AccessoryIdentityArchive`、`BundledAccessoryIdentity`、`OfflineAccessoryIdentity`、`LocalAccessoryIdentityStore`、`AccessoryIdentityProvider`、`leaf-certificate.der`、`certificate.p7b`、`identity.pk8`。

### 5.3 配对与加密（HomeKit / AirPlay 风格）

- `SRPPairSetup`：内置 3072-bit SRP 安全素数（`FFFFFFFFFFFFFFFFC90FDAA2...FFFFFFFFFFFFFFFF`），通过 `CCBigNum*` 实现大数模幂。
- `PairingSession` / `PairVerifySession` / `PairingTLV8` / `PairingMessageCrypto` / `PairingControlKeys`：
  - 状态机：`awaitingRequest` → `awaitingChallenge` → `awaitingProof` → `proofAccepted` / `awaitingClientProof` → `clientProofAccepted` → `awaitingCertificate` → `awaitingVerifyProof` → `succeeded` / `rejected`；
  - TLV8 字段：`version`、`session`、`kind`、`deviceKind`、`audioOutput`、`begin`、`stop`、`ping`、`pong`；
  - 密钥派生标签：`Pair-Setup-Encrypt-Salt/Info`、`Pair-Setup-Controller-Sign-Salt/Info`、`Pair-Setup-Accessory-Sign-Salt/Info`、`Pair-Verify-Encrypt-Salt/Info`；
  - 加密流密钥：`Control-Write-Encryption-Key`、`Control-Read-Encryption-Key`、`Events-Read-Encryption-Key`、`Events-Write-Encryption-Key`、`DataStream-Output-Encryption-Key`、`DataStream-Input-Encryption-Key`。
- `PeerTLSIdentity`：Curve25519 / P256 签名、TLS 最低版本限制；服务标签 `dev.icarplay.peer-tls-verify`。

### 5.4 AirPlay 2 / RTSP 音视频接收

- RTSP 方法字面量：`OPTIONS`、`SET_PARAMETER`、`GET_PARAMETER`、`RECORD`、`TEARDOWN`、`POST /command RTSP/1.0`；头字段 `CSeq:`、`Content-Type: application/x-apple-binary-plist`、`Content-Length:`、`application/pairing+tlv8`、`Connection: close`、`501 Not Implemented`、`Internal Server Error`。
- 流参数：`dataPort`、`timingPort`、`timingProtocol`、`timingPeerInfo`、`timingPeerList`、`streams`、`outputports`、`mainScreen`、`mainAudio`、`duckAudio`/`unduckAudio`、`flushAudio`、`nightMode`、`setNightMode`、`limitedUI`、`setLimitedUI`、`phoneCall`、`speechMode`、`requestUI`/`showUI`/`stopUI`、`setUpStreams`/`tearDownStreams`、`modesChanged`、`updateFeedback`、`hidSetInputMode`、`hidSetReport`、`supportsRelay`。
- 视频：`AirPlayVideoPacketDecoder` → `VideoFrameDecryptor` (AES-CTR) → `H264AccessUnit` / `AVCDecoderConfiguration` → `H264VideoRenderer` (`VTDecompressionSession`) → `VideoSurfaceHost` / `VideoSurfaceView` (`AVSampleBufferDisplayLayer`)；提供 `display.strategy`、`display.customResolution`、`display.customFPS`、`display.resolutionPreset`、`display.targetFPS`、`debug.displayProfiles.*` 等可调参数，以及 `DeviceDisplayProfiles` 机型显示配置表。
- 音频：`AudioRTPPacket` → `AudioPacketDecryptor` → `CompressedAudioPlayer` / `AudioPlaybackStore` / `ReceiverAudioChannel`（`AVAudioConverter` + `AVAudioCompressedBuffer`）；麦克风侧 `MicrophoneAudioInput` → `OpusVoiceEncoder` → `PCM16AudioPacket` / `AudioPacketSealer`；`dev.icarplay.audio-receiver`、`dev.icarry.audio-session`、`dev.icarplay.audio-playback` 服务标识。
- 触控回传：`HIDTouchReport` / `HIDMediaReport` / `HIDEventCommand` / `TouchGestureTracker` / `TouchReportQueue`，设备身份 `iCarry Touchscreen`、`iCarry Media Buttons`。

### 5.5 设备发现、对等控制与 Wi-Fi 配网

| 服务 / 存储标识 | 说明 |
|---|---|
| `_airplay._tcp` | Info.plist 声明的 Bonjour 浏览服务 |
| `dev.icarplay.receiver-discovery` / `dev.icarplay.receiver-probe` | 接收端发现与探测 |
| `dev.icarplay.peer-control` / `dev.icarplay.peer-control-server` / `dev.icarplay.peer-tls-verify` | 对等控制通道与 TLS 校验 |
| `dev.icarplay.session-channels` / `dev.icarplay.connection.wifi` / `dev.icarplay.home-network` | 会话通道、Wi-Fi 连接、家庭网络 |
| `dev.icarry.accessory-identity.v1` / `iCarry.LocalIdentity.v1` | 本地配件身份持久化 |
| `dev.icarry.diagnostic-maintenance` | 诊断维护 |
| `dev.local.icarplay.transport` | CoreAccessories 传输标识 |

- `SavedWiFiArchive` / `WiFiConfigurationStore` / `WiFiConfigurationValidation` / `CurrentWiFiNetwork` / `HomeNetworkState` 负责保存与切换 Wi-Fi；`FaceID` 验证（`LAContext.evaluatePolicy:localizedReason:reply:`）后才允许查看本机保存的 Wi-Fi 密码，界面含 `wifi.captureCurrent`、`wifi.cancelCapture`、`savedNetworks`、`connection.savedNetworks`。
- 车辆信息：`updateVehicleInformation`、`vehicle.brandName`、`vehicle.drivingPosition`、`vehicle.rightHandDrive`、`iCarry Development` / `iCarry-Prototype` / `iCarry Wi-Fi Transport` / `iCarry Bluetooth Transport`。

### 5.6 诊断与隐私保护

- `SupportCrashCollector`、`DiagnosticFileStore`、`SupportLogArchive`、`VideoDiagnosticArchive`、`DiagnosticsModel`、`DiagnosticReport`：自动导出 JSON 文件如 `receiver-setup-local-latest.json`、`environment-latest.json`、`endpoint-latest.json`、`support-runtime-latest.json`、`receiver-discovery-latest.json`、`video-fps-latest.json`、`video-renderer-latest.json`、`audio-player-latest.json`、`renderer-summary.json`、`wifi-keychain-latest.json`、`support-launch-state.json`，前缀 `iCarry-Diagnostics-`。
- 命令行自检开关：`--verify-audio-once`、`--verify-accessory-once`、`--verify-video-renderer`、`--probe-saved-wifi`。
- 明确的脱敏策略：声明 `Application diagnostics only; no system-wide logs, media, WiFi passwords or authentication material.`，并用正则脱敏 PEM 私钥、证书、长 Base64、`password|passphrase|secret[:=]...`、IPv4、MAC 地址、`/private|Users|var|Volumes/...` 路径，替换为 `[redacted diagnostic material]`。
- 设置键（`NSUserDefaults`）：`connection.autoReconnect`、`connection.useCurrentNetwork`、`connection.receiverOnly`、`connection.autoStart`、`playback.autoPauseAndResume`、`playback.pauseOnDisconnect`、`playback.resumeOnReconnect`、`audio.output.remote`、`audio.output.local`、`display.*`、`vehicle.*`、`appearance.accent`、`debug.*`。

---

## 6. UI 与外部链接

- 纯 SwiftUI 实现，`HomeScreen` / `HomeView` / `ConnectionGuideView` / `CarPlayPlayerView` / `SettingsView` / `GeneralSettingsView` / `DisplaySettingsView` / `VehicleSettingsView` / `SavedNetworksView` / `WiFiSetupView` / `DeveloperDiagnosticsView` / `AboutSettingsView` / `PrivacyDataView` / `TermsOfUseView`。
- 兼容层：`CompatibleNavigationStack`、`CompatibleChange`、`CompatibleSymbol`、`CompatibleLabeledContent`、`CompatibleShareLink`、`LegacySettingsPopover`（适配 iOS 15+ 与 iOS 26 API）。
- 可切换主题与图标：`AppIconAuto` / `AppIconCarPlay` / `AppIconDark` / `AppIconLight` / `AppIconPurple`、`CarPlayHeroColor`、`CarPlaySettingsIcon`；`Assets.car` 内含 5 套 iconstack 与 `CarPlayStart.png` 等资源。
- 二进制内嵌外部链接：
  - `https://github.com/Artist-x/iCarry`
  - `https://v.douyin.com/2FiE92xSuUY/`
  - `https://qm.qq.com/q/sn1wAaV23C`
  - `mailto:artist-x@qq.com`
  - 版权串：`Artist-x 2026 iCarry v...`

---

## 7. 风险与合规提示

| 维度 | 观察 |
|---|---|
| 签名与分发 | TrollStore（`TROLLTROLL`）签名，绕过 App Store 审核与常规沙盒授权；**无法上架**，需越狱/TrollStore 环境安装，且依赖特定 iOS 版本的私有框架 ABI |
| 私有 API | 直接 `dlopen` `CoreAccessories.framework` 并调用 `ACCTransportClient`，属于 Apple 私有 API，版本升级极易失效；已通过签名指纹核验做兼容防护 |
| 隐私敏感度 | 读取本机保存的 Wi-Fi 密码（FaceID 保护）、获取 SSID/本地网卡信息、麦克风录音、本地网络扫描；诊断包若未正确脱敏可能含凭据，但代码中已内置较完整的正则脱敏 |
| 授权缺失 | 无 `com.apple.developer.carplay-video` 或任何 CarPlay 官方 entitlement；靠私有框架 + TrollStore 实现，与 Apple 官方 CarPlay 认证体系不兼容 |
| 供应链 | 内置配件证书/私钥文件引用（`leaf-certificate.der`、`identity.pk8`、`certificate.p7b`），二进制中未发现明文 PEM 私钥；未提供服务端后门或外部 C2 域名（除上述作者社交/反馈链接外无其它 URL） |

---

## 8. 分析产物索引

工作目录：`D:\WORK00\2026-12-24-11-47-06\reverse\`

| 文件 | 内容 |
|---|---|
| `unpacked/Payload/iCarry.app/` | 完整解包内容 |
| `entitlements.plist` | 从 CodeSignature 提取的权利 |
| `structure.txt` | 199 个编译单元 + 26 个源码目录 |
| `swift_types.txt` | 259 个还原的 Swift 类型 |
| `symbols_icarry.txt` | 33,202 个 iCarry 模块符号 |
| `symbols_all.txt` / `symbols_undefined.txt` | 44,619 / 10,698 个符号 |
| `bindings.txt` / `bindings_report.txt` | 2,034 个 dyld 真实导入绑定 |
| `objc___objc_classname.txt` / `objc___objc_methname.txt` | 69 个 ObjC 类名 / 801 个方法名 |
| `cstrings.txt` / `ustrings.txt` / `swift_reflstr.txt` / `swift_typeref.txt` | 708 / 18 / 1,717 / 4,897 条字符串元数据 |
| `icp_disasm.txt` | `ICPCoreAccessoriesProbe` / `ICPTransportClientAdapter` 等 ARM64 反汇编（2,176 行） |
| `analyze_codesig.py`, `extract_all.py`, `extract_structure.py`, `extract_types.py`, `disasm_icp.py` | 本次分析脚本，可复现 |

## 9. 后续可深入方向

1. 按 `swift_types.txt` 中的 `IAP2LinkHandshake` / `IAP2ControlMessage` / `SRPPairSetup` / `AirPlayVideoPacketDecoder` 定位符号地址，用 Capstone + 交叉引用还原完整状态机与包格式；
2. 从 `VideoFrameDecryptor` / `ControlChannelCipher` / `AudioPacketSealer` 反汇编提取 AES-CTR 的 IV/nonce 构造与密钥派生 `Info` 常量；
3. 若目标是复用其 CarPlay 接收能力，可直接参考上游开源仓库 `github.com/Artist-x/iCarry`（符号中已确认同源），无需从二进制还原全部逻辑；
4. 需为特定 iOS 版本适配时，重点复查 `ICPCoreAccessoriesProbe` 的私有方法签名指纹表。
