# iCarry 协议逆向蓝皮书（本机 IPA 二进制深度还原）

> 目标：`iCarry-0.1.0-beta.1-193.ipa` → `Payload/iCarry.app/iCarry`（arm64 Mach-O，7,132,592 B）
> 方法：**完全基于本机二进制**（未使用任何上游源码；`github.com/Artist-x/iCarry` 仓库仅 README）。
> 证据链：符号表（44,619 项）→ Swift 类型字段元数据（430 类型）→ Capstone 反汇编（1,150 个函数文件）→ 逐指令核对常量/位移/调用目标。
> 本报告所有「已证实」条目均给出函数地址或符号，可对照 `reverse/disasm/*.asm` 复核。

---

## 0. 结论速览（TL;DR）

| 层 | 结论 | 证据 |
|---|---|---|
| 链路帧 | `FF 5A │ len(BE16, 含头尾) │ ctl(1) │ seq(1) │ ack(1) │ sid(1) │ hdrCksum │ payload │ payloadCksum`，总长 = payload + 10，payload ≤ 0xFFF5 | `IAP2FrameCodec.encode` @0x1000a60b4 |
| 校验 | 反码和：所有被校验字节（含 `0xFF+0x5A` 带来的 `0x59`）之和 + 校验字节 ≡ 0 (mod 256) | `IAP2FrameCodec.checksum` @0x1000a641c |
| 控制消息 | `40 40 │ totalLen(BE16=6+Σ) │ identifier(BE16) │ Σ[ tlvLen(BE16=4+|v|) │ paramId(BE16) │ value ]` | `IAP2ControlMessage.encode/data` @0x1000a3524 / 0x1000a5258 |
| 已证实消息 ID | `0x1D00` 识别请求 / `0x1D01` 识别上报 / `0x1D02` 接受 / `0x1D03` 拒绝 / `0xAA04` 认证失败 / `0xAA05` 认证成功 / `0x5000` NowPlaying 订阅 / `0x5700` WiFi 请求 / `0x5701` WiFi 响应 / `0x4300` CarPlay 可用性 / `0x4301` CarPlay 启动请求 | 各构造函数 `mov w0,#0x…` + 字符串 `0x%04X` 模板 |
| 配对 | HomeKit 风格 TLV8（`type/len`，0xFF 分片），SRP-6a 3072-bit（RFC 3526 群），Curve25519 签名，ChaCha20-Poly1305 密封 | `PairingTLV8` / `SRPPairSetup` / `PairingMessageCrypto` |
| 密钥派生 | HKDF-SHA512，3 组 `Control-*` / `Events-*` / `DataStream-*` + 4 组 `Pair-*-Salt/Info` | `PairVerifySession.videoOutputKey/audioInputKey/eventKeys` |
| 控制/事件通道 | ChaCha20-Poly1305；帧 = `[len LE16][ciphertext][tag16]`（总长 len+18）；nonce = `counter_LE64 ‖ 00 00 00 00`，读写独立计数器 | `ControlChannelCipher.open/seal/nonce` |
| AirPlay 2 接入 | iPhone 作客户端发起 `POST /command RTSP/1.0` + `application/x-apple-binary-plist`；iCarry 作接收端解析请求、回二进制 plist + 事件通道 | `ReceiverRequestHead/Decoder`、字符串模板 |
| 视频 | 128 B 头（`[0..3]=payloadLen LE32`，`[4]=type 0..5`，`[8..15]=timestamp LE64`）+ 密文；ChaChaPoly，AAD = 128 B 头，tag = 末尾 16 B | `AirPlayVideoPacketDecoder.append`、`VideoFrameDecryptor.open` |
| 音频 | 标准 RTP（V=2、CSRC、扩展头、填充位均处理），ChaChaPoly 封装；`AudioPacketSealer.seal` 生成 RTP 头并递增 seq | `AudioRTPPacket.init`、`AudioPacketDecryptor.open` |
| 触摸注入 | 5 字节 HID 报告；描述符 = 静态前缀 + `09 30 26 (w-1) 81 02` + `09 31 26 (h-1) 81 02` + 静态后缀 | `HIDTouchReport.data/descriptor` |
| MFi 认证 | AES-128-CTR（CommonCrypto `CCCrypt` ECB 块生成密钥流）+ AccessoryIdentity 证书链 | `MfiSapAuthSetup.response`、`AESCounterMode.transform` |

---

## 1. 协议栈全景

```
┌───────────────────────────────────────────────────────────────────────┐
│ 应用层    NowPlaying / 触摸 HID / 媒体按键 / 屏幕请求 / 车辆配置          │
├───────────────────────────────────────────────────────────────────────┤
│ AirPlay2  ReceiverRequestDecoder(HTTP/RTSP-ish 请求)                   │
│           ReceiverSetupRequest / ReceiverCommandRequest(二进制 plist)  │
│           AirPlayVideoPacketDecoder + VideoFrameDecryptor(ChaChaPoly)  │
│           AudioRTPPacket + AudioPacketDecryptor/Sealer(ChaChaPoly)     │
│           ReceiverEventChannel(ControlChannelCipher + Events keys)     │
├───────────────────────────────────────────────────────────────────────┤
│ iAP2 控制 IAP2ControlMessage(TLV) / IAP2ControlStreamDecoder           │
│           IAP2ControlChannel(seq / 重传 / 超时窗口)                     │
│           IAP2Identification / CarPlayStartup / WiFiInformationExchange│
├───────────────────────────────────────────────────────────────────────┤
│ iAP2 链路 IAP2FrameCodec(FF 5A …) / IAP2StreamDecoder / LinkHandshake   │
│           IAP2LinkParameters(10B 头 + 3B/会话项)                       │
├───────────────────────────────────────────────────────────────────────┤
│ 安全层    SRPPairSetup / PairingTLV8 / PairingMessageCrypto            │
│           PairVerifySession(HKDF-SHA512) / MfiSapAuthSetup(AES-CTR)    │
│           ControlChannelCipher(ChaCha20-Poly1305)                      │
├───────────────────────────────────────────────────────────────────────┤
│ 承载      CoreAccessories 私有框架(ACCTransportClient) / NWConnection  │
│           iCarry 自身 TLS 对等控制(PeerControl, Curve25519+SecCert)     │
└───────────────────────────────────────────────────────────────────────┘
```

角色定位（由代码结构判定）：
- **iCarry = 车机侧（accessory / receiver）**：`ReceiverAdvertisement`、`ReceiverCapabilities`、`ReceiverEventChannel`、`ReceiverSetupRequest`、`PairingSession` 的服务端（`SRPPairSetup` 里有 `verifier`）。
- **iPhone = 控制器（controller / sender）**：主动发起识别 `0x1D00`、发起配对、发起 `POST /command`、推流。

---

## 2. iAP2 链路层

### 2.1 帧格式（已证实，字节级）

`IAP2Frame` 字段：`control: UInt8, sequence: UInt8, acknowledgement: UInt8, sessionID: UInt8, payload: Data`
（符号 `IAP2Frame.init(control:sequence:acknowledgement:sessionID:payload:)` @0x1000a5a20；`IAP2StreamDecoder.append` @0x1000a67c4 从 `frame[4..7]` 依次取出这 4 个字节）

```
偏移  长度  字段
0     1     0xFF            SOF1
1     1     0x5A            SOF2
2     2     totalLength(BE16)  帧总长 = payloadLen + 10（含头 9B + 尾校验 1B）
4     1     control         帧类型/控制字
5     1     sequence        本端发送序号
6     1     acknowledgement 累计确认号
7     1     sessionID       会话 ID
8     1     headerChecksum  = 0 - (0x59 + len_hi + len_lo + control + seq + ack + sid) & 0xFF
9     N     payload
9+N   1     payloadChecksum = 0 - (Σpayload) & 0xFF
```

编码函数实际指令（`0x1000a6200` 起）：
```
mov  w8,#0x5aff ; strh w8,[x0,#0x20]        → 写入 0xFF 0x5A（小端半字）
strb (total>>8),[x0,#0x22] ; strb total,[x0,#0x23]
strb ctl,[x0,#0x24] ; strb seq,[x0,#0x25] ; strb ack,[x0,#0x26] ; strb sid,[x0,#0x27]
w8 = ctl+seq+ack+sid+len_lo+len_hi
mov  w9,#-0x59 ; sub w8,w9,w8 ; strb w8,[x0,#0x28]   → 头校验
```
约束与边界：
- `payloadLen ≤ 0xFFF5`（否则抛 `IAP2CodecError.payloadTooLarge`），因为总长必须装进 16 位；
- 最小合法帧长 9（无 payload 时 total=10，解码器对 `total<9` 直接判 `invalidLength`）；
- 头部校验失败 → `invalidHeaderChecksum`；尾部校验失败 → `invalidPayloadChecksum`；
- 缓冲上限 `IAP2StreamDecoder.maximumBufferedBytes`（超限报 `bufferLimitExceeded`）。

### 2.2 解码器扫描策略（`IAP2StreamDecoder.append` @0x1000a67c4）

1. 缓存字节流，查找 `0xFF`；
2. 下一字节判定：`0x5A` = 链路数据帧（进入上面的解析）；`0x5D`/`0x55` 类探测序列单独走 `IAP2StreamEvent.detection` 分支；
3. 从缓存读 `len`，校验 `len≥9`、`len+offset ≤ buffer`、头校验、`total = 9 + payloadLen`；
4. 校验通过则构造 `IAP2Frame` 并产出 `IAP2StreamEvent.frame`。

### 2.3 链路协商（`IAP2LinkHandshake`）

状态机：`idle → detecting → synchronizing → established`（异常分支 `failed / stopped`）。

| 步骤 | 动作 | 证据 |
|---|---|---|
| 探测 | `start()` 写入静态探测序列 `IAP2FrameCodec.detection`（`__data 0x10029fea0`，二进制内 `…06 00 … 0c 00 … FF 55 02 00 EE 10 00 00`，含 `0xFF 0x55` 魔数） | 函数 @0x1000a5fa4 |
| 同步请求 | `synchronize()` 发送 `control=0x80, seq=0, ack=0, sid=0, payload=IAP2LinkParameters.encoded()` | `IAP2LinkHandshake.synchronize` |
| 对端参数 | `receive()` 判定 `control == 0xC0` 视为链路参数帧，解析并比对 `sessionID / peerSequence` | `IAP2LinkHandshake.receive` @0x1000aaac0（`cmp x8,#0xc0`）|
| 结果 | 产出 `Action.send / .established / .failed`；失败枚举 `timeout / peerReset / invalidPeerParameters` | `IAP2LinkHandshake.Action` |

### 2.4 链路参数 `IAP2LinkParameters`（@0x1000ab8bc `encoded()`）

结构字段：`outstandingPackets, maximumPacketLength, retransmissionMilliseconds, acknowledgementMilliseconds, retransmissions, cumulativeAcknowledgements, sessions: [Session{identifier, type, version}]`

编码校验（`encoded()` 开头的空/范围检查，逐条对应失败分支）：
- 字节 0 必须非 0（版本号，写入时固定填 `0x01`）；
- 第 2 个字段非 0；`maximumPacketLength ≥ 9`；
- `sessions` 中每一项的首字节（type）必须非 0，且去重后数量一致（`invalidSessions`）；
- 长度约束：`(len - 10) % 3 == 0`（解码端校验）。

线格式（实测偏移）：

```
偏移  长度  内容
0     1     0x01               版本
1     1     outstandingPackets
2     2     maximumPacketLength (BE16)
4     2     retransmissionMilliseconds (BE16)
6     2     acknowledgementMilliseconds (BE16)
8     1     retransmissions
9     1     cumulativeAcknowledgements
10    3×n   Session 项：type(1) │ version(1) │ identifier(1)
```

---

## 3. iAP2 控制消息层

### 3.1 消息格式（`IAP2ControlMessage` 字段：`identifier: UInt16, parameters: [Parameter{identifier:UInt16, value:Data}]`）

```
偏移  长度  字段
0     2     0x40 0x40           魔数（解码入口逐字节比较 0x40/0x40）
2     2     totalLength(BE16)   整条消息长度 = 6 + Σ(4 + |value_i|)
4     2     identifier(BE16)    控制消息 ID
6     …     参数 TLV 序列：
              tlvLen(BE16) = 4 + |value|
              paramId(BE16)
              value (|value| 字节，可为空；空值参数 tlvLen=4)
```

解码约束（`IAP2ControlMessage.data` @0x1000a5258）：
- 长度 < 6 → `malformed`；
- `[0]!=0x40 || [1]!=0x40` → `malformed`；
- `BE16@2 != 数据长度` → `malformed`；
- `tlvLen < 4` 或 `tlvLen > 剩余` → `malformed`；解析越界 → `malformed`；单参数 > 0xFFF5 → `tooLarge`；
- 特例：`totalLength == 6` 表示「仅 identifier、无参数」的消息（如 `0x5000` 订阅、`0x1D02` 接受）。

### 3.2 控制流解码（`IAP2ControlStreamDecoder.append` @0x1000a47a0）

- 把新到字节追加到 `buffer`，缓冲上限 `0x1FFFE`（131,070 B），超过直接抛错（防内存膨胀）；
- 循环：缓冲 < 6 停止；读 `0x40 0x40`、`totalLen`，校验长度一致后切出整条控制消息，剩余继续；
- 一条帧的 payload 中可以串联多条控制消息，由该解码器顺序拆分。

### 3.3 控制通道调度（`IAP2ControlChannel`）

字段：`sessionID, hasPendingPacket, transmissionID, localSequence, peerSequence, maximumPayload, maximumTransmissions, transmissions, closed, pending, queue, decoder`

- `enqueue(messages:)`：消息 → `Data` 切片，按 `maximumPayload` 分片入队（超过 `maximumPacketLength-?` 时拆分）；
- `sendNext()`：取当前 `transmissionID/transmissions` 生成待发包；未确认时按 `maximumTransmissions` 限次重试；
- `receive(frame:)` → `Result{packets, messages, duplicate, outOfOrder}`：用 `sequence/acknowledgement` 判重、排序并回 ACK；
- `timeout()`：重传超时（对应 `ChannelError.timeout / queueFull / unsupportedSession / invalidPacketLimit / closed`）。

### 3.4 已证实的控制消息 ID 表

| ID | 方向 | 语义 | 参数 | 证据 |
|---|---|---|---|---|
| `0x1D00` | iPhone→iCarry | 请求识别（Identification Request） | 无 | `IAP2Identification.receive`（状态 `awaitingRequest` 时只接受它，且要求 0 参数）|
| `0x1D01` | iCarry→iPhone | 识别上报（Identification Information） | 见 §3.5 | `IAP2IdentificationProfile.message` @0x1000a9638 `mov w0,#0x1d01` |
| `0x1D02` | iPhone→iCarry | 识别被接受 | 无 | `receive` `mov w9,#0x1d02` → state 置 `accepted` |
| `0x1D03` | iPhone→iCarry | 识别被拒绝 | 被拒字段 ID 列表（UInt16） | `receive` `mov w9,#0x1d03`，读取参数数组 |
| `0xAA04` | — | 认证失败（AuthenticationFailed） | — | 字符串表 `0xAA04 AuthenticationFailed`（诊断格式化 `0x%04X`）|
| `0xAA05` | — | 认证成功（AuthenticationSucceeded） | — | 字符串表 `0xAA05 AuthenticationSucceeded` |
| `0x5000` | iCarry→iPhone | NowPlaying 订阅 | 2 个分组参数（paramId 0 / 1，见 §3.6） | `NowPlayingSubscription.request` @0x1000b0efc |
| `0x5700` | iCarry→iPhone | 请求分享 WiFi 凭证 | 无 | `IAP2WiFiInformationExchange.request` @0x1000adc10 |
| `0x5701` | iPhone→iCarry | WiFi 凭证响应 | `0x0000` 状态码(1B) / `0x0002` SSID(≤32B) / `0x0003` passphrase(≤128B) | `receive` 中 `parse(id:2,max:0x20)`、`parse(id:3,max:0x80)` |
| `0x4300` | iPhone→iCarry | CarPlay 可用性（wired/wireless） | 见 §6.2 | `IAP2CarPlayStartup.availability` @0x1000a09b4 |
| `0x4301` | iCarry→iPhone | CarPlay 启动请求 | 地址/端口/设备标识/无线/兼容性提示/公钥… | `IAP2CarPlayStartup.request` @0x1000a9600 区段 `mov w0,#0x4301` |

### 3.5 识别上报 `0x1D01`（`IAP2IdentificationProfile.message` @0x1000a7538）— 已逐字段还原

`IAP2IdentificationProfile` 6 字段（反射元数据）：`serialNumber, accessoryName, requestsNowPlayingUpdates, requestsWiFiInformation, probesCarPlayStartup, bluetoothIdentifier`（偏移 0x00 / 0x10 / 0x20 / 0x21 / 0x22 / 0x28）。

**顶层 `IAP2ControlMessage(identifier: 0x1D01, parameters:)` —— 13 个基础参数（按构建顺序）：**

| # | paramID | 值 | 证据 |
|---|---|---|---|
| 0 | `0x00` | 文本 `accessoryName`（`self+0x10`） | `ldp x1,x2,[x8,#0x10]` @0x1000a7988 |
| 1 | `0x01` | 文本 `"iCarry-Prototype"` | 常量字面量 @0x1002074c0（count 16） |
| 2 | `0x02` | 文本 `"iCarry Development"` | 常量字面量 @0x1002074e0（count 18） |
| 3 | `0x03` | 文本 `serialNumber`（`self+0x00`） | `ldp x1,x2,[x8]` @0x1000a7a5c |
| 4 | `0x04` | 文本 `"0.1.0"` | small-string `0x30_2e312e30`、count 5 |
| 5 | `0x05` | 文本 `"1.0"` | small-string `0x00302e31`、count 3 |
| 6 | `0x06` | 字节串列表 A：`AA01 AA03` +（nowPlaying → `5000 5002`）+（wifi → `5700`）+（carplay → `4301`） | 静态 `[UInt8]` 对象 @0x10029ff00 / 0x1002a0118 / 0x1002a00e8 / 0x1002a00b8，`Data` 逐段 append |
| 7 | `0x07` | 字节串列表 B：`AA00 AA02 AA04 AA05` +（nowPlaying → `5001`）+（wifi → `5701`）+（carplay → `4300`） | 静态 `[UInt8]` @0x10029ff30 / 0x1002a0088 / 0x1002a0058 / 0x1002a0028 |
| 8 | `0x08` | 固定 1 字节 `00` | 静态 `[UInt8]` @0x10029ff60 |
| 9 | `0x09` | 固定 2 字节 `00 00` | 静态 `[UInt8]` @0x10029ff90 |
| 10 | `0x0C` | 文本 `"en"` | small-string `0x6e65`、count 2 |
| 11 | `0x0D` | 文本 `"en"` | 同上 |
| 12 | `0x10` | 嵌套组「软件传输」（见下） | 组数据 = 嵌套消息 `encoded().dropFirst(6)` |

**嵌套分组参数**（组值 = `IAP2ControlMessage(identifier: 0, parameters: 子参数).encoded()` 去掉 6 字节消息头，`Data.dropFirst(6)` @0x100037708）：

| 外层 ID | 何时出现 | 子参数 |
|---|---|---|
| `0x10` | 总是 | `0:[00 00]`、`1:"iCarry Software Transport"`（@0x1002074a0）、`2:空`；`probesCarPlayStartup` 为真时再追加 `3:[01]`、`4:空`（`ldrb w25,[x20,#0x22]; tbz` @0x1000a7668） |
| `0x11` | `bluetoothIdentifier` 非空 | `0:[00 02]`、`1:"iCarry Bluetooth Transport"`（@0x100207520）、`2:空`、`3:Data(6 字节蓝牙地址)` |
| `0x18` | `probesCarPlayStartup` 为真 | `0:[00 03]`、`1:"iCarry Wi-Fi Transport"`（@0x100207500）、`2:空`、`4:空`（**没有 3**） |

**文本参数编码 `text(_ id: UInt16, _ value: String)` @0x1000a96f4：**
- `value` = `UTF-8 字节 + 0x00`（先 `Data(string.utf8)`，再追加静态 `[0x00]` @0x1002a0218，`append(contentsOf:)` @0x1001ff77c）；
- 校验失败一律 `IAP2Identification.Failure.invalidProfile`（tag 3）：空串（`cbz x24`）、含 NUL 字节（`contains(where: $0 == 0)`，谓词 @0x1000a19b8）、UTF-8 长度 > `0x80`（`cmp x24,#0x80; b.gt`）。

**蓝牙地址解析**（`@0x1000a8b1c–0x1000a8e60`）：`split(separator: ":", omittingEmptySubsequences: false)`（分隔符 `0x3A`，`maxSplits = Int.max`）→ 必须恰 6 段、每段 UTF-8 长度 2 → 逐段 `UInt8(_:radix: 16)`(@0x10007e7f4) → 6 字节；不满足 → `invalidProfile`。

**默认值**：`VehicleText.defaultName` 全局变量 @0x10021d448 = small-string `"iCarry"`。

### 3.6 NowPlaying 订阅 `0x5000`（@0x1000b0e1c）

- 消息体：无顶层参数，仅 identifier `0x5000`；
- 内部两个分组参数 `group(id: 0, attributes: …)` 与 `group(id: 1, attributes: …)`；属性 ID 列表来自静态数组（`__data 0x1002a0538` / `0x1002a0570`，运行时 `swift_initStaticObject` 初始化）；
- 状态机 `NowPlayingPlaybackState{status, player, media, queueIndex, descriptors}` 负责解析后续 NowPlaying 通知：`apply(message:)` 按组偏移读取 `player / media / queueIndex`，字段缺失时回落默认（字符串表里有 `playerChanged / mediaChanged / invalidIdentity / missingBefore / missingAfter` 等诊断）。

---

## 4. 配对、认证与密钥派生（HomeKit 风格）

### 4.1 TLV8（`PairingTLV8` @0x1000761a8 encode / 0x100075a2c decode）

```
项：type(1B) │ length(1B) │ value(length)
```
- `length == 0xFF` 表示**分片续传**（编码端把 >255 字节的 value 切成若干 255 字节块，前缀 `0xFF` 标记，最后一段用真实剩余长度）；
- 解码：按序读 `(type,len)` 合并同类项；重复的**非续接**同类型字段 → `duplicateField`；越界 → `malformed`；单字段过大 → `tooLarge`；
- 字段上限 `0x30`（解码缓冲/字段数组容量阈值，见 `mov w1,#0x30`）。

### 4.2 配对消息加密 `PairingMessageCrypto`

- `nonce(_ text: String) -> ChaChaPoly.Nonce` @0x10006f384：
  - 要求 `text.utf8.count == 8`（`cmp x0,#8`），否则 `Failure.invalidNonce`；
  - `nonce = Data(text.utf8) ‖ 00 00 00 00`（常量 `0x100217ac0`：12 个零 + Swift 内联 Data 头，取前 4 字节补零），即 HomeKit 的 `"PS-Msg05"` / `"PV-Msg04"` 这类 8 字符标签 → 12 字节 nonce；
- `seal(plaintext, key, nonce)` / `open(ciphertext, key, nonce)` @0x10006f1d8 / 0x10006f6ac → `ChaChaPoly.seal/open`，**无 AAD**；`open` 失败 → `Failure.truncatedMessage / invalidNonce`。

配对 TLV 字段布局（由 `PairingRequestShape{length, setup, command, authSetupMode, contentType, fields, pairingState, pairingMethod}` 与解码分派印证）：

| TLV type | 含义 | 备注 |
|---|---|---|
| `0x00` | `kTLVType_Method` | `setup`（配对建立）/ `verify`（配对验证）/ `auth-setup`（MFi 认证）… |
| `0x01` | `kTLVType_Identifier` | 设备标识 |
| `0x03` | `kTLVType_PublicKey` | Curve25519 公钥（32B） |
| `0x04` | `kTLVType_Proof` | SRP M1/M2 / 验证证明 |
| `0x05` | `kTLVType_Nonce` | 16B 随机数（配对哈希盐） |
| `0x06` | `kTLVType_EncryptedData` | ChaChaPoly 加密的子 TLV |
| `0x07` | `kTLVType_State` | `pairingState`（M1..M6 / 握手序号）|
| `0x09` | `kTLVType_Signature` | Ed25519 签名 |
| `0x0B` | `kTLVType_Separator` | 辅助 |
| `0x0C` | `kTLVType_Certificate` | X.509 证书（MFi）|
| `0x12`/`0x10` | `kTLVType_Flags` / `kTLVType_Error` | 标志与错误码 |

（type 编号按 HomeKit 规范对照；本机 `PairingSession.handle` 以 `route + TLV` 分派各阶段，`Reply{body, phase, close, controlKeys, statusCode, contentType}`）

### 4.3 SRP-6a（`SRPPairSetup`）

字段：`salt, publicValue, state, privateValue, verifier, key`；状态 `awaitingProof → proofAccepted / failed`；失败 `invalidParameters / unexpectedState / invalidClientPublicKey / invalidProof`。

| 项 | 值 | 证据 |
|---|---|---|
| 素数 N | 3072-bit RFC 5054/3526 群素数，**768 个十六进制字符**（`__cstring 0x100206ed0`，Swift 静态字符串 count=`0x300`，逐字节读出 `FFFF…FFFF C90FDAA2… A93AD2CA FFFFFFFF`；紧邻 `awaitingClientProof` 之后） | `modulus_WZ` @0x100079318 + 常量串实测 |
| 生成元 g | **5**（静态 `[UInt8]` 对象 @0x10029f200：count=1 @+0x10、元素 `05` @+0x20；`generator_WZ` 转 `Data` 后写入缓存 @0x1002c3100） | `generator_WZ` @0x100079734 + 静态数据实测 |
| 大数运算 | `PairingIntegerMath.calculate(_:_:modulus:)` @0x10006dd2c：三个入参均为 `Data`，必须非空且 ≤ `0x200` 字节（否则 `invalidInput`）；`dlopen(NULL, RTLD_NOW)` 后 `dlsym` 私有 `CCCreateBigNum` / `CCBigNumFromData` / `CCBigNumFree` / `CCBigNumByteCount` / `CCBigNumToData` / `CCBigNumAdd` / `CCBigNumMod`；`Operation{power, product, sum}`（tag 0/1/2）分别 → `CCBigNumModExp` / `CCBigNumMulMod` / `CCBigNumAdd + CCBigNumMod`；结果按 `CCBigNumByteCount` ≤ `0x200` 分配 `Data` 并 `CCBigNumToData`；失败 `Failure{operationFailed, invalidInput, unavailable}` | `calculate` @0x10006dd2c、`numberL_` @0x10006e89c、`emptyL_` @0x10006eb4c |
| 哈希 | SHA-512（`CryptoKit.SHA512`，`derivedKey(salt:info:)`、`padded()`） | `SRPPairSetup` 成员符号 |
| 计算 | RFC 5054 附录 SRP-6a：`x = SHA512(salt ‖ SHA512(username ‖ ":" ‖ password))`，`v = g^x mod N`，`A = g^a`，`B = k*v + g^b`，`u = SHA512(A ‖ B)`，`S = (A·v^u)^b mod N`，`K = SHA512(S)`；大数由 `PairingIntegerMath.calculate` 经 CoreCrypto `CCBigNum*` 完成（见上） | `SRPPairSetup.pin/verify` @0x1000797e4 / 0x10007ac98 |
| Pin | `SRPPairSetup.pin(salt:privateValue:)`（配对码/随机 salt 生成 verifier） | 符号 `V3pin4salt12privateValue` |

### 4.4 密钥派生表（HKDF-SHA512，输出 32 字节）

调用形态统一为：`CryptoKit.SharedSecret.hkdfDerivedSymmetricKey(using: .sha512, salt: Data, info: Data, outputByteCount: 32)`。

| 派生产物 | salt | info | 长度 | 用途 | 证据 |
|---|---|---|---|---|---|
| Pair-Setup 加密密钥 | `"Pair-Setup-Encrypt-Salt"` | `"Pair-Setup-Encrypt-Info"` | 32 | 解密 M5/M6 中的加密 TLV | cstrings + `PairingSession.handle` |
| 控制器签名密钥 | `"Pair-Setup-Controller-Sign-Salt"` | `"Pair-Setup-Controller-Sign-Info"` | 32 | 校验 iPhone 的 Ed25519 签名 | 同上 |
| 配件签名密钥 | `"Pair-Setup-Accessory-Sign-Salt"` | `"Pair-Setup-Accessory-Sign-Info"` | 32 | 生成 iCarry 的 Ed25519 签名 | 同上 |
| Pair-Verify 加密密钥 | `"Pair-Verify-Encrypt-Salt"` | `"Pair-Verify-Encrypt-Info"` | 32 | 验证阶段加密 | 同上 |
| 控制通道写密钥 | `"Control-Salt"`（内联 `movk` 拼出） | `"Control-Write-Encryption-Key"` | 32 | 本端加密控制帧 | `PairVerifySession.handle`（TY4 分支）|
| 控制通道读密钥 | `"Control-Salt"` | `"Control-Read-Encryption-Key"` | 32 | 本端解密对端控制帧 | 同上 |
| 事件通道读密钥 | `"Events-Salt"` | `"Events-Read-Encryption-Key"` | 32 | 解密事件通道 | `PairVerifySession.eventKeys` @0x10006c468 |
| 事件通道写密钥 | `"Events-Salt"` | `"Events-Write-Encryption-Key"` | 32 | 加密事件通道 | 同上 |
| 视频输出密钥 | `"Control-Salt"`（同族 salt 常量） | `"DataStream-Output-Encryption-Key"` | 32 | 解密 AirPlay 视频帧 | `PairVerifySession.videoOutputKey` @0x10006c824 |
| 音频输入密钥 | `"Control-Salt"` | `"DataStream-Input-Encryption-Key"` | 32 | 解密 RTP 音频 | `PairVerifySession.audioInputKey` @0x10006cab0 |

> `PairingControlKeys{read, write}` 即控制通道的两把 32 字节密钥；`PairVerifySession.handled` 输出 `Context{clientPublic, serverPublic, sharedSecret, encryptionKey}`（Curve25519 ECDH + HKDF）。

### 4.5 MFi 配件认证（`MfiSapAuthSetup` / `MfiSapSession`）

- `MfiSapSession`（actor）：`identityFactory: (() throws -> AccessoryIdentityProvider)?` @0x70、`result: MfiSapAuthSetup.Result?` @0x80、`handled: Bool` @0xa1；
  - `init(identityFactory:)` @0x100068a68：保存闭包，`result = nil`，`handled = false`；
  - `handle(_ data:) -> PairingSession.Reply?` @0x100068ac4：`handled` 已真或 `identityFactory == nil` → `nil`（不改状态）；否则先置 `handled = true`，`try identityFactory()` → 生成临时 `Curve25519.KeyAgreement.PrivateKey()` → `try MfiSapAuthSetup.response(to: data, identity:, privateKey:)`；
    - 成功：存 `result`，返回 `Reply(body: result.body, phase: "mfiResponseSent", close: false, controlKeys: nil, statusCode: 200, contentType: "application/octet-stream")`；
    - 失败（factory 或 response 抛错）：`result = nil`，返回 `Reply(body: Data(), phase: "mfiFailed", close: true, controlKeys: nil, statusCode: 500, contentType: "application/octet-stream")`；
  - `finish()` @0x100068e8c：`result = nil`，`handled = true`；
- `MfiSapAuthSetup.Result{body, sharedSecret, encryptionMode}`，`Failure{malformedRequest(tag 0), invalidIdentity(tag 1)}`；
- `response(to request: Data, identity: AccessoryIdentityProvider, privateKey: Curve25519.KeyAgreement.PrivateKey) throws -> Result` @0x100066d10：
  1. `request.count == 0x21` 且首字节 ∈ `{0x01, 0x02, 0x10}`（掩码 `1 << b & 0x10006`，bit 1/2/16），否则 `Failure.malformedRequest`；
  2. `dropFirst(1)` 的 32 字节 → `Curve25519.KeyAgreement.PublicKey(rawRepresentation:)`（抛错透传）→ `privateKey.sharedSecretFromKeyAgreement(with:)` → `withUnsafeBytes` 取 32 字节原始 `sharedSecret`；
  3. `privateKey.publicKey.rawRepresentation` → `serverPub`（32 字节）；
  4. `message = serverPub ‖ clientPub`（64 字节），`digest = SHA256(message)`（32 字节）；
  5. `try identity.certificateData()` → 长度 `> 0xfa00` → `Failure.invalidIdentity`；
  6. `try identity.signChallenge(digest)` → 长度必须 `== 0x40`（64 字节 raw r‖s），否则 `Failure.invalidIdentity`；
  7. `key = SHA1("AES-KEY" ‖ sharedSecret).prefix(16)`、`iv = SHA1("AES-IV" ‖ sharedSecret).prefix(16)`（内联小字符串 `movk` 拼出），`AESCounterMode.transform(signature, key:, iv:)` → `encryptedSig`；
  8. `body = serverPub ‖ BE32(cert.count) ‖ cert ‖ BE32(encryptedSig.count) ‖ encryptedSig`（`BE32` = `lengthL_` @0x10006841c：`lsr #24/#16/#8` 逐字节写出）；
  9. 返回 `Result{body, sharedSecret, encryptionMode: 请求首字节}`；
- `AccessoryIdentityProvider` 协议：`certificateData() throws -> Data`、`signChallenge(_:) throws -> Data`（witness table @0x1002834a8，方法在 +8 / +0x10）；
- `OfflineAccessoryIdentity{privateKey: SecKey, container: Data}`：
  - `init(privateKeyDER:certificatePKCS7:validationLeafDER:)` @0x100054504：`certificatePKCS7` 非空且 `< 0x10000`（→ `invalidContainerSize` tag 3）；`P256.Signing.PrivateKey(derRepresentation:)`（失败 → `invalidPrivateKey` tag 0）；`SecCertificateCreateWithData` / `SecCertificateCopyKey` / `SecKeyCopyExternalRepresentation` 取出叶证书公钥（失败 → `invalidCertificate` tag 1），与 `privateKey.publicKey.x963Representation` 比较不等 → `certificateKeyMismatch` tag 2；`SecKeyCreateWithData(privateKey.x963Representation, [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClass: kSecAttrKeyClassPrivate, kSecAttrKeySizeInBits: 256], nil)`（失败 → `invalidPrivateKey`）；`container = certificatePKCS7`；
  - `certificateData()` 返回 `container`；`signChallenge(_:)` @0x100054c88：`challenge.count == 32`（否则 `invalidChallenge` tag 4）→ `SecKeyCreateSignature(privateKey, kSecKeyAlgorithmECDSASignatureDigestX962SHA256, challenge, nil)`（失败 → `signingFailed` tag 5）→ `ECDSASignature(derRepresentation:)` → `rawRepresentation`（64 字节）；
- 使用 `AccessoryIdentityArchive{version, privateKeyDER, certificatePKCS7, validationLeafDER}`（`validated()` @0x100051b90 返回 `OfflineAccessoryIdentity`），本地密钥库 `dev.icarry.accessory-identity.v1`；
- 状态：`awaitingChallenge → awaitingCertificate → awaitingResult → succeeded / rejected`（`IAP2Authentication.State` 同构：`awaitingCertificate / awaitingChallenge / awaitingResult / succeeded / rejected`）；
- **AES-128-CTR**（`AESCounterMode.transform(_:key:iv:)` @0x100063890）：
  - 每 16 字节块把计数器拼成 16 字节块（`counter_LE` 写入块首 8 字节），调用
    `CCCrypt(kCCEncrypt=0, kCCAlgorithmAES=0, kCCOptionECBMode=2, key, keyLen=16, iv=NULL, in=block, 16, out, 16, &moved)`；
  - 生成密钥流后与明文逐字节异或（`Zip2Sequence` + `map`），计数器步进 `0x10`；
  - 输出长度非 16 倍数时截断（`withUnsafeMutableBytes` + `Trust`）。

---

## 5. 加密通道帧格式

### 5.1 `ControlChannelCipher`（控制通道 / 事件通道共用）

字段：`keys: PairingControlKeys{read, write}, readCounter: UInt64, writeCounter: UInt64, buffer: [Data], invalidated: Bool`

| 操作 | 格式/算法 | 证据 |
|---|---|---|
| nonce(counter) | `counter` 按小端 8 字节 + 4 个 `0x00` = 12 字节 → `ChaChaPoly.Nonce(data:)` | @0x100065c6c |
| `seal(plaintext)` | `ChaChaPoly.seal(plaintext, using: keys.write, nonce: nonce(writeCounter))`；写后 `writeCounter += 1`；写计数器耗尽 → `counterExhausted` | @0x100065f58 |
| `open(frame)` | 线帧解析：`len = LE16@0`，`total = len + 0x12`（18），要求 `总长 == len+18`，缓冲 ≤ `0x2000`；`ciphertext = frame[2 .. len+2)`、`tag = 末尾 16B`；`ChaChaPoly.open(SealedBox(nonce: nonce(readCounter), ciphertext, tag), using: keys.read)`；成功 `readCounter += 1` | @0x100064c78 |
| 错误 | `malformed / tooLarge / counterExhausted / invalidated`（`ControlChannelCipherError`） | 类型元数据 |

控制/事件帧在线格式：
```
偏移  长度   字段
0     2      length LE16 = 密文长度（不含 tag）
2     N      ciphertext
2+N   16     Poly1305 tag
总长 = N + 18
```

### 5.2 事件通道 `ReceiverEventChannel`

字段（23 个 Summary 统计项）：`cipher, parser, queue, mediaReports, screenRequests, eventSequence, pendingTouchSequence, sequence, pending, summary…`
- 复用 `ControlChannelCipher`（密钥来自 `eventKeys`）；
- 发送侧 `sendNext()` @0x10005d2a0 负责出队、封装、等待对端 `acknowledgedUptime` 确认；
- 接收侧 `receive()` @0x10005f51c 解析事件（触摸报告 / 媒体按键 / 屏幕请求）；
- 触摸报告自带 `diagnosticSequence` 与 `capturedUptime`，Summary 统计 `touchMaximumAcknowledgementMilliseconds / acknowledgementP50/P95`，说明**触摸是带应用层 ACK 的可靠事件流**。

---

## 6. 识别、CarPlay 启动与 Wi-Fi 凭证交换

### 6.1 识别状态机（`IAP2Identification.receive` @0x1000a9f04，764 字节）

结构（反射元数据）：`IAP2Identification{state: State, rejectedFields: [UInt16]}`，`init()` @0x1000aa200 置 `state = awaitingRequest(0)`、`rejectedFields = []`。
`State` 字符串 rawValue（@0x1000a9d50 拼装）：`awaitingRequest`(0) / `awaitingResult`(1) / `accepted`(2) / `rejected`(3)。

```
state: awaitingRequest(0) → awaitingResult(1) → accepted(2) / rejected(3)
失败: unauthenticated(tag0) / unexpectedMessage(tag1) / malformedResult(tag2) / invalidProfile(tag3)
```

函数签名 `mutating func receive(_ message: IAP2ControlMessage, authenticated: Bool, profile: IAP2IdentificationProfile) throws -> IAP2ControlMessage?`（`self` 在 `x20`；`x0`=identifier、`x1`=parameters 数组、`w2`=authenticated、`x3`=profile）。

逐指令：
1. `tbz w2, #0 → unauthenticated`：认证未通过时**无条件先抛**，不看消息 ID；
2. 取 `identifier = w0 & 0xFFFF`，`parameters.count = [x1, #0x10]`（数组缓冲 count 偏移 0x10；元素 0x18 字节 = identifier@+0x20、Data@+0x28）；
3. **`0x1D00`（识别请求）**：
   - `state == 0`（awaitingRequest）否则 `unexpectedMessage`（`ldrb w8,[x20]; cbnz`）；
   - `parameters.count == 0` 否则 `unexpectedMessage`；
   - 调 `profile.message()`（@0x1000a7538）；若抛出则错误透传（swifterror `x21 != 0`）；
   - 成功：`state = 1`（awaitingResult），**返回该 `0x1D01` 消息**（调用方 `EndpointSession` 把它入队发回）；
4. **`0x1D02`（识别接受）**：
   - `state == 1` 否则 `unexpectedMessage`；
   - `parameters.count == 0` 否则 `malformedResult`；
   - `state = 2`（accepted），返回 `nil`；
5. **`0x1D03`（识别拒绝）**：
   - `state == 1` 否则 `unexpectedMessage`；
   - 每个参数 `value` 的 `Data` 必须**计数为 0（空 Data）**，否则 `malformedResult`：其校验为编译期内联的 `Data` 三分支表示判断（@0x1000aa038–0x1000aa088：inline tag0 取 `word1` bits48–55 计数字节 == 0；tag1 判 `high32 == sext32(low32)`；tag2 判 `[storage+0x10] == [storage+0x18]`）；
   - 收集所有参数 `identifier` 为 `[UInt16]`，再经 `Set(ids)` 去重（`Set.init` 特化 @0x10004443c）比较计数，重复 → `malformedResult`；
   - 通过后 `rejectedFields = ids`（重建的 `[UInt16]`），`state = 3`（rejected），返回 `nil`；
6. **其它任何 identifier（含 `0x1D01` 本身）→ `unexpectedMessage`**。

失败对应 `LocalizedError.errorDescription`（@0x1000a9e90，按 tag 选串）：
- tag0 `unauthenticated`：`配件身份认证尚未通过，不能提交识别信息。`
- tag1 `unexpectedMessage`：`配件识别消息顺序不符合当前会话状态。`
- tag2 `malformedResult`：`系统识别结果的参数格式无效。`
- tag3 `invalidProfile`：`本地配件识别字段无效。`

### 6.2 CarPlay 启动（`IAP2CarPlayStartup`）

- `request(address:port:deviceIdentifier:wireless:compatibilityHints:receiverPublicKey:includesWiredAddress:)` @0x10009dcfc → 构造 identifier `0x4301` 的控制消息；房间/车辆标识等由 `RemoteReceiverEndpoint{name, address, port, deviceIdentifier, controlDescriptor}` 提供；
  - 地址处理：`split(separator: "%", maxSplits: 1)` 截断 zone 后缀，再依次尝试 `IPv6Address(string:)`（排除 `::1` / `::`）与 `IPv4Address(string:)`（`rawValue` 逐字节十进制 `joined(separator: ".")`，排除 `0.0.0.0`）；失败抛 `invalidEndpoint`；
  - 参数：无线分支 `id0 = text(networkName, ≤0x20)`、可选 `id1 = text(passphrase, ≤0x80)`；有线分支 `id2 = Data([00, 00, portHi, portLo])`；`compatibilityHints` 存在时 `id2 = Data([channel])`、`id4 = Data([securityType])`，否则 `id4 = receiverPublicKey`；`id3 = text(deviceIdentifier, ≤0x2d)`；`id5 = Data("509.11".utf8)`；`includesWiredAddress` 为真时追加 `id1 = IAP2ControlMessage(identifier: 0, …).encoded().dropFirst(6)`；
- `IAP2IdentificationProfile.targeting(_:)` @0x1000a7440 → 返回 `accessoryName = endpoint.name` 的档案副本（其余字段不变），结果由 `EndpointSession.start` @0x100110fc4 使用；
- `availability(from: IAP2ControlMessage)` @0x1000a0998 → 解析 identifier `0x4300`，产出 `Availability{wired: Bool?, wireless: Bool?}`（`CodingKeys: wired, wireless`）；
- `WirelessCompatibilityHints{channel: UInt8, securityType: UInt8}`，构造 `init(channel:securityType:)` @0x1000a19d0；
- 失败：`invalidEndpoint / malformedAvailability`。

### 6.3 Wi-Fi 凭证交换（`IAP2WiFiInformationExchange`）

- 前置条件：`request(authenticated:identified:)` 要求「已认证 且 已识别 且 state==idle」否则抛 `prerequisitesMissing`（@0x1000adba0 检查 w0 bit0 / w1 bit0 / state byte）；成功后 state→`awaitingResponse` 并发出 `0x5700`（无参数）；
- 响应 `0x5701` 解析（@0x1000adc1c）：
  - 参数 ID 必须互不重复且数量匹配（否则 `malformedResponse`）；
  - param `0x0000`（value 必须 1 字节）= 状态码：`0` 可用 / `1` 用户拒绝（declined）/ `2` 网络不可用（unavailable）/ 其它 → `unknownStatus`；
  - param `0x0002` = SSID（≤32 字节 UTF-8，`parse(id:2, max:0x20)`）；
  - param `0x0003` = 密码（≤128 字节，`parse(id:3, max:0x80)`）；
  - 状态码非 0 时不解析 SSID/密码；超时 → `responseTimedOut`；字段缺失 → `malformedResponse`；
- 输出 `Summary{state, statusCode, hasNetworkName, hasPassphrase, fields}` 与 `takeNetworkCredentials()`（取走凭据后清零内存中的明文）。

---

## 7. AirPlay 2 接收端（HTTP/RTSP-ish + 二进制 plist）

### 7.1 请求头（`ReceiverRequestHead` @0x1000fd9d4 / `ReceiverRequestDecoder` @0x1000fb678）

请求行模板（字符串常量 `0x206930`）：
```
POST /command RTSP/1.0\r\n
CSeq: <n>\r\n
Content-Type: application/x-apple-binary-plist\r\n
Content-Length: <n>\r\n
[transfer-encoding]\r\n
\r\n
<二进制 plist 主体>
```
- `ReceiverRequestHead.Summary{method, route, version}`、`ReceiverRequestHead.Request{summary, sequence, bodyLength, contentType}`；
- `ReceiverRequestHead.Failure = tooLarge / malformed`；
- `ReceiverRequestDecoder{buffer, pending}` → `Request{head, body}`：按 `Content-Length` 精确切体，支持粘包/半包；
- 响应模板：`HTTP/1.1 501 Not Implemented` / `500 Internal Server Error` / `Content-Length: 0` / `Connection: close`；
- 配对走 `application/pairing+tlv8`（`PairingSession` 处理 `setup / verify / auth-setup` 阶段，返回 `Reply{body, phase, close, controlKeys, statusCode, contentType}`）；
- 诊断计数（`ReceiverProbeSummary`）：`acceptedConnections / rejectedConnections / malformedRequests / timedOutConnections / encryptedControlRequests / appliedModeUpdates / differentSourceRejected / initialSetupSucceeded / videoSetupSucceeded / audioSetupFailed …`。

### 7.2 请求体（二进制 plist）

- `ReceiverSetupRequest{audioConfiguration, videoConnectionIdentifier, summary}`，`init(body:)` @0x100102634 解析 `initialSetup / videoSetup / audioSetup` 阶段；
- `ReceiverCommandRequest{summary, modes, nativeUIRequested}`，`init(body:)` @0x1000bca78；`Summary{type, fields, parameterKinds, validModes, modeEntries, nativeUIRequested}`；
- 关键键名（cstrings 实证）：`type`、`initialSetup`、`videoSetup`、`audioSetup`、`streams`、`sessions`、`sessionIdentifier`、`displayConfiguration`、`audioConfiguration`、`videoConfiguration`、`latencyMin/…`、`isScreenMirroringSession`、`isMultiSelectAirPlay`、`supportsRemoteControl`、`remoteControlOnly`、`statsCollectionEnabled`、`playback.autoPauseAndResume`、`playback.pauseOnDisconnect`、`playback.resumeOnReconnect`、`unknownFieldCount`；
- `ReceiverCapabilities`：`info(advertisement:width:height:framesPerSecond:)` @0x1000b9448 生成设备能力响应（`ReceiverDisplayConfiguration{width, height, framesPerSecond}`、`ReceiverDisplayFallback{requested, effective, reductions}`、`ReceiverDisplayLayout{declaredWidthMillimeters, limitedToSupportedRange}`）；
- `ReceiverAdvertisement`（13 字段）：`layoutWidthMillimeters, mediaControlsEnabled, mediaInputEnabled, mediaAudioEnabled, discoveryName, name, rightHandDrive, peerControl, vehicleLogo, vehicleBrandName, deviceIdentifier, pairingIdentifier, pairingIdentity` —— 与服务发现 TXT 记录及 `/info` 内容对应（`service(_:)` @0x1000b7e74 构造 `NWListener.Service`）。

### 7.3 视频包（`AirPlayVideoPacketDecoder` @0x100140a10 + `VideoFrameDecryptor.open` @0x10014556c）

```
包 = 头(固定 0x80 = 128 B) ‖ payload(payloadLen B) ‖ 0x10 tag（payload 尾部 16B 为 Poly1305 tag）
头内偏移：
  0..3   payloadLen  LE32          （解码器 ldr w26,[x0,#0x20] 直接作为长度）
  4      type        取值 0..5     （ldrb w25,[x0,#0x24]；>5 判 malformed）
  8..15  timestamp   LE64          （ldr x8,[x0,#0x28]，存入 Packet.timestamp）
  其余   保留/头部元数据（作为 AAD 整体参与认证）
```
- 解码器要求缓冲 ≥ 0x80 且 ≥ 0x80 + payloadLen；缓冲上限 `0x800100`（8 MiB + 256 B）；超出报 `tooLarge`；
- `VideoFrameDecryptor.open(header:body:)`：
  - `VideoFrameDecryptor{key: SymmetricKey, counter: UInt64, invalidated: Bool}`（反射元数据字段顺序），`init(key:)` 置 `counter = 0, invalidated = false`；
  - `open(header:body:)` 逐指令：`invalidated` 为真 → `Failure.invalidated`；`header.count == 0x80`（否则 `malformed`）；`body.count >= 0x10`（否则 `malformed`）；`counter != UInt64.max`（`cmn x9,#1; b.eq malformed`）；
  - **nonce = `00 00 00 00 ‖ counter_LE64`**（4 个零字节来自内联 4 字节常量 @0x100217ac0，后 8 字节为 counter 内存表示，经 `Data.append(contentsOf:)` 拼成 12 字节后 `ChaChaPoly.Nonce(data:)` @0x100201348）；
  - `ciphertext = body.dropLast(16)`，`tag = body.suffix(16)`，`SealedBox(nonce:ciphertext:tag:)` @0x100201378；
  - `ChaChaPoly.open(box, using: key, authenticating: header)` @0x100201324；成功 `counter += 1`；**任一失败置 `invalidated = true` 并重抛**，此后恒报 `invalidated`。
  - 输出 H.264 访问单元，交 `H264AccessUnit` / `AVCDecoderConfiguration` 解析，再进 `H264VideoRenderer`（`configure` @0x1001f0f00）。
- `AirPlayVideoPacketDecoder.Packet{header, type, timestamp, payload}`。

### 7.4 音频 RTP（`AudioRTPPacket.init(data:)` @0x100039a94 / `AudioPacketSealer.seal` @0x1000378c8 / `AudioPacketDecryptor.open` @0x100036108）

摘要：`packet = RTP头(12B) ‖ ciphertext ‖ tag(16B) ‖ nonceTail(8B)`；`nonce = 00000000 ‖ nonceTail`；AAD = `header.dropFirst(4)`；解密侧按 nonce 去重防重放。

RTP 头解析（逐条与指令对应）：
```
长度约束: 12 ≤ len ≤ 0xFFE3（len-12 ≤ 0xFFD7）
byte0: 符号位检查 → 必须 0x80..0xBF（V=2，bits1..0 忽略/P=0）
  bit4 (0x10) X: 扩展头存在 → 在 CSRC 之后：4 字节扩展头 + length*4 字节
  bit5 (0x20) P: 填充 → 末字节为 padding 字节数，校验 padding ≤ 剩余并裁剪
  CSRC 计数 = (byte0 & 0x0F) → 每项 4 字节
byte1:  bit7 M (marker) = byte1>>7 ; bits6..0 PT = byte1 & 0x7F
byte2-3: sequence  BE16
byte4-7: timestamp BE32
byte8-11: SSRC     BE32
payload: 跳过 CSRC/扩展/裁剪 padding 后的剩余
```
- `AudioRTPPacket{marker, payloadType, sequence, timestamp, synchronizationSource, header, payload}`；
- `AudioPacketDecryptor{key: SymmetricKey, acceptedNonces: Set<Data>}`：`open(_ packet:)` 逐指令 —— `header.count == 12` 且 `header[0] == 0x80` 且 `payload.count >= 25`（1 + tag16 + nonceTail8，否则 `unsupportedFraming`）；
  `nonce = 00 00 00 00 ‖ payload.suffix(8)`；`nonce ∈ acceptedNonces` → `Failure.duplicate`；`body = payload.dropLast(8)`，`ciphertext = body.dropLast(16)`，`tag = body.suffix(16)`；
  `ChaChaPoly.open(SealedBox(...), using: key, authenticating: header.dropFirst(4))`；成功后 `acceptedNonces.insert(nonce)`；
- `AudioPacketSealer{key: SymmetricKey, nonce: UInt64, sequence: UInt16, timestamp: UInt32}`：`seal(payload:samples:payloadType:)` ——
  `nonce == UInt64.max` → `Failure.exhausted`；`payload.count > 0x1000`、`samples == 0`、`payloadType & 0x80 != 0` → `Failure.invalidPacket`；
  `header = [0x80, payloadType, sequence BE16, timestamp BE32, 00 00 00 00]`；`nonceData = 00000000 ‖ nonce_LE64`；
  `ChaChaPoly.seal(payload, using: key, nonce:, authenticating: header.dropFirst(4))`；输出 `header ‖ ciphertext ‖ tag ‖ nonceData.suffix(8)`；
  成功 `nonce += 1`、`sequence += 1`、`timestamp += samples`（`add w8,w9,w8`）
- 音频会话配置：`AudioSetupShape{type, format, samplesPerPacket, compressionType, audioType, hasSharedKey, configurationAccepted, connectionIdentifierKind, hasReturnPort}`、`AudioStreamConfiguration{summary, returnPort, connectionID}`（`Summary{type, format, samplesPerPacket, sampleRate, channels, audioType}`）；
- 音频回放：`ReceiverAudioChannel`（`input, inputKey, inputTask, inputConnection, inputSealer, output, decryptor, listeners, peers, ready, timeout`），`AudioPlaybackStatistics` / `AudioPlaybackTimeline` 统计丢包、重缓冲、抖动。

### 7.5 HID 触摸注入（`HIDTouchReport`）

- `data` @0x10005ad94：输出 **5 字节**：
  - `[0]` = `(phase 的低位 == 0/1) ? 1 : 0`（按下标志：`(x19 & 0xFE)==0 → 1`，即 `began(0)`/`moved(1)` 视为按下、`ended/cancelled` 视为抬起）；
  - `[1..4]` = 打包的坐标/序号字段（从压缩结构 `x1` 中按字节取 `>>16, >>24, >>32, >>40`）；
- 报告描述符 `descriptor(width:height:)` @0x10005ae30：
  - 校验 `1 ≤ width,height ≤ 0x8000`；
  - 静态前缀（`__data 0x10029e488`） + `09 30 26 (w-1)_LE16 81 02`（X） + `09 31 26 (h-1)_LE16 81 02`（Y） + 静态后缀（`0x10029e4d8`，含 End Collection）；
- `HIDTouchReport{phase, capturedUptime, diagnosticSequence, x, y}`，`Phase = began / moved / ended / cancelled`；
- `HIDMediaReport{action}`，`Action = release / play / pause`（媒体按键）。

---

## 8. 对等控制与发现

- `PeerControlMessage{version, session, kind, deviceKind, audioOutput}`；`Kind = begin / accepted / active / stop / stopped / ended / ping / pong`（8 种），`PeerDeviceKind = iPhone / iPad`；
- `PeerControlDescriptor{port, fingerprint}`：iCarry 通过 `NWListener` 广播 `_icarplay._tcp` 类服务，TXT/描述携带端口与证书指纹（`dev.icarplay.peer-control` / `peer-tls-verify`）；
- `PeerControlSocket{decoder, ready, sends, sendDeadlines, deadline, closed}` + `PeerControlDecoder{buffer}`：自研长度前缀 JSON 帧（`CodingKeys: version, session, kind, deviceKind, audioOutput`），TLS 由 `PeerTLSIdentity`（Curve25519 密钥 + 自签证书）保护；
- 状态事件：`connecting / listening / tlsReady / accepted / active / stopRequested / nativeStopped / stopAcknowledged / ended / lost`。

---

## 9. 关键函数地址索引（复核用）

| 地址 | 符号 | 作用 |
|---|---|---|
| 0x1000a60b4 | `IAP2FrameCodec.encode` | 帧编码（FF 5A …） |
| 0x1000a641c | `IAP2FrameCodec.checksum` | 反码校验和 |
| 0x1000a67c4 | `IAP2StreamDecoder.append` | 帧扫描/拆包 |
| 0x1000a5a20 | `IAP2Frame.init(control:sequence:acknowledgement:sessionID:payload:)` | 帧构造 |
| 0x1000ab8bc | `IAP2LinkParameters.encoded` | 链路参数编码 |
| 0x1000aaa68 | `IAP2LinkHandshake.receive` | 握手状态机 |
| 0x1000a3524 | `IAP2ControlMessage.encoded` | 控制消息 TLV 编码 |
| 0x1000a5258 | `IAP2ControlMessage.data` | 控制消息解码 |
| 0x1000a47a0 | `IAP2ControlStreamDecoder.append` | 控制流拆包（上限 0x1FFFE） |
| 0x1000a1c40 / 0x1000a2874 | `IAP2ControlChannel.enqueue / sendNext` | 控制通道排队/重传 |
| 0x1000a7538 | `IAP2IdentificationProfile.message` | 识别上报 `0x1D01` |
| 0x1000a9f04 | `IAP2Identification.receive` | 识别状态机 |
| 0x1000adba0 / 0x1000adc1c | `IAP2WiFiInformationExchange.request / receive` | WiFi 凭证交换 `0x5700/0x5701` |
| 0x10009dcfc | `IAP2CarPlayStartup.request` | 启动请求 `0x4301` |
| 0x1000a0998 | `IAP2CarPlayStartup.availability` | 可用性 `0x4300` |
| 0x1000b0e1c | `NowPlayingSubscription.request` | 订阅 `0x5000` |
| 0x100063890 | `AESCounterMode.transform` | AES-CTR（MFi） |
| 0x100064c78 / 0x100065f58 | `ControlChannelCipher.open / seal` | 控制/事件通道 AEAD |
| 0x100065c6c | `ControlChannelCipher.nonce` | 计数器 nonce |
| 0x1000761a8 / 0x100075a2c | `PairingTLV8.encode / decode` | TLV8 |
| 0x10006f384 / 0x10006f1d8 / 0x10006f6ac | `PairingMessageCrypto.nonce / seal / open` | 配对消息加密 |
| 0x100079318 / 0x100079734 / 0x1000797e4 / 0x10007ac98 | `SRPPairSetup.modulus_WZ / generator_WZ / pin / verify` | SRP |
| 0x10006c824 / 0x10006cab0 / 0x10006c468 | `PairVerifySession.videoOutputKey / audioInputKey / eventKeys` | HKDF 派生 |
| 0x10014556c | `VideoFrameDecryptor.open` | 视频帧解密 |
| 0x100140a10 | `AirPlayVideoPacketDecoder.append` | 视频包拆包 |
| 0x100039a94 | `AudioRTPPacket.init(data:)` | RTP 解析 |
| 0x100036108 / 0x1000378c8 | `AudioPacketDecryptor.open / AudioPacketSealer.seal` | 音频加解密 |
| 0x10005ad94 / 0x10005ae30 | `HIDTouchReport.data / descriptor` | 触摸注入 |
| 0x1000fd9d4 / 0x1000fb678 | `ReceiverRequestHead.append / ReceiverRequestDecoder.append` | RTSP 请求拆包 |
| 0x100102634 / 0x1000bca78 | `ReceiverSetupRequest.init(body:) / ReceiverCommandRequest.init(body:)` | plist 命令解析 |
| 0x10005d2a0 / 0x10005f51c | `ReceiverEventChannel.sendNext / receive` | 事件通道 |
| 0x100004000 | `ICPCoreAccessoriesProbe.inspect` | 私有框架桥接探测 |

---

## 10. 置信度与未完成项

| 项 | 置信度 | 说明 |
|---|---|---|
| 帧格式、校验、控制消息 TLV、WiFi 参数 ID、视频头布局、RTP 解析、TLV8、nonce 构造、HKDF 常量、ChaChaPoly 帧式 | **高（指令级证实）** | 逐条 `mov/ldr/strb` 与调用目标核对 |
| `0x1D01` 参数树逐字段取值 | **高（逐指令）** | 13 基础参数（含 6/7 能力字节列表全部静态 `[UInt8]` 对象实测）、3 个嵌套组 0x10/0x11/0x18 逐子参数、文本 = UTF‑8+NUL、蓝牙地址 6×2 hex |
| `IAP2Identification.receive` 状态机 | **高（逐指令）** | 认证前置 / 0x1D00→0x1D01+awaitingResult / 0x1D02→accepted（0 参数）/ 0x1D03→rejected（值必须空 Data + ID 集合去重）/ 其它→unexpectedMessage；四条错误文案逐字节一致 |
| `IAP2IdentificationProfile.targeting` | **高（逐指令）** | @0x1000a7440 63 条指令：复制自身 0x38B，仅把 0x10 偏移的 `accessoryName` 换成 `endpoint.name`；`RemoteReceiverEndpoint` 仅读首字段 |
| `0x5000` 两个分组的 attribute ID 列表 | **高（实测）** | 静态对象字节直读：组 0 `[0,1,4,6,12]`（@0x1002a0538）、组 1 `[0,2,7,16]`（@0x1002a0570）；组值 = 嵌套 `encoded().dropFirst(6)` |
| `0x4301` 启动请求各参数 | 高（逐指令 + 静态常量） | 地址 %zone 截断 / IPv4·IPv6 校验；id0 text ≤0x20、id1 text ≤0x80 或嵌套消息 `encoded().dropFirst(6)`、id2 端口 `[00,00,hi,lo]`（const count=4 @0x10021a390）或 channel 1B、id3 text ≤0x2d、id4 securityType 1B 或 receiverPublicKey、id5 常量 `"509.11"`；`text()` 校验 ≤maximum、无 NUL、追加 `0x00` |
| SRP `modulus_WZ` / `generator_WZ` | **高（实测）** | N = 768 字符十六进制串 @0x100206ed0（RFC 5054 3072-bit）；g = 静态 `[UInt8]` 唯一元素 `0x05` @0x10029f220 |
| `AESCounterMode` 计数器派生 | 中 | `CCCrypt` ECB 单块 XOR 已逐指令证实；计数器 16 字节块由两个字段小端拼装（前 8 + 后 6 + 2 零），字段来源未 100% 坐实，暂按标准 CTR 实现 |
| `PairingIntegerMath` | **高（指令级）** | 通过 `dlopen(NULL)` + `dlsym` 调用 `CCBigNum*` 私有符号；具体私有函数 ABI 未实测，本工程未移植 |

| `/pair-setup`、`/pair-verify` 路由字面量 | 低 | 二进制中无该明文（仅 `/command` 与 `application/pairing+tlv8`），路由以 Swift 字符串常量在运行时构造，按协议语义描述 |
| `ControlChannelCipher.nonce` 计数器端序 | 高 | `Data(bytes: &counter, count: 8)` 即小端 8 字节 + 4 个 0 |

### 复现命令（产物在 `reverse/`）

```bash
cd reverse
python swift_meta.py  > swift_meta.txt      # 430 类型字段元数据
python swift_members.py                     # 301 类型成员表 / funcs.json
python disasm.py <符号子串> 5 dump            # 导出指定函数反汇编到 disasm/
ls disasm | wc -l                           # 1,150+ 个函数文件
```

### 产物索引

- `reverse/iCarry_逆向分析报告.md / .html` — 第一轮：应用画像、签名、架构、依赖、桥接层
- `reverse/iCarry_协议逆向蓝皮书.md / .html` — **本报告**：iAP2 帧/控制消息/配对/通道/AirPlay2/音视频/HID 全链路
- `reverse/swift_meta.txt`、`reverse/members.txt`、`reverse/disasm/*.asm` — 原始证据

---

*报告由本机 IPA 二进制静态逆向得出，仅用于互操作性与安全研究；不包含任何可用于绕过 Apple 认证或规避版权的实现细节。*
