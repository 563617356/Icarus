import Foundation

/// 链路参数中的会话描述，线格式每项 3 字节：type │ version │ identifier。
struct IAP2LinkSession: Equatable {
    var type: UInt8
    var version: UInt8
    var identifier: UInt8
}

/// `IAP2LinkParameters`（@0x1000ab8bc `encoded()`）：
///
///     offset  size  field
///     0       1     version（编码端固定 0x01，解码端要求非 0）
///     1       1     outstandingPackets
///     2       2     maximumPacketLength（BE16，>= 9）
///     4       2     retransmissionMilliseconds（BE16）
///     6       2     acknowledgementMilliseconds（BE16）
///     8       1     retransmissions
///     9       1     cumulativeAcknowledgements
///     10      3*n   sessions: type │ version │ identifier
///
///     总长 (len - 10) % 3 == 0。
struct IAP2LinkParameters: Equatable {
    var version: UInt8 = 1
    var outstandingPackets: UInt8 = 4
    var maximumPacketLength: UInt16 = 0x100
    var retransmissionMilliseconds: UInt16 = 200
    var acknowledgementMilliseconds: UInt16 = 25
    var retransmissions: UInt8 = 3
    var cumulativeAcknowledgements: UInt8 = 1
    var sessions: [IAP2LinkSession] = []

    /// 常见默认形态：单个会话（type=1, version=1, id=0），仅用于演示与握手起步。
    static let sample = IAP2LinkParameters(
        version: 1,
        outstandingPackets: 4,
        maximumPacketLength: 0x100,
        retransmissionMilliseconds: 200,
        acknowledgementMilliseconds: 25,
        retransmissions: 3,
        cumulativeAcknowledgements: 1,
        sessions: [IAP2LinkSession(type: 1, version: 1, identifier: 0)]
    )

    func encoded() throws -> Data {
        guard version != 0 else {
            throw IAP2CodecError.malformed("链路参数 version 不能为 0")
        }
        guard maximumPacketLength >= 9 else {
            throw IAP2CodecError.malformed("maximumPacketLength 必须 >= 9")
        }
        guard sessions.count <= 85 else {
            throw IAP2CodecError.malformed("会话项过多（总长需落在 16 位内）")
        }
        var seen = Set<UInt8>()
        for session in sessions {
            guard session.type != 0 else {
                throw IAP2CodecError.malformed("会话 type 不能为 0")
            }
            guard !seen.contains(session.type) else {
                throw IAP2CodecError.malformed("会话 type 重复：\(session.type)")
            }
            seen.insert(session.type)
        }
        var out: [UInt8] = []
        out.append(version)
        out.append(outstandingPackets)
        ByteOrder.appendBE16(maximumPacketLength, to: &out)
        ByteOrder.appendBE16(retransmissionMilliseconds, to: &out)
        ByteOrder.appendBE16(acknowledgementMilliseconds, to: &out)
        out.append(retransmissions)
        out.append(cumulativeAcknowledgements)
        for session in sessions {
            out.append(session.type)
            out.append(session.version)
            out.append(session.identifier)
        }
        return Data(out)
    }

    static func decode(_ data: Data) throws -> IAP2LinkParameters {
        let bytes = [UInt8](data)
        guard bytes.count >= 10 else {
            throw IAP2CodecError.malformed("链路参数短于 10 字节")
        }
        guard (bytes.count - 10) % 3 == 0 else {
            throw IAP2CodecError.malformed("链路参数会话区长度不是 3 的倍数")
        }
        guard bytes[0] != 0 else {
            throw IAP2CodecError.malformed("链路参数 version 不能为 0")
        }
        let maximumPacketLength = ByteOrder.readBE16(bytes, 2)
        guard maximumPacketLength >= 9 else {
            throw IAP2CodecError.malformed("maximumPacketLength 必须 >= 9")
        }
        var sessions: [IAP2LinkSession] = []
        var offset = 10
        while offset + 3 <= bytes.count {
            let session = IAP2LinkSession(type: bytes[offset], version: bytes[offset + 1], identifier: bytes[offset + 2])
            guard session.type != 0 else {
                throw IAP2CodecError.malformed("会话 type 不能为 0")
            }
            sessions.append(session)
            offset += 3
        }
        return IAP2LinkParameters(
            version: bytes[0],
            outstandingPackets: bytes[1],
            maximumPacketLength: maximumPacketLength,
            retransmissionMilliseconds: ByteOrder.readBE16(bytes, 4),
            acknowledgementMilliseconds: ByteOrder.readBE16(bytes, 6),
            retransmissions: bytes[8],
            cumulativeAcknowledgements: bytes[9],
            sessions: sessions
        )
    }
}

/// `IAP2LinkHandshake` 的状态（逆向确认顺序：idle → detecting → synchronizing → established，异常 failed / stopped）。
enum IAP2LinkState: String, Equatable {
    case idle
    case detecting
    case synchronizing
    case established
    case failed
    case stopped

    var displayName: String {
        switch self {
        case .idle: return "空闲 idle"
        case .detecting: return "探测 detecting"
        case .synchronizing: return "同步中 synchronizing"
        case .established: return "已建立 established"
        case .failed: return "失败 failed"
        case .stopped: return "已停止 stopped"
        }
    }
}

enum IAP2LinkAction: Equatable {
    case send(Data)
    case established(IAP2LinkParameters)
    case failed(String)
}

/// 链路握手状态机（`IAP2LinkHandshake` @0x1000aaac0）。
/// 探测阶段的探测序列 `IAP2FrameCodec.detection` 来自 `__data 0x10029fea0` 的静态数组，
/// 这里只保留「进入探测阶段」的动作，不硬编码未经逐字节确认的探测字节。
struct IAP2LinkHandshake {
    private(set) var state: IAP2LinkState = .idle
    private(set) var localParameters: IAP2LinkParameters

    init(parameters: IAP2LinkParameters = .sample) {
        self.localParameters = parameters
    }

    mutating func start() {
        guard state == .idle else { return }
        state = .detecting
    }

    /// `synchronize()`：发出 control = 0x80 的同步帧，payload 是本端链路参数。
    mutating func synchronize() throws -> Data {
        state = .synchronizing
        let payload = try localParameters.encoded()
        let frame = IAP2Frame(control: IAP2FrameCodec.syncControl,
                              sequence: 0,
                              acknowledgement: 0,
                              sessionID: 0,
                              payload: payload)
        return try IAP2FrameCodec.encode(frame)
    }

    /// `receive(_ frame:)`：control == 0xC0 的帧视为链路参数帧；校验通过后进入 established。
    mutating func receive(_ frame: IAP2Frame) -> IAP2LinkAction {
        guard state == .synchronizing || state == .detecting else {
            return .failed("当前状态 \(state.rawValue) 不接收链路参数")
        }
        guard frame.control == IAP2FrameCodec.linkParametersControl else {
            return .failed(String(format: "control=0x%02X 不是链路参数帧（期望 0xC0）", frame.control))
        }
        do {
            let peer = try IAP2LinkParameters.decode(frame.payload)
            state = .established
            return .established(peer)
        } catch {
            state = .failed
            return .failed("对端链路参数解析失败：\(error.localizedDescription)")
        }
    }

    mutating func fail(_ reason: String) -> IAP2LinkAction {
        state = .failed
        return .failed(reason)
    }

    mutating func stop() {
        state = .stopped
    }
}
