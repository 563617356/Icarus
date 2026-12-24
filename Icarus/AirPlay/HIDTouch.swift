import Foundation

/// 触摸报告（`HIDTouchReport` @0x10005ad94）与报告描述符（@0x10005ae30）。
///
/// 报告 5 字节，按描述符的字段顺序：
///   byte 0    Tip Switch (1 bit) + 7 bit 常量填充 → 按下标志：began/moved = 1，ended/cancelled = 0
///   byte 1-2  X，16 位小端（逻辑最大值 width - 1）
///   byte 3-4  Y，16 位小端（逻辑最大值 height - 1）
///
/// 描述符（从 `__data` 0x10029e488 的静态数组 36 字节前缀 + 0x10029e4d8 的 2 字节后缀 `C0 C0` 原样还原）：
///
///     05 0D 09 04 A1 01 09 22 A1 02 09 42 15 00 25 01 75 01 95 01 81 02
///     75 07 95 01 81 03 05 01 15 00 75 10 95 01
///     09 30 26 (w-1)LE16 81 02          ; Usage X, Logical Maximum, Input
///     09 31 26 (h-1)LE16 81 02          ; Usage Y, Logical Maximum, Input
///     C0 C0                             ; End Collection ×2
struct HIDTouchReport: Equatable {
    enum Phase: UInt8, CaseIterable {
        case began = 0
        case moved = 1
        case ended = 2
        case cancelled = 3

        var label: String {
            switch self {
            case .began: return "began"
            case .moved: return "moved"
            case .ended: return "ended"
            case .cancelled: return "cancelled"
            }
        }
    }

    var phase: Phase
    var capturedUptime: UInt64
    var diagnosticSequence: UInt8
    var x: UInt16
    var y: UInt16

    var isPressed: Bool {
        phase == .began || phase == .moved
    }

    /// 5 字节输入报告：`[按下标志, X低, X高, Y低, Y高]`。
    var data: Data {
        var out: [UInt8] = []
        out.reserveCapacity(5)
        out.append(isPressed ? 1 : 0)
        ByteOrder.appendLE16(x, to: &out)
        ByteOrder.appendLE16(y, to: &out)
        return Data(out)
    }

    /// `HIDTouchReport.descriptor(width:height:)`：要求 1...0x8000。
    static func descriptor(width: Int, height: Int) throws -> Data {
        guard width >= 1, width <= 0x8000, height >= 1, height <= 0x8000 else {
            throw HIDError.invalidDimension(width: width, height: height)
        }
        var out: [UInt8] = [
            0x05, 0x0D, 0x09, 0x04, 0xA1, 0x01, 0x09, 0x22, 0xA1, 0x02, 0x09, 0x42,
            0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02, 0x75, 0x07,
            0x95, 0x01, 0x81, 0x03, 0x05, 0x01, 0x15, 0x00, 0x75, 0x10, 0x95, 0x01,
        ]
        out.append(contentsOf: [0x09, 0x30, 0x26])
        ByteOrder.appendLE16(UInt16(width - 1), to: &out)
        out.append(contentsOf: [0x81, 0x02])
        out.append(contentsOf: [0x09, 0x31, 0x26])
        ByteOrder.appendLE16(UInt16(height - 1), to: &out)
        out.append(contentsOf: [0x81, 0x02, 0xC0, 0xC0])
        return Data(out)
    }
}

enum HIDError: Error, LocalizedError, Equatable {
    case invalidDimension(width: Int, height: Int)

    var errorDescription: String? {
        switch self {
        case .invalidDimension(let w, let h):
            return "触摸面板尺寸非法：\(w)×\(h)（要求 1...0x8000）"
        }
    }
}
