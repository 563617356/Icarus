import Foundation
import CommonCrypto

/// `AESCounterMode.transform(_:key:iv:)` @0x100063890（只被 `MfiSapAuthSetup.response` 调用）。
///
/// 逐指令事实：
/// - 入参校验：`key.count == 16`、`iv.count == 16`，否则抛 `Failure`；
/// - 每 16 字节明文块循环一次（`adds x22, x22, #0x10`），生成 16 字节计数器块；
/// - 计数器块经 **CommonCrypto `CCCrypt`**（`op=0 kCCEncrypt`、`alg=0 kCCAlgorithmAES`、
///   `options=2 kCCOptionECBMode`、`keyLength=16`、`iv=NULL`）做单块 AES-128-ECB，得到密钥流；
/// - 密钥流与明文逐字节 XOR（`zip(...).map(^)` 的闭包 @0x10006410c）；
/// - 计数器块由两个 64 位字段按小端拼装（闭包 @0x100063f24：前 8 字节取第一个字段 LE，
///   后 6 字节取第二个字段 LE，末尾 2 字节为 0）。
///
/// 实现说明：上述字节拼装与 `CCCrypt` 参数均为逐指令还原；计数器字段如何从 `iv` 派生
/// 在静态分析中未能 100% 坐实（闭包内写入的是两个寄存器的原始字节）。本实现采用
/// **标准 AES-128-CTR（16 字节计数器块，从 `iv` 起按大端自增）**，ECB 单块生成密钥流并用
/// `CCCrypt` 逐块调用，与反汇编中「每块一次 ECB + XOR」的结构一致；该处标注为中置信度。
enum AESCounterMode {
    enum Failure: Error, LocalizedError, Equatable {
        case invalidKeyLength(Int)
        case invalidIVLength(Int)
        case cryptoFailed(Int32)

        var errorDescription: String? {
            switch self {
            case .invalidKeyLength(let n):
                return "AES-CTR 密钥必须为 16 字节，实际 \(n)"
            case .invalidIVLength(let n):
                return "AES-CTR 初始计数器必须为 16 字节，实际 \(n)"
            case .cryptoFailed(let status):
                return "AES-CTR 块加密失败（CCCrypt status=\(status)）"
            }
        }
    }

    static let blockLength = 16

    static func transform(_ data: Data, key: Data, iv: Data) throws -> Data {
        guard key.count == 16 else { throw Failure.invalidKeyLength(key.count) }
        guard iv.count == 16 else { throw Failure.invalidIVLength(iv.count) }
        if data.isEmpty { return Data() }

        let input = [UInt8](data)
        let keyBytes = [UInt8](key)
        var counter = [UInt8](iv)
        var output = [UInt8](repeating: 0, count: input.count)

        var offset = 0
        while offset < input.count {
            let keystream = try encryptBlock(counter, key: keyBytes)
            let chunk = min(blockLength, input.count - offset)
            for index in 0..<chunk {
                output[offset + index] = input[offset + index] ^ keystream[index]
            }
            incrementCounter(&counter)
            offset += blockLength
        }
        return Data(output)
    }

    /// 单块 AES-128-ECB（`CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionECBMode, ...)`）。
    private static func encryptBlock(_ block: [UInt8], key: [UInt8]) throws -> [UInt8] {
        var out = [UInt8](repeating: 0, count: blockLength)
        var moved = 0
        let status: CCCryptorStatus = block.withUnsafeBytes { blockPtr in
            key.withUnsafeBytes { keyPtr in
                CCCrypt(
                    CCOperation(kCCEncrypt),
                    CCAlgorithm(kCCAlgorithmAES),
                    CCOptions(kCCOptionECBMode),
                    keyPtr.baseAddress, key.count,
                    nil,
                    blockPtr.baseAddress, blockLength,
                    &out, blockLength,
                    &moved
                )
            }
        }
        guard status == kCCSuccess, moved == blockLength else {
            throw Failure.cryptoFailed(Int32(status))
        }
        return out
    }

    /// 16 字节计数器按大端加 1（最后字节先进位）。
    private static func incrementCounter(_ counter: inout [UInt8]) {
        for index in stride(from: counter.count - 1, through: 0, by: -1) {
            counter[index] = counter[index] &+ 1
            if counter[index] != 0 { break }
        }
    }
}
