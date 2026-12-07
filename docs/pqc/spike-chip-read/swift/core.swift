// SPIKE, not product code. The two Secure Enclave steps of a post-quantum chip read,
// behind one request format that the helper, the library and the daemon all share.
//
// Request:  mode(1) | u16 len, ML-KEM key blob | ct_pq(1088) | u16 len, P-256 key blob | ct_t(65)
//           The ML-KEM blob and ct_pq are skipped by mode 4; the P-256 blob may be empty in mode 1.
//   mode 1  ML-KEM-768 unwrap only
//   mode 2  both steps, one after the other
//   mode 3  both steps, at the same time (two threads)
//   mode 4  P-256 key agreement only
// Response: status(1, 0 = ok) | ss_pq(32) | ss_t(32)   (65 bytes, unused halves are zero)

import CryptoKit
import Foundation

final class KeyCache: @unchecked Sendable {
    var enabled = false
    var mlkem: [Data: SecureEnclave.MLKEM768.PrivateKey] = [:]
    var p256: [Data: SecureEnclave.P256.KeyAgreement.PrivateKey] = [:]
    let lock = NSLock()
}

let keyCache = KeyCache()

func loadMLKEM(_ blob: Data) throws -> SecureEnclave.MLKEM768.PrivateKey {
    if keyCache.enabled {
        keyCache.lock.lock()
        defer { keyCache.lock.unlock() }
        if let k = keyCache.mlkem[blob] { return k }
        let k = try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: blob)
        keyCache.mlkem[blob] = k
        return k
    }
    return try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: blob)
}

func loadP256(_ blob: Data) throws -> SecureEnclave.P256.KeyAgreement.PrivateKey {
    if keyCache.enabled {
        keyCache.lock.lock()
        defer { keyCache.lock.unlock() }
        if let k = keyCache.p256[blob] { return k }
        let k = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob)
        keyCache.p256[blob] = k
        return k
    }
    return try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob)
}

func mlkemDecap(_ blob: Data, _ ct: Data) throws -> Data {
    let ss = try loadMLKEM(blob).decapsulate(ct)
    return ss.withUnsafeBytes { Data($0) }
}

func p256Agree(_ blob: Data, _ peerX963: Data) throws -> Data {
    let peer = try P256.KeyAgreement.PublicKey(x963Representation: peerX963)
    let ss = try loadP256(blob).sharedSecretFromKeyAgreement(with: peer)
    return ss.withUnsafeBytes { Data($0) }
}

final class Box: @unchecked Sendable {
    var value: Data?
}

func handle(_ req: Data) -> Data {
    var fail = Data(count: 65)
    fail[0] = 1
    let b = [UInt8](req)
    var o = 0
    func take(_ n: Int) -> Data? {
        guard n >= 0, o + n <= b.count else { return nil }
        let d = Data(b[o..<(o + n)])
        o += n
        return d
    }
    func len16() -> Int? {
        guard o + 2 <= b.count else { return nil }
        let n = (Int(b[o]) << 8) | Int(b[o + 1])
        o += 2
        return n
    }
    guard let m = take(1)?.first,
          let n1 = len16(), let kemBlob = take(n1),
          let ctPQ = take(m == 4 ? 0 : 1088),
          let n2 = len16(), let p256Blob = take(n2)
    else { return fail }
    let ctT = n2 > 0 ? take(65) : Data()
    guard let peer = ctT, o == b.count else { return fail }

    var ssPQ = Data(count: 32)
    var ssT = Data(count: 32)
    do {
        switch m {
        case 1:
            ssPQ = try mlkemDecap(kemBlob, ctPQ)
        case 2:
            ssPQ = try mlkemDecap(kemBlob, ctPQ)
            ssT = try p256Agree(p256Blob, peer)
        case 3:
            let other = Box()
            let g = DispatchGroup()
            DispatchQueue.global(qos: .userInteractive).async(group: g) {
                other.value = try? p256Agree(p256Blob, peer)
            }
            ssPQ = try mlkemDecap(kemBlob, ctPQ)
            g.wait()
            guard let t = other.value else { return fail }
            ssT = t
        case 4:
            ssT = try p256Agree(p256Blob, peer)
        default:
            return fail
        }
    } catch {
        return fail
    }
    guard ssPQ.count == 32, ssT.count == 32 else { return fail }
    var out = Data([0])
    out.append(ssPQ)
    out.append(ssT)
    return out
}
