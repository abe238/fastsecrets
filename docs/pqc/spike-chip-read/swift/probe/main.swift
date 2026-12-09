// SPIKE, not product code. Times the chip steps inside one process, with the keys the
// keymaker made (its output arrives on stdin; no new chip key is made here). Prints only
// timings. Answers: do the two steps run at the same time, what does loading a key cost,
// and is the first call slower.

import CryptoKit
import Foundation

var f: [String: Data] = [:]
while let line = readLine() {
    let p = line.split(separator: " ", maxSplits: 1)
    if p.count == 2, let d = Data(base64Encoded: String(p[1])) { f[String(p[0])] = d }
}
guard let p256Blob = f["P256_BLOB"], let kemBlob = f["MLKEM_BLOB"], let kemPub = f["MLKEM_PUB"] else {
    print("probe: missing input")
    exit(2)
}

func ms(_ a: UInt64, _ b: UInt64) -> Double { Double(b - a) / 1_000_000.0 }
func now() -> UInt64 { DispatchTime.now().uptimeNanoseconds }
func line(_ name: String, _ xs: [Double]) {
    let s = xs.sorted()
    func q(_ p: Double) -> Double { s[min(s.count - 1, Int(Double(s.count) * p))] }
    print(String(format: "%@ n=%d first=%.3f median=%.3f p05=%.3f p95=%.3f min=%.3f max=%.3f",
                 name, s.count, xs[0], q(0.5), q(0.05), q(0.95), s[0], s[s.count - 1]))
}
func u16(_ n: Int) -> Data { Data([UInt8(n >> 8), UInt8(n & 0xff)]) }
func request(_ mode: UInt8, _ ct: Data, _ peer: Data) -> Data {
    var r = Data([mode])
    if mode == 4 {
        r.append(u16(0))
    } else {
        r.append(u16(kemBlob.count)); r.append(kemBlob); r.append(ct)
    }
    if mode == 1 {
        r.append(u16(0))
    } else {
        r.append(u16(p256Blob.count)); r.append(p256Blob); r.append(peer)
    }
    return r
}

do {
    let pub = try MLKEM768.PublicKey(rawRepresentation: kemPub)
    let enc = try pub.encapsulate()
    let eph = P256.KeyAgreement.PrivateKey()
    let peer = eph.publicKey.x963Representation
    let want = enc.sharedSecret.withUnsafeBytes { Data($0) }
    let ourPub = try loadP256(p256Blob).publicKey
    let wantT = try eph.sharedSecretFromKeyAgreement(with: ourPub).withUnsafeBytes { Data($0) }

    let r0 = handle(request(2, enc.encapsulated, peer))
    let ok = r0[0] == 0 && r0.subdata(in: 1..<33) == want && r0.subdata(in: 33..<65) == wantT
    print("both_steps_match_software=\(ok)")
    if !ok { exit(1) }

    let n = 300
    for cached in [false, true] {
        keyCache.enabled = cached
        let tag = cached ? "keys_kept" : "keys_loaded_each_time"
        for (name, mode) in [("mlkem_only", UInt8(1)), ("p256_only", 4), ("both_in_turn", 2), ("both_at_once", 3)] {
            let req = request(mode, enc.encapsulated, peer)
            var xs: [Double] = []
            for _ in 0..<n {
                let t0 = now()
                let r = handle(req)
                xs.append(ms(t0, now()))
                if r[0] != 0 { print("probe: step failed"); exit(1) }
            }
            line("\(tag) \(name)", xs)
        }
    }
    keyCache.enabled = false
    var a: [Double] = []
    var b: [Double] = []
    for _ in 0..<50 {
        var t0 = now()
        _ = try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: kemBlob)
        a.append(ms(t0, now()))
        t0 = now()
        _ = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: p256Blob)
        b.append(ms(t0, now()))
    }
    line("load_mlkem_key", a)
    line("load_p256_key", b)
} catch {
    print("probe: failed")
    exit(1)
}
