// _fastsecrets-chip: the ML-KEM-768 step of a post-quantum chip key, for fastsecrets.
//
// Apple offers the Secure Enclave's ML-KEM-768 in Swift only (CryptoKit), so this small
// program does that one step and the main binary links no Swift (plan 3.1, D21). The
// binary does the P-256 step itself, joins the two secrets and opens the entry.
//
// It takes no arguments, reads no environment variable, opens no file and keeps nothing:
// one request on standard input, one answer on standard output, then it exits. Nothing
// secret and no key blob is ever in an argument, a variable or a file.
//
// Request:  "FSC1" | kind (1 byte) | body
//   kind 1  can this Mac hold a key        body: none
//   kind 2  make a key                     body: none
//   kind 3  public halves of a pair        body: u16 n, P-256 blob (n) | u16 m, ML-KEM blob (m)
//   kind 4  the ML-KEM step                body: u16 m, ML-KEM blob (m) | count (1, 1 to 4) |
//                                                count x ciphertext (1,088 each)
// Answer:   "FSC1" | build (1 byte: 1 chip keys, 2 test keys) | kind (1 byte) | body
//   kind 1  one byte: 0 yes, 1 no (macOS older than 26), 2 no (no Secure Enclave)
//   kind 2  u16 n, P-256 blob | u16 m, ML-KEM blob | P-256 public, x9.63 (65) |
//           ML-KEM-768 public (1,184)
//   kind 3  P-256 public, x9.63 (65) | ML-KEM-768 public (1,184)
//   kind 4  ML-KEM-768 public of the key (1,184) | count x shared secret (32 each)
// u16 is big-endian. A blob is 32 to 4,096 bytes. Any failure: exit 1, one line on standard
// error that holds no key material and nothing from the request, nothing on standard
// output. Exit 0 only with a whole answer written.
//
// Built by scripts/build-chip-helper.sh. With `--test-keys` it is built with the flag
// FASTSECRETS_TEST_KEYS, which swaps the chip keys for software keys (for machines with no
// Secure Enclave) and marks every answer with build byte 2. A packaged build never has it.
//
// Parts follow age-plugin-se 0.3.0 (MIT, Copyright (c) 2023 Remko Tronçon): the flags for
// access control "none" (Plugin.swift 29-53; the protection class differs, see
// `protectionClass`) and the key types (Crypto.swift 81-125).

import CryptoKit
import Foundation
import LocalAuthentication
import Security

let magic: [UInt8] = Array("FSC1".utf8)
let maxRequest = 16 * 1024
let minBlob = 32
let maxBlob = 4096
let ctBytes = 1088
let maxCiphertexts = 4

#if FASTSECRETS_TEST_KEYS
  let buildByte: UInt8 = 2
  // Kept in the binary on purpose: scripts/package.sh refuses a helper that holds it.
  let errorPrefix = "_fastsecrets-chip (FASTSECRETS-CHIP-TEST-KEYS-BUILD)"
#else
  let buildByte: UInt8 = 1
  let errorPrefix = "_fastsecrets-chip"
#endif

/// The protection class of a key this program makes. A decision (plan U19 and 3.5,
/// 2026-12-08 UTC), not a lookup: age-plugin-se 0.3.0 uses
/// `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` for every key (Plugin.swift 47-50), and so
/// did this program before. With that class a read from a shell or a background job failed
/// from 11 to 16 seconds after the screen locked until it was unlocked (measured on an M5);
/// the hourly sync, which decrypts every scope, would fail the same way. "After first
/// unlock" keeps the key usable while the screen is locked, once the user has unlocked the
/// Mac with their password since it started; before that nothing can use it (by the
/// class's definition, not measured). On the M5, reads from a shell, a launchd job and an
/// SSH session all worked through a two-minute lock. The cost: any program running as the
/// user, including one started while the Mac is locked (a launchd or cron job, an SSH
/// login), can use the key while the Mac is locked, not only while it is in use. Still this
/// device only. The flags stay those of access control "none" (`.privateKeyUsage` only).
/// The class is fixed when a key is made: a key made by the plugin, or by this program
/// before, keeps "when unlocked".
let protectionClass = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
let protectionFlags: SecAccessControlCreateFlags = [.privateKeyUsage]

func fail(_ why: String) -> Never {
  FileHandle.standardError.write("\(errorPrefix): \(why)\n".data(using: .utf8)!)
  exit(1)
}

/// Reads standard input to its end, refusing more than `maxRequest` bytes.
func readRequest() -> [UInt8] {
  var out = [UInt8]()
  var buf = [UInt8](repeating: 0, count: 4096)
  while true {
    let n = read(0, &buf, buf.count)
    if n == 0 { break }
    if n < 0 {
      if errno == EINTR { continue }
      fail("cannot read the request")
    }
    out.append(contentsOf: buf[0..<n])
    if out.count > maxRequest { fail("the request is too large") }
  }
  return out
}

/// Writes the whole answer to standard output. A broken output ends the program (SIGPIPE
/// is at its default; a write error otherwise).
func writeAnswer(_ bytes: [UInt8]) {
  var off = 0
  while off < bytes.count {
    let n = bytes[off...].withUnsafeBytes { write(1, $0.baseAddress, $0.count) }
    if n < 0 {
      if errno == EINTR { continue }
      exit(1)
    }
    off += n
  }
}

struct Reader {
  let b: [UInt8]
  var o = 0
  mutating func take(_ n: Int) -> [UInt8]? {
    guard n >= 0, o + n <= b.count else { return nil }
    defer { o += n }
    return Array(b[o..<(o + n)])
  }
  mutating func blob() -> Data? {
    guard let l = take(2) else { return nil }
    let n = (Int(l[0]) << 8) | Int(l[1])
    guard n >= minBlob, n <= maxBlob, let d = take(n) else { return nil }
    return Data(d)
  }
  var atEnd: Bool { o == b.count }
}

func u16Blob(_ d: Data) -> [UInt8] {
  [UInt8(d.count >> 8), UInt8(d.count & 0xff)] + [UInt8](d)
}

/// A context that forbids any prompt: a key that would need Touch ID or a passcode fails at
/// once instead of asking (plan 5.2 item 4).
func noPrompt() -> LAContext {
  let c = LAContext()
  c.interactionNotAllowed = true
  return c
}

func accessControl() -> SecAccessControl {
  var err: Unmanaged<CFError>?
  guard let ac = SecAccessControlCreateWithFlags(nil, protectionClass, protectionFlags, &err) else {
    err?.release()
    fail("cannot make the access control object")
  }
  return ac
}

// The key operations, chip or software. Each returns nil on any failure; the caller names
// the step in its one line, never the reason (which could quote key material).
@available(macOS 26.0, *)
enum Keys {
  #if FASTSECRETS_TEST_KEYS
    // Software keys through CryptoKit: the P-256 blob is the private key's x9.63 form (the
    // binary's test feature loads it through Security.framework), the ML-KEM blob its seed.
    static func make() -> (Data, Data, Data, Data)? {
      let p = P256.KeyAgreement.PrivateKey()
      guard let m = try? MLKEM768.PrivateKey() else { return nil }
      return (p.x963Representation, m.seedRepresentation, p.publicKey.x963Representation, m.publicKey.rawRepresentation)
    }
    static func p256Public(_ blob: Data) -> Data? {
      (try? P256.KeyAgreement.PrivateKey(x963Representation: blob))?.publicKey.x963Representation
    }
    static func mlkem(_ blob: Data) -> (Data, (Data) -> Data?)? {
      guard blob.count == 64, let k = try? MLKEM768.PrivateKey(seedRepresentation: blob, publicKey: nil) else { return nil }
      return (k.publicKey.rawRepresentation, { ct in (try? k.decapsulate(ct))?.withUnsafeBytes { Data($0) } })
    }
  #else
    static func make() -> (Data, Data, Data, Data)? {
      let ac = accessControl()
      // compactRepresentable: true, the initializer's default, as the plugin makes it
      // (Crypto.swift 97).
      guard let p = try? SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: ac, authenticationContext: noPrompt()),
        let m = try? SecureEnclave.MLKEM768.PrivateKey(accessControl: ac, authenticationContext: noPrompt())
      else { return nil }
      return (p.dataRepresentation, m.dataRepresentation, p.publicKey.x963Representation, m.publicKey.rawRepresentation)
    }
    static func p256Public(_ blob: Data) -> Data? {
      (try? SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob, authenticationContext: noPrompt()))?
        .publicKey.x963Representation
    }
    static func mlkem(_ blob: Data) -> (Data, (Data) -> Data?)? {
      guard let k = try? SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: blob, authenticationContext: noPrompt())
      else { return nil }
      return (k.publicKey.rawRepresentation, { ct in (try? k.decapsulate(ct))?.withUnsafeBytes { Data($0) } })
    }
  #endif
}

/// 0 yes, 1 macOS older than 26, 2 no Secure Enclave. The test-keys build needs no chip.
func probe() -> UInt8 {
  guard #available(macOS 26.0, *) else { return 1 }
  #if FASTSECRETS_TEST_KEYS
    return 0
  #else
    return SecureEnclave.isAvailable ? 0 : 2
  #endif
}

if CommandLine.arguments.count != 1 {
  fail("takes no arguments")
}
var req = Reader(b: readRequest())
guard req.take(4) == magic, let kind = req.take(1)?.first else { fail("not a request") }
var answer = magic + [buildByte, kind]

switch kind {
case 1:
  guard req.atEnd else { fail("not a request") }
  answer.append(probe())
case 2, 3, 4:
  guard #available(macOS 26.0, *) else { fail("this Mac runs macOS older than 26") }
  if kind == 2 {
    guard req.atEnd else { fail("not a request") }
    guard let made = Keys.make() else { fail("making a key failed") }
    let (p, m, pp, mp) = made
    guard p.count >= minBlob, p.count <= maxBlob, m.count >= minBlob, m.count <= maxBlob, pp.count == 65, mp.count == 1184
    else { fail("making a key gave an unexpected size") }
    answer += u16Blob(p) + u16Blob(m) + [UInt8](pp) + [UInt8](mp)
  } else if kind == 3 {
    guard let p = req.blob(), let m = req.blob(), req.atEnd else { fail("not a request") }
    guard let pp = Keys.p256Public(p), pp.count == 65 else { fail("the P-256 key does not load") }
    guard let loaded = Keys.mlkem(m), loaded.0.count == 1184 else { fail("the ML-KEM key does not load") }
    answer += [UInt8](pp) + [UInt8](loaded.0)
  } else {
    guard let m = req.blob(), let count = req.take(1)?.first, (1...maxCiphertexts).contains(Int(count)) else {
      fail("not a request")
    }
    var cts = [Data]()
    for _ in 0..<Int(count) {
      guard let ct = req.take(ctBytes) else { fail("not a request") }
      cts.append(Data(ct))
    }
    guard req.atEnd else { fail("not a request") }
    guard let loaded = Keys.mlkem(m), loaded.0.count == 1184 else { fail("the ML-KEM key does not load") }
    let decap = loaded.1
    answer += [UInt8](loaded.0)
    for ct in cts {
      guard var ss = decap(ct), ss.count == 32 else { fail("the ML-KEM step failed") }
      answer += [UInt8](ss)
      ss.resetBytes(in: 0..<ss.count)
    }
  }
default:
  fail("not a request")
}
writeAnswer(answer)
// Best effort: the answer held the shared secrets (Swift arrays give no stronger promise).
for i in answer.indices { answer[i] = 0 }
exit(0)
