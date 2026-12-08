// chip-prompt-key: a TEST-ONLY tool for the test `a_key_that_needs_a_prompt_fails_at_once`
// (tests/chip_real.rs). It is never packaged and never installed: it is not the chip helper
// (chip-helper/), and scripts/package.sh does not know it. It makes a chip key that needs the
// user (Touch ID or a passcode) for every use, so it runs only where no person's screen is
// involved (GitHub's macos-26 machine), never on a Mac in use.
//
// One argument:
//   make     makes one P-256 key-agreement key and one ML-KEM-768 key in the Secure Enclave,
//            protection class kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly (as the helper)
//            with the flags [.privateKeyUsage, .userPresence], or [.privateKeyUsage,
//            .devicePasscode] when the first cannot be made; one line on standard error
//            says which. Making a key never shows a prompt (a context that forbids it).
//            Standard output: the helper's kind 2 answer, "FSC1" | 1 | 2 | u16 n, P-256
//            blob | u16 m, ML-KEM blob | P-256 public, x9.63 (65) | ML-KEM-768 public (1,184).
//   control  reads one P-256 blob (u16 length, blob) on standard input, loads it with a
//            plain LAContext (interaction allowed) and tries one key agreement with a fresh
//            software public key. One line on standard output: `control: succeeded`, or
//            `control: failed <domain> <code>`. It shows what this machine does WITHOUT the
//            mechanism that forbids prompts: with nobody to answer, it should block.
// Blobs only in memory and pipes. Exit 1 on any other failure, with one line on standard
// error that holds no key material.

import CryptoKit
import Foundation
import LocalAuthentication
import Security

func fail(_ why: String) -> Never {
  FileHandle.standardError.write("chip-prompt-key: \(why)\n".data(using: .utf8)!)
  exit(1)
}

func readAll() -> [UInt8] {
  var out = [UInt8]()
  var buf = [UInt8](repeating: 0, count: 4096)
  while true {
    let n = read(0, &buf, buf.count)
    if n == 0 { break }
    if n < 0 {
      if errno == EINTR { continue }
      fail("cannot read standard input")
    }
    out.append(contentsOf: buf[0..<n])
    if out.count > 16 * 1024 { fail("the input is too large") }
  }
  return out
}

func u16Blob(_ d: Data) -> [UInt8] {
  [UInt8(d.count >> 8), UInt8(d.count & 0xff)] + [UInt8](d)
}

func noPrompt() -> LAContext {
  let c = LAContext()
  c.interactionNotAllowed = true
  return c
}

/// The error's domain and code; the innermost one when it wraps another.
func describe(_ e: Error) -> String {
  let n = e as NSError
  if let u = n.userInfo[NSUnderlyingErrorKey] as? Error { return describe(u) }
  return "\(n.domain) \(n.code)"
}

@available(macOS 26.0, *)
func run(_ mode: String) {
  switch mode {
  case "make":
    let tries: [(String, SecAccessControlCreateFlags)] = [
      ("userPresence", [.privateKeyUsage, .userPresence]),
      ("devicePasscode", [.privateKeyUsage, .devicePasscode]),
    ]
    var made: (Data, Data, Data, Data)?
    for (name, flags) in tries {
      var err: Unmanaged<CFError>?
      guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, flags, &err) else {
        err?.release()
        continue
      }
      if let p = try? SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: ac, authenticationContext: noPrompt()),
        let m = try? SecureEnclave.MLKEM768.PrivateKey(accessControl: ac, authenticationContext: noPrompt())
      {
        FileHandle.standardError.write("chip-prompt-key: made with the flag \(name)\n".data(using: .utf8)!)
        made = (p.dataRepresentation, m.dataRepresentation, p.publicKey.x963Representation, m.publicKey.rawRepresentation)
        break
      }
    }
    guard let made else { fail("making a key failed with both flags") }
    let (p, m, pp, mp) = made
    var answer = Array("FSC1".utf8) + [1, 2] + u16Blob(p) + u16Blob(m) + [UInt8](pp) + [UInt8](mp)
    var off = 0
    while off < answer.count {
      let n = answer[off...].withUnsafeBytes { write(1, $0.baseAddress, $0.count) }
      if n < 0 {
        if errno == EINTR { continue }
        exit(1)
      }
      off += n
    }
    for i in answer.indices { answer[i] = 0 }
  case "control":
    let input = readAll()
    guard input.count >= 2 else { fail("no blob") }
    let n = (Int(input[0]) << 8) | Int(input[1])
    guard input.count == 2 + n else { fail("not one blob") }
    let blob = Data(input[2...])
    do {
      let k = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob, authenticationContext: LAContext())
      _ = try k.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PrivateKey().publicKey)
      print("control: succeeded")
    } catch {
      print("control: failed \(describe(error))")
    }
  default:
    fail("usage: chip-prompt-key make|control")
  }
}

guard CommandLine.arguments.count == 2 else { fail("usage: chip-prompt-key make|control") }
if #available(macOS 26.0, *) {
  run(CommandLine.arguments[1])
} else {
  fail("needs macOS 26 or later")
}
exit(0)
