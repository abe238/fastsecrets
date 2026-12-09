// afu-probe (scratch only, never in the repository): can this Mac's Secure Enclave make a
// P-256 key-agreement key and an ML-KEM-768 key with the protection class
// kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly and the flag .privateKeyUsage only, and
// use both after reloading them from their blobs? Everything stays in memory: no file, no
// keychain item, no prompt (every context forbids one). Prints step names and ok/failed with
// the error's domain and code; never a blob, a secret or a public key.

import CryptoKit
import Foundation
import LocalAuthentication
import Security

func say(_ s: String) { print("afu-probe: \(s)") }

func noPrompt() -> LAContext {
  let c = LAContext()
  c.interactionNotAllowed = true
  return c
}

func describe(_ e: Error) -> String {
  let n = e as NSError
  if let u = n.userInfo[NSUnderlyingErrorKey] as? Error { return describe(u) }
  return "\(n.domain) \(n.code)"
}

@available(macOS 26.0, *)
func run() -> Int32 {
  var err: Unmanaged<CFError>?
  guard let ac = SecAccessControlCreateWithFlags(
    nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, [.privateKeyUsage], &err)
  else {
    err?.release()
    say("access control: failed")
    return 1
  }
  say("access control: ok")
  let p: SecureEnclave.P256.KeyAgreement.PrivateKey
  let m: SecureEnclave.MLKEM768.PrivateKey
  do {
    p = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: ac, authenticationContext: noPrompt())
    say("make P-256: ok")
  } catch { say("make P-256: failed \(describe(error))"); return 1 }
  do {
    m = try SecureEnclave.MLKEM768.PrivateKey(accessControl: ac, authenticationContext: noPrompt())
    say("make ML-KEM-768: ok")
  } catch { say("make ML-KEM-768: failed \(describe(error))"); return 1 }
  print("chip keys made: 2 (one P-256, one ML-KEM-768; one key pair in the product's terms)")

  var rc: Int32 = 0
  do {
    let p2 = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: p.dataRepresentation, authenticationContext: noPrompt())
    let soft = P256.KeyAgreement.PrivateKey()
    let a = try p2.sharedSecretFromKeyAgreement(with: soft.publicKey)
    let b = try soft.sharedSecretFromKeyAgreement(with: p2.publicKey)
    say("P-256 reload and exchange: \(a == b ? "ok, secrets match" : "MISMATCH")")
    if a != b { rc = 1 }
  } catch { say("P-256 reload and exchange: failed \(describe(error))"); rc = 1 }
  do {
    let m2 = try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: m.dataRepresentation, authenticationContext: noPrompt())
    let enc = try m2.publicKey.encapsulate()
    let dec = try m2.decapsulate(enc.encapsulated)
    say("ML-KEM-768 reload and step: \(dec == enc.sharedSecret ? "ok, secrets match" : "MISMATCH")")
    if dec != enc.sharedSecret { rc = 1 }
  } catch { say("ML-KEM-768 reload and step: failed \(describe(error))"); rc = 1 }
  return rc
}

if #available(macOS 26.0, *) {
  exit(run())
} else {
  say("needs macOS 26")
  exit(1)
}
