// The secrets for the chip-entry vectors, computed by Apple CryptoKit and never by the
// reader's own joining code, so the Rust test checks the joining step against another
// implementation (T19). Software keys only: every key here is made-up test data that
// protects nothing. Run by make.sh; arguments and answers are hex.
//
//   keys    SEED64 SCALAR32           -> mlkem_public (1184) and p256_x963 (65)
//   secrets SEED64 SCALAR32 SHARE1153 -> ss_pq (32) and ss_t (32)

import CryptoKit
import Foundation

func unhex(_ s: String) -> Data {
  var d = Data()
  var i = s.startIndex
  while i < s.endIndex {
    let j = s.index(i, offsetBy: 2)
    d.append(UInt8(s[i..<j], radix: 16)!)
    i = j
  }
  return d
}

func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

let a = CommandLine.arguments
let mlkem = try! MLKEM768.PrivateKey(seedRepresentation: unhex(a[2]), publicKey: nil)
let p256 = try! P256.KeyAgreement.PrivateKey(rawRepresentation: unhex(a[3]))
switch a[1] {
case "keys":
  print("mlkem_public=\(hex(mlkem.publicKey.rawRepresentation))")
  print("p256_x963=\(hex(p256.publicKey.x963Representation))")
case "secrets":
  let share = unhex(a[4])
  let ssPQ = try! mlkem.decapsulate(share.prefix(1088))
  let peer = try! P256.KeyAgreement.PublicKey(x963Representation: share.suffix(65))
  let ssT = try! p256.sharedSecretFromKeyAgreement(with: peer)
  print("ss_pq=\(hex(ssPQ.withUnsafeBytes { Data($0) }))")
  print("ss_t=\(hex(ssT.withUnsafeBytes { Data($0) }))")
default:
  fatalError("unknown request")
}
