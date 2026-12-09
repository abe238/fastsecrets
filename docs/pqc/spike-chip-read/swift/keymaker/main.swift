// SPIKE, not product code. Makes one throwaway P-256 key and one throwaway ML-KEM-768 key
// in the Secure Enclave, with no user-presence flag, and writes their wrapped forms and
// public keys to stdout. Nothing is saved: no keychain item, no file. The caller keeps the
// output in memory only. A wrapped form is useless on any other Mac, and once every copy
// of it is gone the key cannot be used again.

import CryptoKit
import Foundation
import Security

guard SecureEnclave.isAvailable else {
    print("NO_SE")
    exit(3)
}
var err: Unmanaged<CFError>?
guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage], &err) else {
    exit(2)
}
do {
    let p = try SecureEnclave.P256.KeyAgreement.PrivateKey(compactRepresentable: false, accessControl: ac, authenticationContext: nil)
    let k = try SecureEnclave.MLKEM768.PrivateKey(accessControl: ac, authenticationContext: nil)
    print("OS \(ProcessInfo.processInfo.operatingSystemVersionString)")
    print("P256_BLOB \(p.dataRepresentation.base64EncodedString())")
    print("P256_PUB \(p.publicKey.x963Representation.base64EncodedString())")
    print("MLKEM_BLOB \(k.dataRepresentation.base64EncodedString())")
    print("MLKEM_PUB \(k.publicKey.rawRepresentation.base64EncodedString())")
    // For the variant that keeps the P-256 half outside the chip: a throwaway software key.
    let soft = P256.KeyAgreement.PrivateKey()
    print("SOFT_P256_SCALAR \(soft.rawRepresentation.base64EncodedString())")
    print("SOFT_P256_PUB \(soft.publicKey.x963Representation.base64EncodedString())")
} catch {
    print("KEYGEN_FAILED")
    exit(4)
}
