// Scratch probe for W0: one helper-shaped binary with a macOS 14 deployment target that
// names the macOS 26 chip type behind an availability check. It must start everywhere and
// say why this Mac can or cannot hold a post-quantum chip key.
import CryptoKit
import Foundation
import Security

@available(macOS 26.0, *)
func tryMake() -> String {
    var err: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage], &err) else {
        return "access control object not made"
    }
    do {
        // On a runner this is a throwaway key in a throwaway machine; its wrapped form is dropped here.
        _ = try SecureEnclave.MLKEM768.PrivateKey(accessControl: ac, authenticationContext: nil)
        return "made a key"
    } catch {
        let e = error as NSError
        return "refused: \(e.domain) \(e.code)"
    }
}

print("os: \(ProcessInfo.processInfo.operatingSystemVersionString)")
#if arch(arm64)
print("arch: arm64")
#else
print("arch: x86_64")
#endif
if #available(macOS 26.0, *) {
    print("chip available: \(SecureEnclave.isAvailable)")
    print(SecureEnclave.isAvailable ? "answer: yes" : "answer: no, no Secure Enclave")
    if CommandLine.arguments.contains("--try-make") {
        print("try-make: \(tryMake())")
    }
} else {
    print("answer: no, macOS older than 26")
}
