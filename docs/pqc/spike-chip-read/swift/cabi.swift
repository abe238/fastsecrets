// SPIKE, not product code. The C entry point of the in-process library.

import Foundation

@_cdecl("pqchip_handle")
public func pqchip_handle(_ req: UnsafePointer<UInt8>, _ len: Int, _ out: UnsafeMutablePointer<UInt8>) -> Int32 {
    let r = handle(Data(bytes: req, count: len))
    r.copyBytes(to: out, count: 65)
    return Int32(r[0])
}
