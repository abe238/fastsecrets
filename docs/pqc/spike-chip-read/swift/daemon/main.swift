// SPIKE, not product code. The helper that stays running: a Unix socket in a folder only
// the user can enter, one request per connection (u32 length, request), 65-byte response.
// Loaded key objects are kept between requests.

import Foundation

keyCache.enabled = true
guard CommandLine.arguments.count == 2 else { exit(2) }
let path = CommandLine.arguments[1]
unlink(path)
let fd = socket(AF_UNIX, SOCK_STREAM, 0)
guard fd >= 0 else { exit(2) }
var addr = sockaddr_un()
addr.sun_family = sa_family_t(AF_UNIX)
let cap = MemoryLayout.size(ofValue: addr.sun_path)
guard path.utf8.count < cap else { exit(2) }
withUnsafeMutablePointer(to: &addr.sun_path) { p in
    p.withMemoryRebound(to: CChar.self, capacity: cap) { _ = strncpy($0, path, cap - 1) }
}
let bound = withUnsafePointer(to: &addr) {
    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
}
guard bound == 0, chmod(path, 0o600) == 0, listen(fd, 16) == 0 else { exit(2) }
print("ready")
fflush(stdout)

func readN(_ c: Int32, _ n: Int) -> Data? {
    var buf = [UInt8](repeating: 0, count: n)
    var got = 0
    while got < n {
        let r = buf.withUnsafeMutableBytes { read(c, $0.baseAddress! + got, n - got) }
        if r <= 0 { return nil }
        got += r
    }
    return Data(buf)
}

while true {
    let c = accept(fd, nil, nil)
    if c < 0 { continue }
    if let h = readN(c, 4) {
        let n = Int(h[0]) << 24 | Int(h[1]) << 16 | Int(h[2]) << 8 | Int(h[3])
        if n > 0, n < 65536, let req = readN(c, n) {
            let r = [UInt8](handle(req))
            _ = r.withUnsafeBytes { write(c, $0.baseAddress!, r.count) }
        }
    }
    close(c)
}
