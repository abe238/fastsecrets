// _fastsecrets-chip: the ML-KEM-768 step of a post-quantum chip key, for fastsecrets.
//
// Apple offers the Secure Enclave's ML-KEM-768 in Swift only (CryptoKit), so this small
// program does that one step and the main binary links no Swift (plan 3.1, D21). The
// binary does the P-256 step itself, joins the two secrets and opens the entry.
//
// Two ways to run, one program (plan 5.9):
//
// Per read (no arguments): one request on standard input, one answer on standard output,
// then it exits. It reads no environment variable, opens no file and keeps nothing.
//
// Served (`_fastsecrets-chip serve <absolute path of the run folder>`): the default for a
// chip key, started by a native chip read that finds none, unless the user turned it off
// (`fastsecrets chip-helper off`). It stays running behind a local socket, `chip-<version>.sock` in
// that folder, and answers the same kind 4 request, one connection at a time, each
// connection one request. Its life is in `serve` below. It reads no environment variable
// and computes nothing from a relative path. It writes no file but its socket and, into
// its lock file `chip-<version>.lock`, its start time (seconds, as text). No log.
//
// Nothing secret and no key blob is ever in an argument, a variable or a file.
//
// Request:  "FSC1" | kind (1 byte) | body
//   kind 1  can this Mac hold a key        body: none                 (per read only)
//   kind 2  make a key                     body: none                 (per read only)
//   kind 3  public halves of a pair        body: u16 n, P-256 blob (n) | u16 m, ML-KEM blob (m)
//                                                                     (per read only)
//   kind 4  the ML-KEM step                body: u16 m, ML-KEM blob (m) | count (1, 1 to 4) |
//                                                count x ciphertext (1,088 each)
//   kind 8  exit                           body: none                 (served only)
// Answer:   "FSC1" | build (1 byte: 1 chip keys, 2 test keys) | kind (1 byte) | body
//   kind 1  one byte: 0 yes, 1 no (macOS older than 26), 2 no (no Secure Enclave)
//   kind 2  u16 n, P-256 blob | u16 m, ML-KEM blob | P-256 public, x9.63 (65) |
//           ML-KEM-768 public (1,184)
//   kind 3  P-256 public, x9.63 (65) | ML-KEM-768 public (1,184)
//   kind 4  ML-KEM-768 public of the key (1,184) | count x shared secret (32 each)
//   kind 8  nothing more; the helper has removed its socket and exits
// u16 is big-endian. A blob is 32 to 4,096 bytes. Per read, any failure: exit 1, one line
// on standard error that holds no key material and nothing from the request, nothing on
// standard output; exit 0 only with a whole answer written. Served, a request it does not
// answer (any kind but 4 and 8, anything malformed, a failed chip step) is declined: the
// connection is closed without a byte written.
//
// Built by scripts/build-chip-helper.sh, which also compiles in `helperVersion` (the
// content of libexec/fastsecrets/VERSION) for the socket's and the lock's names. With
// `--test-keys` it is built with the flag FASTSECRETS_TEST_KEYS, which swaps the chip keys
// for software keys (for machines with no Secure Enclave), marks every answer with build
// byte 2, and accepts the test-only serve arguments and the test-only kind 9 (see
// `TestOptions`). A packaged build never has it.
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
let kindMlkem: UInt8 = 4
let kindExit: UInt8 = 8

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

/// The body of a kind 4 request: the ML-KEM blob and its ciphertexts. Nil for anything but
/// the exact form. Both modes read it here, so the two cannot drift apart.
struct MlkemRequest {
  let blob: Data
  let cts: [Data]
}

func parseMlkem(_ r: inout Reader) -> MlkemRequest? {
  guard let m = r.blob(), let count = r.take(1)?.first, (1...maxCiphertexts).contains(Int(count)) else { return nil }
  var cts = [Data]()
  for _ in 0..<Int(count) {
    guard let ct = r.take(ctBytes) else { return nil }
    cts.append(Data(ct))
  }
  guard r.atEnd else { return nil }
  return MlkemRequest(blob: m, cts: cts)
}

/// The whole kind 4 answer from a loaded key (its public half and its decapsulation). Nil
/// when a step fails. Both modes build it here, byte for byte the same.
func mlkemAnswer(_ publicKey: Data, _ decap: (Data) -> Data?, _ cts: [Data]) -> [UInt8]? {
  // Room for the whole answer first, so adding the secrets never moves the array and leaves
  // a copy of one behind (the served helper lives up to 10 minutes).
  var answer = [UInt8]()
  answer.reserveCapacity(magic.count + 2 + publicKey.count + 32 * cts.count)
  answer += magic + [buildByte, kindMlkem] + [UInt8](publicKey)
  for ct in cts {
    guard var ss = decap(ct), ss.count == 32 else {
      wipe(&answer)
      return nil
    }
    answer += [UInt8](ss)
    ss.resetBytes(in: 0..<ss.count)
  }
  return answer
}

/// Best effort: Swift arrays give no stronger promise.
func wipe(_ a: inout [UInt8]) {
  for i in a.indices { a[i] = 0 }
}

// ---- per read -----------------------------------------------------------------------

func perRead() -> Never {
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
      guard let m = parseMlkem(&req) else { fail("not a request") }
      guard let loaded = Keys.mlkem(m.blob), loaded.0.count == 1184 else { fail("the ML-KEM key does not load") }
      guard let a = mlkemAnswer(loaded.0, loaded.1, m.cts) else { fail("the ML-KEM step failed") }
      answer = a
    }
  default:
    // Kind 8 (exit) is for the served helper only: declined here like any unknown kind.
    fail("not a request")
  }
  writeAnswer(answer)
  // Best effort: the answer held the shared secrets (Swift arrays give no stronger promise).
  wipe(&answer)
  exit(0)
}

// ---- served -------------------------------------------------------------------------

/// The serve arguments a test may add. Only the test-keys build accepts any; the chip
/// build refuses every extra argument. The binary never passes one.
struct TestOptions {
  /// Exit after this long without a read, a kind 4 request (default 10 minutes).
  var idleMs = 600_000
  /// Sleep this long before writing each kind 4 answer.
  var delayMs = 0
  /// Answer kind 4 wrongly: "bytes" (a short answer, not one of the protocol), "secrets"
  /// (the right lengths and public half, wrong secrets), "public" (another key's public
  /// half).
  var garbage: String? = nil
  /// Read each kind 4 request and never answer it (the request timer ends the helper).
  var hang = false
  /// The request timer (default 5 seconds from the accept).
  var requestLimitMs = 5_000
  /// How often the socket file is checked between requests (default 10 seconds).
  var checkMs = 10_000
  /// Take this user id as the helper's own in the peer check, so a test sees a connection
  /// from "another user" closed with no answer.
  var peerUid: uid_t? = nil
}

/// The test-only kind: answers "FSC1", build, 9, the number of loaded keys (1 byte) and the
/// number of connections accepted before this one (4 bytes, big-endian).
let kindCount: UInt8 = 9

func parseServe(_ args: [String]) -> (String, TestOptions) {
  // args[0] is the program, args[1] "serve".
  guard args.count >= 3 else { fail("serve needs the run folder") }
  let run = args[2]
  var o = TestOptions()
  #if FASTSECRETS_TEST_KEYS
    var i = 3
    func value() -> Int {
      guard i + 1 < args.count, let n = Int(args[i + 1]), n >= 0, n <= 86_400_000 else { fail("a test option needs a number") }
      i += 2
      return n
    }
    while i < args.count {
      switch args[i] {
      case "--idle-ms": o.idleMs = value()
      case "--delay-ms": o.delayMs = value()
      case "--request-limit-ms": o.requestLimitMs = max(1, value())
      case "--check-ms": o.checkMs = max(1, value())
      case "--peer-uid": o.peerUid = uid_t(value())
      case "--hang":
        o.hang = true
        i += 1
      case "--garbage":
        guard i + 1 < args.count, ["bytes", "secrets", "public"].contains(args[i + 1]) else { fail("--garbage takes bytes, secrets or public") }
        o.garbage = args[i + 1]
        i += 2
      default: fail("unknown test option")
      }
    }
  #else
    guard args.count == 3 else { fail("serve takes the run folder only") }
  #endif
  return (run, o)
}

func monotonicMs() -> UInt64 {
  // CLOCK_MONOTONIC counts while the Mac sleeps: an idle helper is gone after a long sleep.
  clock_gettime_nsec_np(CLOCK_MONOTONIC) / 1_000_000
}

/// Sleeps `ms` milliseconds (bounded by the caller; the request timer may end it first).
func sleepMs(_ ms: Int) {
  var t = timespec(tv_sec: ms / 1000, tv_nsec: (ms % 1000) * 1_000_000)
  var left = timespec()
  while nanosleep(&t, &left) != 0 && errno == EINTR { t = left }
}

/// Objects that must live as long as the process (the signal sources).
var keptAlive: [AnyObject] = []

/// Calls `body` with `path` as a socket address. Nil when the path does not fit `sun_path`
/// with its final zero (104 bytes on macOS, so 103 at most): the binary makes the same
/// check and does not start a helper for such a path.
func withSocketAddress<T>(_ path: String, _ body: (UnsafePointer<sockaddr>, socklen_t) -> T) -> T? {
  var a = sockaddr_un()
  let bytes = Array(path.utf8)
  guard !bytes.isEmpty, bytes.count < MemoryLayout.size(ofValue: a.sun_path) else { return nil }
  a.sun_family = sa_family_t(AF_UNIX)
  a.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
  withUnsafeMutableBytes(of: &a.sun_path) { p in
    for (k, b) in bytes.enumerated() { p[k] = b }
  }
  return withUnsafePointer(to: &a) {
    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
  }
}

/// What every exit path needs: the socket's path and what it was when bound. Read from the
/// request timer's and the signal handlers' threads too, so behind a lock; `quit` keeps the
/// lock until `_exit`, so a second exit path waits for the first.
final class Life {
  let lock = NSLock()
  let sockPath: String
  var bound: (dev_t, ino_t)? = nil

  init(sockPath: String) { self.sockPath = sockPath }

  func setBound(_ b: (dev_t, ino_t)) {
    lock.lock()
    bound = b
    lock.unlock()
  }

  /// True when the file at the socket's path is the socket this helper bound. Caller holds
  /// `lock`.
  private func oursLocked() -> Bool {
    guard let b = bound else { return false }
    var st = stat()
    return lstat(sockPath, &st) == 0 && (st.st_mode & S_IFMT) == S_IFSOCK && st.st_dev == b.0 && st.st_ino == b.1
  }

  func ours() -> Bool {
    lock.lock()
    defer { lock.unlock() }
    return oursLocked()
  }

  /// Removes the socket, only when it is still the one this helper bound (a successor's is
  /// never touched: it can only bind after this helper's lock is gone, and the binary
  /// removes a socket only when its device and inode match the ones it connected to).
  /// Caller holds `lock`.
  private func unlinkLocked() {
    if oursLocked() { unlink(sockPath) }
    bound = nil
  }

  /// Every exit: the socket first, then `_exit` (never `exit`: another thread may be inside
  /// the chip call). The lock on the lock file drops with the process.
  func quit(_ code: Int32) -> Never {
    lock.lock()
    unlinkLocked()
    _exit(code)
  }

  /// The exit request: the socket is removed before the answer, so a caller that has the
  /// answer finds no socket.
  func quitAfter(_ conn: Int32, _ answer: [UInt8]) -> Never {
    lock.lock()
    unlinkLocked()
    _ = writeAll(conn, answer)
    _exit(0)
  }
}

/// Writes all of `bytes` to a nonblocking socket, waiting with `poll` (the request timer
/// bounds the wait). False when the peer is gone.
func writeAll(_ fd: Int32, _ bytes: [UInt8]) -> Bool {
  var off = 0
  while off < bytes.count {
    let n = bytes[off...].withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
    if n > 0 {
      off += n
    } else if n < 0 && errno == EINTR {
      continue
    } else if n < 0 && errno == EAGAIN {
      var p = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
      _ = poll(&p, 1, 1000)
    } else {
      return false
    }
  }
  return true
}

/// The lock that says this helper is the one alive for this version (plan 5.9). Descriptor
/// 3 is taken only when it is the lock file at `path` (same device and inode) and the lock
/// holds on it; a stray descriptor 3 is never taken for the lock, and is closed so it cannot
/// keep another lock alive. Otherwise the file is opened here (tests start helpers this
/// way). Nil when the lock is held by another: the caller exits.
func takeLock(_ path: String) -> Int32? {
  var d3 = stat()
  if fstat(3, &d3) == 0 {
    var p = stat()
    if lstat(path, &p) == 0, (p.st_mode & S_IFMT) == S_IFREG, d3.st_dev == p.st_dev, d3.st_ino == p.st_ino,
      flock(3, LOCK_EX | LOCK_NB) == 0
    {
      _ = fcntl(3, F_SETFD, FD_CLOEXEC)
      return 3
    }
    close(3)
  }
  let fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
  guard fd >= 0 else { return nil }
  guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
    close(fd)
    return nil
  }
  return fd
}

/// The run folder before use: a folder and no link, owned by this user, no group or other
/// bits. After this check the helper works by path; a folder swapped between the check and
/// the use needs a process running as the same user, which plan 5.9 already trusts.
func folderOK(_ path: String) -> Bool {
  var st = stat()
  guard lstat(path, &st) == 0 else { return false }
  return (st.st_mode & S_IFMT) == S_IFDIR && st.st_uid == geteuid() && (st.st_mode & 0o077) == 0
}

/// Device, inode, size and modification time of a file, followed through a link.
func fileId(_ path: String) -> [Int64]? {
  var st = stat()
  guard stat(path, &st) == 0 else { return nil }
  return [Int64(st.st_dev), Int64(bitPattern: UInt64(st.st_ino)), Int64(st.st_size), Int64(st.st_mtimespec.tv_sec), Int64(st.st_mtimespec.tv_nsec)]
}

/// Loaded ML-KEM keys, at most 4, keyed by the wrapped blob's bytes; a fifth replaces the
/// one unused longest. A handle stands for a key whose private half stays in the chip.
@available(macOS 26.0, *)
final class KeyCache {
  struct Entry {
    let blob: Data
    let publicKey: Data
    let decap: (Data) -> Data?
    var used: UInt64
  }
  var entries: [Entry] = []
  var clock: UInt64 = 0
  static let most = 4

  /// The kind 4 answer, or nil (declined). A failure with a handle that was loaded before
  /// drops it, loads the key once more and tries once more: what a handle that stays loaded
  /// does across a screen lock or sleep is not known (U18), so nothing may depend on it.
  func answer(_ req: MlkemRequest) -> [UInt8]? {
    clock += 1
    if let i = entries.firstIndex(where: { $0.blob == req.blob }) {
      entries[i].used = clock
      if let a = mlkemAnswer(entries[i].publicKey, entries[i].decap, req.cts) { return a }
      entries.remove(at: i)
    }
    // Loaded with interaction not allowed (Keys.mlkem), as per read.
    guard let loaded = Keys.mlkem(req.blob), loaded.0.count == 1184 else { return nil }
    guard let a = mlkemAnswer(loaded.0, loaded.1, req.cts) else { return nil }
    if entries.count >= KeyCache.most, let old = entries.indices.min(by: { entries[$0].used < entries[$1].used }) {
      entries.remove(at: old)
    }
    entries.append(Entry(blob: req.blob, publicKey: loaded.0, decap: loaded.1, used: clock))
    return a
  }
}

/// Reads one request from an accepted, nonblocking connection: to its end (the caller
/// half-closes), at most `maxRequest` bytes. Nil (declined) for a peer that sends nothing
/// for 1 second, an error, or too many bytes. A peer that keeps sending slowly is ended by
/// the request timer, not here.
func readConnection(_ fd: Int32) -> [UInt8]? {
  var out = [UInt8]()
  var buf = [UInt8](repeating: 0, count: 4096)
  while true {
    let n = read(fd, &buf, buf.count)
    if n == 0 { return out }
    if n > 0 {
      out.append(contentsOf: buf[0..<n])
      if out.count > maxRequest { return nil }
      continue
    }
    if errno == EINTR { continue }
    guard errno == EAGAIN else { return nil }
    var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
    let r = poll(&p, 1, 1000)
    if r == 0 { return nil }
    if r < 0 && errno != EINTR { return nil }
  }
}

/// `_fastsecrets-chip serve RUN`: start order and life of the helper that stays running
/// (plan 5.9 and the W4c contract). Never returns.
@available(macOS 26.0, *)
func serve(_ args: [String]) -> Never {
  let (run, opts) = parseServe(args)
  let program = args[0]
  // Nothing is computed from a relative path: the program file's check and the folder.
  guard program.hasPrefix("/"), run.hasPrefix("/") else { fail("serve needs absolute paths") }
  // The program file as started: a replacement at any later moment is seen at the next
  // request, before any key work.
  guard let programId = fileId(program) else { fail("the program file is gone") }
  let sockPath = run + "/chip-\(helperVersion).sock"
  let lockPath = run + "/chip-\(helperVersion).lock"
  guard withSocketAddress(sockPath, { _, _ in true }) != nil else { fail("the socket path is longer than the system allows") }
  let life = Life(sockPath: sockPath)

  // Signals first, so an end signal at any later moment removes the socket. SIGPIPE: a
  // reader that gave up after its 250 ms must not end the helper when the late answer is
  // written (the accepted sockets also get SO_NOSIGPIPE). The end signals are ignored as
  // signals and taken on a queue instead, where the exit path may run any code.
  signal(SIGPIPE, SIG_IGN)
  let queue = DispatchQueue(label: "fastsecrets.chip.serve")
  for sig in [SIGTERM, SIGHUP, SIGINT] {
    signal(sig, SIG_IGN)
    let s = DispatchSource.makeSignalSource(signal: sig, queue: queue)
    s.setEventHandler { life.quit(0) }
    s.resume()
    keptAlive.append(s)
  }
  // The request timer, a timer of its own apart from the chip call it guards: a chip call
  // that hangs cannot check its own clock, and a peer that trickles bytes is covered too.
  let timer = DispatchSource.makeTimerSource(queue: queue)
  timer.schedule(deadline: .distantFuture)
  timer.setEventHandler { life.quit(1) }
  timer.resume()
  keptAlive.append(timer)

  // 0. Not in the contract's order, and harmless: a bad folder ends the helper before it
  // opens (and so creates) a lock file in it, a linked one included.
  guard folderOK(run) else { _exit(1) }
  // 1. The lock, held for this helper's whole life; the system drops it however it dies.
  guard let lockFd = takeLock(lockPath) else { _exit(1) }
  // 2. The folder.
  guard folderOK(run) else { _exit(1) }
  // 3. A stale socket, only while holding the lock (no live helper can own it then).
  unlink(sockPath)
  // 4. Bind (mode 0600: under umask 077 macOS gives a socket 0700, so 0177 here), listen.
  let listener = socket(AF_UNIX, SOCK_STREAM, 0)
  guard listener >= 0 else { _exit(1) }
  _ = fcntl(listener, F_SETFD, FD_CLOEXEC)
  let oldMask = umask(0o177)
  let bound = withSocketAddress(sockPath) { bind(listener, $0, $1) } ?? -1
  umask(oldMask)
  guard bound == 0 else { _exit(1) }
  var st = stat()
  guard lstat(sockPath, &st) == 0, (st.st_mode & S_IFMT) == S_IFSOCK else { _exit(1) }
  life.setBound((st.st_dev, st.st_ino))
  guard listen(listener, 128) == 0 else { life.quit(1) }
  _ = fcntl(listener, F_SETFL, fcntl(listener, F_GETFL) | O_NONBLOCK)
  // The start time, for `status`: the only thing this helper writes into the lock file.
  let started = Array("\(time(nil))\n".utf8)
  _ = ftruncate(lockFd, 0)
  _ = started.withUnsafeBytes { pwrite(lockFd, $0.baseAddress, $0.count, 0) }

  let ownUid = opts.peerUid ?? geteuid()
  let cache = KeyCache()
  var lastRequest = monotonicMs()
  var lastCheck = lastRequest
  var accepted: UInt32 = 0

  // Throughput ceiling, on purpose: one connection at a time, so one ML-KEM step at a
  // time. A read queued past its 250 ms falls back to the per-read helper, which is
  // slower, never wrong.
  while true {
    let now = monotonicMs()
    if now &- lastRequest >= UInt64(opts.idleMs) { life.quit(0) }
    if now &- lastCheck >= UInt64(opts.checkMs) {
      guard life.ours() else { life.quit(0) }
      lastCheck = now
    }
    let idleLeft = UInt64(opts.idleMs) - (now &- lastRequest)
    let checkLeft = UInt64(opts.checkMs) &- min(UInt64(opts.checkMs), now &- lastCheck)
    let wait = Int32(clamping: max(1, min(idleLeft, checkLeft)))
    var p = pollfd(fd: listener, events: Int16(POLLIN), revents: 0)
    let r = poll(&p, 1, wait)
    if r < 0 && errno != EINTR { life.quit(1) }
    if r <= 0 { continue }
    let conn = accept(listener, nil, nil)
    if conn < 0 {
      if errno == EAGAIN || errno == EINTR || errno == ECONNABORTED { continue }
      life.quit(1)
    }
    _ = fcntl(conn, F_SETFD, FD_CLOEXEC)
    // Who is on the other end: anyone but this user is closed at once, with no answer.
    var uid: uid_t = 0
    var gid: gid_t = 0
    guard getpeereid(conn, &uid, &gid) == 0, uid == ownUid else {
      close(conn)
      continue
    }
    let before = accepted
    accepted &+= 1
    timer.schedule(deadline: .now() + .milliseconds(opts.requestLimitMs))
    let read = handle(conn, life: life, opts: opts, cache: cache, program: program, programId: programId, accepted: before)
    timer.schedule(deadline: .distantFuture)
    close(conn)
    // Only a read restarts the idle clock: a connection alone (`chip-helper status`, or a
    // program that polls) must not keep the helper and its loaded key handles alive.
    if read { lastRequest = monotonicMs() }
  }
}

/// One connection, one request. Returns when it is answered or declined: true only for a
/// kind 4 request that parsed (answered, or declined by a failed chip step), the one kind
/// that restarts the idle clock.
@available(macOS 26.0, *)
func handle(_ conn: Int32, life: Life, opts: TestOptions, cache: KeyCache, program: String, programId: [Int64], accepted: UInt32) -> Bool {
  var one: Int32 = 1
  _ = setsockopt(conn, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
  // A peer that connects and sends nothing must not block the loop: 1 second (the
  // nonblocking reads below wait at most that long for each byte).
  var tv = timeval(tv_sec: 1, tv_usec: 0)
  _ = setsockopt(conn, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
  _ = fcntl(conn, F_SETFL, fcntl(conn, F_GETFL) | O_NONBLOCK)
  // At each request, before any key work: the program file and the socket file.
  guard fileId(program) == programId else { life.quit(0) }
  guard life.ours() else { life.quit(0) }
  guard let bytes = readConnection(conn) else { return false }
  var req = Reader(b: bytes)
  guard req.take(4) == magic, let kind = req.take(1)?.first else { return false }
  switch kind {
  case kindMlkem:
    guard let m = parseMlkem(&req) else { return false }
    if opts.hang {
      // Bounded: the request timer ends the helper before this sleep ends.
      sleepMs(opts.requestLimitMs + 1000)
      return true
    }
    guard var answer = cache.answer(m) else { return true }
    defer { wipe(&answer) }
    #if FASTSECRETS_TEST_KEYS
      switch opts.garbage {
      case "bytes": answer = magic + [buildByte, kindMlkem] + [UInt8](repeating: 0x5a, count: 31)
      case "secrets":
        for k in 0..<m.cts.count { answer[6 + 1184 + 32 * k] ^= 1 }
      case "public": answer[6 + 100] ^= 1
      default: break
      }
    #endif
    if opts.delayMs > 0 { sleepMs(opts.delayMs) }
    _ = writeAll(conn, answer)
    return true
  case kindExit:
    guard req.atEnd else { return false }
    life.quitAfter(conn, magic + [buildByte, kindExit])
  default:
    #if FASTSECRETS_TEST_KEYS
      if kind == kindCount && req.atEnd {
        let n = UInt8(cache.entries.count)
        let a = magic + [buildByte, kindCount, n] + [UInt8(accepted >> 24), UInt8((accepted >> 16) & 0xff), UInt8((accepted >> 8) & 0xff), UInt8(accepted & 0xff)]
        _ = writeAll(conn, a)
      }
    #endif
    // Kinds 1, 2 and 3 and anything else: declined.
    return false
  }
}

let arguments = CommandLine.arguments
if arguments.count >= 2 && arguments[1] == "serve" {
  if #available(macOS 26.0, *) {
    serve(arguments)
  } else {
    fail("this Mac runs macOS older than 26")
  }
}
if arguments.count != 1 {
  fail("takes no arguments")
}
perRead()
