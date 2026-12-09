// SPIKE, not product code. The helper started once per read: one request on stdin, one
// response on stdout. `--noop` exits at once, to time the start alone.

import Foundation

if CommandLine.arguments.contains("--noop") {
    exit(0)
}
let r = handle(FileHandle.standardInput.readDataToEndOfFile())
FileHandle.standardOutput.write(r)
exit(r[0] == 0 ? 0 : 1)
