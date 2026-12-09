//! U19 test tool (scratch only, never in the repository). `u19tool make DIR HELPER BIN VER`
//! makes one throwaway post-quantum chip key (access control "none") through the real
//! helper, writes its key file to DIR/key.txt (mode 600, the handle only this Mac's chip
//! can use), and one scope encrypted to it with a made-up value. Prints no key material.
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

fn die(msg: &str) -> ! {
    eprintln!("u19tool: {msg}");
    std::process::exit(1)
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() != 6 || a[1] != "make" {
        die("usage: u19tool make DIR HELPER BIN VERSION");
    }
    let (dir, helper, bin, ver) = (Path::new(&a[2]), Path::new(&a[3]), Path::new(&a[4]), &a[5]);
    if dir.exists() {
        die("DIR exists already");
    }
    let lib = dir.join("libexec/fastsecrets").join(ver);
    for d in [dir.join("bin"), dir.join("home/.fastsecrets/store/store"), lib.clone()] {
        std::fs::create_dir_all(&d).unwrap_or_else(|_| die("cannot make the folders"));
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::copy(bin, dir.join("bin/fastsecrets")).unwrap_or_else(|_| die("cannot copy the binary"));
    let h = lib.join("_fastsecrets-chip");
    std::fs::copy(helper, &h).unwrap_or_else(|_| die("cannot copy the helper"));

    // One "make a key" request (FSC1, kind 2) to the real helper, empty environment.
    let mut c = Command::new(&h)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|_| die("the helper does not start"));
    c.stdin.take().unwrap().write_all(b"FSC1\x02").unwrap();
    let mut ans = zeroize::Zeroizing::new(Vec::new());
    c.stdout.take().unwrap().read_to_end(&mut ans).unwrap();
    let st = c.wait().unwrap();
    if st.code() != Some(0) {
        die("the helper failed to make a key");
    }
    eprintln!("chip keys made: 1");
    if !(ans.len() > 6 && &ans[..4] == b"FSC1" && ans[4] == 1 && ans[5] == 2) {
        die("not the expected answer");
    }
    let b = &ans[6..];
    let n = usize::from(u16::from_be_bytes([b[0], b[1]]));
    let p256_blob = &b[2..2 + n];
    let m = usize::from(u16::from_be_bytes([b[2 + n], b[3 + n]]));
    let mlkem_blob = &b[4 + n..4 + n + m];
    let rest = &b[4 + n + m..];
    if rest.len() != 65 + 1184 {
        die("the public halves have the wrong size");
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let (key_file, recipient) = fastsecrets::chipkey::render(p256_blob, mlkem_blob, &rest[65..], &rest[..65], now)
        .unwrap_or_else(|e| die(&format!("render: {e}")));

    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join("key.txt"))
        .unwrap_or_else(|_| die("cannot create the key file"));
    f.write_all(key_file.as_bytes()).unwrap();
    drop(f);

    let r: age::tagpq::Recipient = recipient.parse().unwrap_or_else(|_| die("recipient does not parse"));
    let enc = age::Encryptor::with_recipients(std::iter::once(&r as &dyn age::Recipient)).unwrap();
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out).unwrap();
    w.write_all(b"CHIP_DUMMY=u19-made-up-value\n").unwrap();
    w.finish().unwrap();
    std::fs::write(dir.join("home/.fastsecrets/store/store/a.env.age"), &out).unwrap();
    eprintln!("prefix ready");
}
