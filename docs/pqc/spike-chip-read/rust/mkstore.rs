// SPIKE, not product code: writes one store file holding a dummy value, encrypted to the
// recipient in a file (a public recipient string, or a test identity file whose public
// key is derived). Usage: mkstore OUT.age RECIPIENT_OR_IDENTITY_FILE
use std::io::Write;
use std::str::FromStr;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let text = std::fs::read_to_string(&a[2]).unwrap();
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("age1") || l.starts_with("AGE-SECRET-KEY-PQ-1"))
        .expect("no recipient or post-quantum identity line");
    let rec: Box<dyn age::Recipient> = if line.starts_with("AGE-SECRET-KEY-PQ-1") {
        Box::new(age::pq::Identity::from_str(line).unwrap().to_public())
    } else if line.starts_with("age1tagpq1") {
        Box::new(line.parse::<age::tagpq::Recipient>().unwrap())
    } else if line.starts_with("age1tag1") {
        Box::new(line.parse::<age::tag::Recipient>().unwrap())
    } else if line.starts_with("age1pq1") {
        Box::new(line.parse::<age::pq::Recipient>().unwrap())
    } else {
        panic!("unknown recipient type");
    };
    let enc = age::Encryptor::with_recipients(std::iter::once(rec.as_ref())).unwrap();
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out).unwrap();
    w.write_all(b"DEMO_TOKEN=dummy-value-not-a-secret\n").unwrap();
    w.finish().unwrap();
    std::fs::write(&a[1], out).unwrap();
}
