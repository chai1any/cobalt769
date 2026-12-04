//! End-to-end tests of the `cobalt769` command-line tool.

use cobalt769::{CT_BYTES, PK_BYTES, SEED_BYTES};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const HEADER: usize = 8 + CT_BYTES + 12;
const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;
/// Length of the multi-chunk test file: two full chunks and a partial one.
const LONG: usize = 2 * CHUNK + 23_456;
const _: () = assert!(LONG > 150 * 1024);

/// Exit statuses documented in `--help`.
const IO: i32 = 1;
const USAGE: i32 = 2;
const MALFORMED: i32 = 3;
const AUTHENTICATION: i32 = 4;

/// A private directory holding a fresh key pair, removed on drop.
struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        let mut unique = [0; 8];
        getrandom::getrandom(&mut unique).unwrap();
        let name = format!("cobalt769-cli-{:016x}", u64::from_le_bytes(unique));
        let sandbox = Self(std::env::temp_dir().join(name));
        fs::create_dir(&sandbox.0).unwrap();
        sandbox.ok(&["keygen", "pk", "seed"]);
        sandbox
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cobalt769"));
        command.current_dir(&self.0).args(args);
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    /// Runs a command that must succeed silently.
    fn ok(&self, args: &[&str]) {
        let output = self.run(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        assert!(output.stderr.is_empty(), "{args:?}: {output:?}");
    }

    /// Runs a command that must fail with the given status and a message.
    fn fails(&self, args: &[&str], status: i32) {
        let output = self.run(args);
        assert_eq!(output.status.code(), Some(status), "{args:?}: {output:?}");
        assert!(output.stderr.starts_with(b"cobalt769: "), "{output:?}");
    }

    /// Runs a command with the given standard input.
    fn pipe(&self, args: &[&str], input: &[u8]) -> Output {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let input = input.to_vec();
        let writer = std::thread::spawn(move || stdin.write_all(&input));
        let output = child.wait_with_output().unwrap();
        // The child may stop reading early when it rejects its input.
        let _ = writer.join().unwrap();
        output
    }

    /// Seals `plain` and returns the envelope.
    fn seal(&self, plain: &[u8]) -> Vec<u8> {
        let _ = fs::remove_file(self.path("sealed"));
        fs::write(self.path("plain"), plain).unwrap();
        self.ok(&["seal", "pk", "plain", "sealed"]);
        fs::read(self.path("sealed")).unwrap()
    }

    /// Asserts that opening `envelope` fails with `status`, creates no
    /// output file and leaves no temporary file behind.
    fn rejects(&self, envelope: &[u8], status: i32, what: &str) {
        fs::write(self.path("bad"), envelope).unwrap();
        let output = self.run(&["open", "seed", "bad", "out"]);
        assert_eq!(output.status.code(), Some(status), "{what}: {output:?}");
        assert!(!self.path("out").exists(), "{what}: output file created");
        self.assert_no_temporaries();
    }

    fn assert_no_temporaries(&self) {
        for entry in fs::read_dir(&self.0).unwrap() {
            let name = entry.unwrap().file_name();
            assert!(!name.to_string_lossy().ends_with(".tmp"), "{name:?} left");
        }
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Deterministic bytes that do not repeat with the chunk size.
fn pattern(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect()
}

fn flip(data: &[u8], byte: usize) -> Vec<u8> {
    let mut data = data.to_vec();
    data[byte] ^= 1;
    data
}

#[test]
fn help_version_and_usage() {
    let sandbox = Sandbox::new();
    for flag in ["--help", "-h"] {
        let help = sandbox.run(&[flag]);
        assert!(help.status.success());
        assert!(String::from_utf8(help.stdout).unwrap().contains("Usage:"));
    }
    let version = sandbox.run(&["--version"]);
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8(version.stdout).unwrap(),
        concat!("cobalt769 ", env!("CARGO_PKG_VERSION"), "\n")
    );
    sandbox.fails(&[], USAGE);
    sandbox.fails(&["frobnicate"], USAGE);
    sandbox.fails(&["keygen", "only-one"], USAGE);
    sandbox.fails(&["keygen", "same", "same"], USAGE);
    sandbox.fails(&["keygen", "pk2", "-"], USAGE);
    sandbox.fails(&["seal", "pk", "plain"], USAGE);
    sandbox.fails(&["open", "seed"], USAGE);
}

#[test]
fn keygen_writes_both_files_or_neither() {
    let sandbox = Sandbox::new();
    assert_eq!(fs::read(sandbox.path("pk")).unwrap().len(), PK_BYTES);
    assert_eq!(fs::read(sandbox.path("seed")).unwrap().len(), SEED_BYTES);
    sandbox.assert_no_temporaries();
    #[cfg(unix)]
    for name in ["pk", "seed"] {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(sandbox.path(name))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }

    // Existing keys are never overwritten, whichever of the two exists.
    let before = fs::read(sandbox.path("seed")).unwrap();
    sandbox.fails(&["keygen", "pk", "seed2"], IO);
    sandbox.fails(&["keygen", "pk2", "seed"], IO);
    assert!(!sandbox.path("seed2").exists() && !sandbox.path("pk2").exists());
    assert_eq!(fs::read(sandbox.path("seed")).unwrap(), before);

    // A seed that cannot be written leaves no public key behind, and the
    // other way round.
    sandbox.fails(&["keygen", "pk3", "missing-dir/seed3"], IO);
    sandbox.fails(&["keygen", "missing-dir/pk3", "seed3"], IO);
    assert!(!sandbox.path("pk3").exists() && !sandbox.path("seed3").exists());
    sandbox.assert_no_temporaries();
}

#[test]
fn empty_file_roundtrip() {
    let sandbox = Sandbox::new();
    let sealed = sandbox.seal(b"");
    assert_eq!(sealed.len(), HEADER + TAG);
    assert_eq!(&sealed[..8], b"COBALT2\0");
    sandbox.ok(&["open", "seed", "sealed", "opened"]);
    assert_eq!(fs::read(sandbox.path("opened")).unwrap(), b"");

    // The empty envelope is authenticated like any other.
    sandbox.rejects(&flip(&sealed, HEADER), AUTHENTICATION, "empty tag");
    sandbox.rejects(&sealed[..HEADER], AUTHENTICATION, "no chunk");
    sandbox.rejects(&sealed[..HEADER + TAG - 1], AUTHENTICATION, "cut tag");
}

#[test]
fn streams_through_pipes() {
    let sandbox = Sandbox::new();
    let message = b"binary\0message\n";
    let sealed = sandbox.pipe(&["seal", "pk", "-", "-"], message);
    assert!(sealed.status.success(), "{sealed:?}");
    assert_eq!(sealed.stdout.len(), HEADER + message.len() + TAG);
    let opened = sandbox.pipe(&["open", "seed", "-", "-"], &sealed.stdout);
    assert!(opened.status.success(), "{opened:?}");
    assert_eq!(opened.stdout, message);

    // On a pipe, a truncated stream still ends in a failure status.
    let cut = &sealed.stdout[..sealed.stdout.len() - 1];
    let opened = sandbox.pipe(&["open", "seed", "-", "-"], cut);
    assert_eq!(opened.status.code(), Some(AUTHENTICATION));
    assert!(opened.stdout.is_empty());
}

#[test]
fn multi_chunk_roundtrip() {
    let sandbox = Sandbox::new();
    // Two full chunks and a partial one, then exact multiples of the chunk
    // size, where the last chunk is full.
    for len in [LONG, CHUNK, 2 * CHUNK, CHUNK + 1, CHUNK - 1] {
        let plain = pattern(len);
        let sealed = sandbox.seal(&plain);
        let chunks = len.div_ceil(CHUNK).max(1);
        assert_eq!(sealed.len(), HEADER + len + chunks * TAG, "length {len}");
        let _ = fs::remove_file(sandbox.path("opened"));
        sandbox.ok(&["open", "seed", "sealed", "opened"]);
        assert_eq!(
            fs::read(sandbox.path("opened")).unwrap(),
            plain,
            "length {len}"
        );
    }
    sandbox.assert_no_temporaries();

    // Sealing twice gives unrelated envelopes.
    let plain = pattern(1000);
    assert_ne!(sandbox.seal(&plain), sandbox.seal(&plain));
}

#[test]
fn one_bit_tampering_is_rejected_everywhere() {
    let sandbox = Sandbox::new();
    let plain = pattern(LONG);
    let sealed = sandbox.seal(&plain);
    let record = CHUNK + TAG;
    let last = sealed.len() - 1;
    for (byte, status, what) in [
        (0, MALFORMED, "magic"),
        (7, MALFORMED, "version byte"),
        (8, AUTHENTICATION, "first KEM ciphertext byte"),
        (
            8 + CT_BYTES / 2,
            AUTHENTICATION,
            "middle of the KEM ciphertext",
        ),
        (8 + CT_BYTES - 1, AUTHENTICATION, "last KEM ciphertext byte"),
        (8 + CT_BYTES, AUTHENTICATION, "first nonce byte"),
        (HEADER - 1, AUTHENTICATION, "last nonce byte"),
        (HEADER, AUTHENTICATION, "first payload byte"),
        (HEADER + CHUNK - 1, AUTHENTICATION, "end of the first chunk"),
        (HEADER + CHUNK, AUTHENTICATION, "first tag"),
        (HEADER + record + 5, AUTHENTICATION, "second chunk payload"),
        (HEADER + 2 * record - 1, AUTHENTICATION, "second tag"),
        (HEADER + 2 * record, AUTHENTICATION, "last chunk payload"),
        (last - TAG, AUTHENTICATION, "last payload byte"),
        (last, AUTHENTICATION, "last tag"),
    ] {
        sandbox.rejects(&flip(&sealed, byte), status, what);
    }
    // The untouched envelope still opens.
    sandbox.ok(&["open", "seed", "sealed", "opened"]);
    assert_eq!(fs::read(sandbox.path("opened")).unwrap(), plain);
}

#[test]
fn truncation_extension_and_reordering_are_rejected() {
    let sandbox = Sandbox::new();
    let sealed = sandbox.seal(&pattern(LONG));
    let record = CHUNK + TAG;
    let reject = |envelope: &[u8], what: &str| sandbox.rejects(envelope, AUTHENTICATION, what);

    reject(&sealed[..sealed.len() - 1], "last byte removed");
    reject(&sealed[..sealed.len() - TAG], "last tag removed");
    reject(&sealed[..HEADER + 2 * record], "last chunk removed");
    reject(&sealed[..HEADER + record], "two chunks removed");
    reject(&sealed[..HEADER + record + 100], "cut inside a chunk");
    reject(&sealed[..HEADER], "all chunks removed");
    sandbox.rejects(&sealed[..HEADER - 1], MALFORMED, "cut header");
    sandbox.rejects(&sealed[..4], MALFORMED, "cut magic");
    sandbox.rejects(b"", MALFORMED, "empty envelope");

    let mut extended = sealed.clone();
    extended.push(0);
    reject(&extended, "one byte appended");
    extended.extend_from_slice(&sealed[HEADER + 2 * record..]);
    reject(&extended, "final chunk appended again");

    let (first, second) = (
        HEADER..HEADER + record,
        HEADER + record..HEADER + 2 * record,
    );
    let mut swapped = sealed.clone();
    swapped[first.clone()].copy_from_slice(&sealed[second.clone()]);
    swapped[second.clone()].copy_from_slice(&sealed[first.clone()]);
    reject(&swapped, "first two chunks swapped");
    let mut repeated = sealed.clone();
    repeated[second].copy_from_slice(&sealed[first.clone()]);
    reject(&repeated, "first chunk repeated");
    let mut dropped = sealed[..HEADER].to_vec();
    dropped.extend_from_slice(&sealed[HEADER + record..]);
    reject(&dropped, "first chunk dropped");

    // A full final chunk cannot pass as a non-final one, or the reverse.
    let exact = sandbox.seal(&pattern(2 * CHUNK));
    assert_eq!(exact.len(), HEADER + 2 * record);
    reject(&exact[..HEADER + record], "cut at a chunk boundary");
    let mut spliced = exact.clone();
    spliced.extend_from_slice(&exact[HEADER + record..]);
    reject(&spliced, "final chunk repeated");

    // Chunks of another envelope for the same key do not transplant.
    let mut foreign = sealed[..HEADER + record].to_vec();
    foreign.extend_from_slice(&exact[HEADER + record..]);
    reject(&foreign, "chunk from another envelope");
}

#[test]
fn wrong_and_malformed_keys_are_rejected() {
    let sandbox = Sandbox::new();
    let sealed = sandbox.seal(&pattern(1000));
    sandbox.ok(&["keygen", "other.pk", "other.seed"]);
    sandbox.fails(&["open", "other.seed", "sealed", "out"], AUTHENTICATION);
    assert!(!sandbox.path("out").exists());

    // Key files of the wrong length, and the all-zero public key.
    fs::write(sandbox.path("short.seed"), [7; SEED_BYTES - 1]).unwrap();
    fs::write(sandbox.path("long.seed"), [7; SEED_BYTES + 1]).unwrap();
    fs::write(sandbox.path("short.pk"), [7; PK_BYTES - 1]).unwrap();
    fs::write(sandbox.path("long.pk"), [7; PK_BYTES + 1]).unwrap();
    fs::write(sandbox.path("zero.pk"), [0; PK_BYTES]).unwrap();
    fs::write(sandbox.path("ones.pk"), [0xff; PK_BYTES]).unwrap();
    for seed in ["short.seed", "long.seed"] {
        sandbox.fails(&["open", seed, "sealed", "out"], MALFORMED);
    }
    for pk in ["short.pk", "long.pk", "zero.pk", "ones.pk"] {
        sandbox.fails(&["seal", pk, "plain", "out"], MALFORMED);
    }
    sandbox.fails(&["seal", "missing.pk", "plain", "out"], IO);
    sandbox.fails(&["seal", "pk", "missing", "out"], IO);
    assert!(!sandbox.path("out").exists());

    // The previous single-shot format is recognised and refused.
    let mut v1 = sealed.clone();
    v1[..8].copy_from_slice(b"COBALT1\0");
    sandbox.rejects(&v1, MALFORMED, "version 1 envelope");

    // Outputs are never overwritten.
    sandbox.fails(&["seal", "pk", "plain", "sealed"], IO);
    sandbox.fails(&["open", "seed", "sealed", "plain"], IO);
    assert_eq!(fs::read(sandbox.path("sealed")).unwrap(), sealed);
    sandbox.assert_no_temporaries();
}

#[test]
#[cfg(target_os = "linux")]
fn failed_output_is_reported() {
    // /dev/full accepts the open and fails every write.
    if !Path::new("/dev/full").exists() {
        return;
    }
    let sandbox = Sandbox::new();
    fs::write(sandbox.path("plain"), pattern(1000)).unwrap();
    let full = || {
        fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap()
    };
    let seal = sandbox
        .command(&["seal", "pk", "plain", "-"])
        .stdout(full())
        .output()
        .unwrap();
    assert_eq!(seal.status.code(), Some(IO), "{seal:?}");
    let help = sandbox
        .command(&["--help"])
        .stdout(full())
        .output()
        .unwrap();
    assert_eq!(help.status.code(), Some(IO), "{help:?}");
}

#[test]
fn selected_suites_roundtrip_and_authenticate_the_suite() {
    let sandbox = Sandbox::new();
    sandbox.fails(&["--suite", "unknown", "keygen", "x", "y"], USAGE);
    sandbox.fails(&["keygen", "x", "y", "--suite"], USAGE);
    fs::write(sandbox.path("plain"), b"suite-specific payload").unwrap();
    for (suite, pk_bytes, ct_bytes, magic) in [
        ("cobalt769d", 922, 888, b"CB769D2\0"),
        ("cobalt1033", 1293, 1138, b"CB10332\0"),
    ] {
        let public = format!("{suite}.pk");
        let seed = format!("{suite}.seed");
        let sealed = format!("{suite}.sealed");
        let opened = format!("{suite}.opened");
        sandbox.ok(&["--suite", suite, "keygen", &public, &seed]);
        assert_eq!(fs::metadata(sandbox.path(&public)).unwrap().len(), pk_bytes);
        sandbox.ok(&["seal", "--suite", suite, &public, "plain", &sealed]);
        let data = fs::read(sandbox.path(&sealed)).unwrap();
        assert_eq!(&data[..8], magic);
        assert_eq!(
            data.len(),
            8 + ct_bytes + 12 + 16 + b"suite-specific payload".len()
        );
        sandbox.fails(&["open", &seed, &sealed, &opened], MALFORMED);
        assert!(!sandbox.path(&opened).exists());
        sandbox.ok(&["open", &seed, &sealed, &opened, "--suite", suite]);
        assert_eq!(
            fs::read(sandbox.path(&opened)).unwrap(),
            b"suite-specific payload"
        );
    }
}
