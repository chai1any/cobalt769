//! `cobalt769`: key generation and streaming file encryption with the
//! Cobalt-769 KEM and AES-256-GCM-SIV.
//!
//! # Envelope format, version 2
//!
//! ```text
//! header  = "COBALT2\0" || KEM ciphertext (817 B) || base nonce (12 B)
//! chunk i = AES-256-GCM-SIV(key   = KEM shared secret,
//!                           nonce = base nonce XOR (000 || i || final),
//!                           aad   = header || i || final,
//!                           up to 64 KiB of plaintext) || tag (16 B)
//! ```
//!
//! `i` is the chunk index as a big-endian `u64` and `final` is one byte, 1 on
//! the last chunk and 0 elsewhere. Every chunk but the last carries exactly
//! 64 KiB, and the last may be empty. Each chunk is bound to the header, to
//! its position and to whether it ends the stream, so tampering, reordering,
//! truncation and extension all fail authentication. Memory use is two chunk
//! buffers whatever the file size. Cobalt-769D uses the magic `CB769D2\0`
//! and an 888-byte ciphertext. Cobalt-1033 uses `CB10332\0` and 1,138 bytes.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use aes_gcm_siv::{
    Aes256GcmSiv, Nonce, Tag,
    aead::{AeadInPlace, KeyInit},
};
use cobalt769::{SEED_BYTES, Seed, SharedSecret};
use std::{
    env,
    ffi::{OsStr, OsString},
    fmt::Display,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};
use zeroize::Zeroizing;

const USAGE: &str = "\
Cobalt-769 research KEM: key generation and file encryption.
Unaudited. Do not protect real data with it.

Usage:
  cobalt769 [--suite SUITE] keygen <PUBLIC-KEY> <SEED>
  cobalt769 [--suite SUITE] seal   <PUBLIC-KEY> <INPUT> <OUTPUT>
  cobalt769 [--suite SUITE] open   <SEED> <INPUT> <OUTPUT>
  cobalt769 --help | --version

SUITE selects cobalt769 (default), cobalt769d, or cobalt1033. Use the same
suite for keygen, seal, and open. Keys and seeds are raw suite-specific files.

Commands:
  keygen  Write a new public key and its 48-byte secret seed.
  seal    Encrypt INPUT to the holder of PUBLIC-KEY.
  open    Decrypt INPUT with SEED.

INPUT and OUTPUT may be - for standard input and output. Key files are always
named files. Existing files are never overwritten. Files are created with
mode 0600 on Unix and appear under their final name only once complete.

open releases plaintext chunk by chunk as each one authenticates. With a file
OUTPUT, nothing appears unless the whole envelope authenticates. With - as
OUTPUT, check the exit status before trusting what was printed.

Exit status:
  0  success
  1  input/output or system error
  2  usage error
  3  malformed key or envelope
  4  authentication failed: wrong key, or a tampered or truncated envelope";

/// Magic of the single-shot format of earlier builds.
const MAGIC_V1: &[u8; 8] = b"COBALT1\0";
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
/// Plaintext bytes per chunk.
const CHUNK_BYTES: usize = 64 * 1024;
/// Chunk index and final flag, as appended to the associated data.
const POSITION_BYTES: usize = 8 + 1;

/// A failed command: the process exit status and a message for stderr.
struct Failure {
    status: u8,
    message: String,
}

impl Failure {
    fn io(context: impl Display, error: io::Error) -> Self {
        Self {
            status: 1,
            message: format!("{context}: {error}"),
        }
    }

    fn system(error: impl Display) -> Self {
        Self {
            status: 1,
            message: error.to_string(),
        }
    }

    fn usage(message: impl Display) -> Self {
        Self {
            status: 2,
            message: format!("{message}\nTry 'cobalt769 --help'."),
        }
    }

    fn malformed(message: impl Display) -> Self {
        Self {
            status: 3,
            message: message.to_string(),
        }
    }

    fn authentication() -> Self {
        Self {
            status: 4,
            message: "authentication failed: wrong key, or the envelope was modified or truncated"
                .into(),
        }
    }
}

/// How a path reads in a message.
fn show(path: &OsStr) -> impl Display {
    Path::new(path).display()
}

/// Reads until `buf` is full or the input ends. Returns the bytes read.
fn fill(reader: &mut (impl Read + ?Sized), buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Reads a key file that must hold exactly `L` bytes, without reading more
/// than one byte past that.
fn read_key<const L: usize>(path: &OsStr, what: &str) -> Result<Zeroizing<[u8; L]>, Failure> {
    let mut file = File::open(path).map_err(|e| Failure::io(show(path), e))?;
    let mut key = Zeroizing::new([0; L]);
    let mut excess = [0];
    let read = fill(&mut file, &mut key[..]).map_err(|e| Failure::io(show(path), e))?;
    let more = fill(&mut file, &mut excess).map_err(|e| Failure::io(show(path), e))?;
    if read != L || more != 0 {
        return Err(Failure::malformed(format!(
            "{}: a {what} is exactly {L} bytes",
            show(path)
        )));
    }
    Ok(key)
}

/// Opens a message input, where `-` is standard input.
fn open_input(path: &OsStr) -> Result<Box<dyn Read>, Failure> {
    if path == "-" {
        return Ok(Box::new(io::stdin().lock()));
    }
    let file = File::open(path).map_err(|e| Failure::io(show(path), e))?;
    Ok(Box::new(file))
}

/// A new file that is written under a temporary name in the destination
/// directory and takes its final name only in [`Staged::commit`]. Dropping
/// it uncommitted removes the temporary file.
struct Staged {
    file: File,
    temp: PathBuf,
    dest: PathBuf,
    committed: bool,
}

impl Staged {
    fn create(dest: &OsStr) -> io::Result<Self> {
        let dest = PathBuf::from(dest);
        if dest.symlink_metadata().is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "refusing to overwrite an existing file",
            ));
        }
        let name = dest.file_name().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "the path does not name a file")
        })?;
        let mut unique = [0u8; 8];
        getrandom::getrandom(&mut unique).map_err(io::Error::other)?;
        let mut temp_name = OsString::from(".");
        temp_name.push(name);
        temp_name.push(format!(".{:016x}.tmp", u64::from_le_bytes(unique)));
        let temp = dest.with_file_name(temp_name);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&temp)?;
        Ok(Self {
            file,
            temp,
            dest,
            committed: false,
        })
    }

    /// Makes the contents durable, then publishes them under the final name
    /// without replacing a file that appeared there in the meantime.
    fn commit(mut self) -> io::Result<()> {
        self.file.flush()?;
        self.file.sync_all()?;
        match fs::hard_link(&self.temp, &self.dest) {
            Ok(()) => fs::remove_file(&self.temp)?,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(e),
            // No hard links on this file system: check, then rename.
            Err(_) if self.dest.symlink_metadata().is_ok() => {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            Err(_) => fs::rename(&self.temp, &self.dest)?,
        }
        self.committed = true;
        // Persist the directory entry where the platform allows it.
        #[cfg(unix)]
        if let Some(parent) = self.dest.parent() {
            let parent = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.temp);
        }
    }
}

/// A message output: standard output or a staged file.
enum Sink {
    Stdout(io::StdoutLock<'static>),
    File(Staged, PathBuf),
}

impl Sink {
    fn create(path: &OsStr) -> Result<Self, Failure> {
        if path == "-" {
            return Ok(Self::Stdout(io::stdout().lock()));
        }
        let staged = Staged::create(path).map_err(|e| Failure::io(show(path), e))?;
        Ok(Self::File(staged, PathBuf::from(path)))
    }

    fn name(&self) -> impl Display {
        match self {
            Self::Stdout(_) => Path::new("standard output").display(),
            Self::File(_, path) => path.display(),
        }
    }

    fn write(&mut self, data: &[u8]) -> Result<(), Failure> {
        let result = match self {
            Self::Stdout(out) => out.write_all(data),
            Self::File(staged, _) => staged.file.write_all(data),
        };
        result.map_err(|e| Failure::io(self.name(), e))
    }

    /// Flushes, and for a file syncs and publishes it. Only a successful
    /// return means the output was delivered.
    fn finish(self) -> Result<(), Failure> {
        let name = self.name().to_string();
        let result = match self {
            Self::Stdout(mut out) => out.flush(),
            Self::File(staged, _) => staged.commit(),
        };
        result.map_err(|e| Failure::io(name, e))
    }
}

/// The chunk cipher of one envelope.
struct ChunkCipher<const AAD_BYTES: usize> {
    cipher: Aes256GcmSiv,
    base_nonce: [u8; NONCE_BYTES],
    /// The header followed by the position of the current chunk.
    aad: [u8; AAD_BYTES],
}

impl<const AAD_BYTES: usize> ChunkCipher<AAD_BYTES> {
    fn new(shared: &SharedSecret, header: &[u8]) -> Self {
        let mut aad = [0; AAD_BYTES];
        aad[..header.len()].copy_from_slice(header);
        let mut base_nonce = [0; NONCE_BYTES];
        base_nonce.copy_from_slice(&header[header.len() - NONCE_BYTES..]);
        Self {
            cipher: Aes256GcmSiv::new(shared.as_bytes().into()),
            base_nonce,
            aad,
        }
    }

    /// Sets the associated data for chunk `index` and returns its nonce.
    fn position(&mut self, index: u64, last: bool) -> Nonce {
        let mut position = [0; POSITION_BYTES];
        position[..8].copy_from_slice(&index.to_be_bytes());
        position[8] = u8::from(last);
        self.aad[AAD_BYTES - POSITION_BYTES..].copy_from_slice(&position);
        let mut nonce = self.base_nonce;
        for (n, p) in nonce[NONCE_BYTES - POSITION_BYTES..]
            .iter_mut()
            .zip(position)
        {
            *n ^= p;
        }
        nonce.into()
    }

    fn encrypt(&mut self, index: u64, last: bool, chunk: &mut [u8]) -> Result<Tag, Failure> {
        let nonce = self.position(index, last);
        self.cipher
            .encrypt_in_place_detached(&nonce, &self.aad, chunk)
            .map_err(|_| Failure::system("encryption failed"))
    }

    fn decrypt(
        &mut self,
        index: u64,
        last: bool,
        chunk: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Failure> {
        let nonce = self.position(index, last);
        self.cipher
            .decrypt_in_place_detached(&nonce, &self.aad, chunk, Tag::from_slice(tag))
            .map_err(|_| Failure::authentication())
    }
}

/// Feeds `process` the input in pieces of `size` bytes with their index and
/// whether each is the last. The last piece is the only one that may be
/// short, and it is empty when the input is empty. Reading one piece ahead
/// tells whether the current one ends the input.
fn for_each_piece(
    input: &mut dyn Read,
    input_name: &OsStr,
    size: usize,
    mut process: impl FnMut(u64, bool, &mut [u8]) -> Result<(), Failure>,
) -> Result<(), Failure> {
    let mut read = |buf: &mut [u8]| fill(input, buf).map_err(|e| Failure::io(show(input_name), e));
    let mut current = Zeroizing::new(vec![0u8; size]);
    let mut next = Zeroizing::new(vec![0u8; size]);
    let mut len = read(&mut current)?;
    let mut index = 0;
    loop {
        let next_len = if len == size { read(&mut next)? } else { 0 };
        let last = next_len == 0;
        process(index, last, &mut current[..len])?;
        if last {
            return Ok(());
        }
        std::mem::swap(&mut current, &mut next);
        len = next_len;
        index += 1;
    }
}

// Bind the CLI to a suite once, so each operation uses its own key types,
// sizes, and authenticated envelope identifier.
macro_rules! cli_suite {
    ($module:ident, $kem:path, $magic:literal) => {
        mod $module {
            use super::{
                CHUNK_BYTES, ChunkCipher, Failure, MAGIC_V1, NONCE_BYTES, OsStr, POSITION_BYTES,
                SEED_BYTES, Seed, Sink, Staged, TAG_BYTES, Write, fill, for_each_piece, fs,
                open_input, read_key, show,
            };
            use kem::{
                CT_BYTES, Ciphertext, PK_BYTES, PublicKey, decaps, encaps, keygen_from_seed,
            };
            use $kem as kem;
            const MAGIC: &[u8; 8] = $magic;
            include!("cli_suite.rs");
        }
    };
}

cli_suite!(base, cobalt769, b"COBALT2\0");
cli_suite!(dither, cobalt769::cobalt769d, b"CB769D2\0");
cli_suite!(large, cobalt769::cobalt1033, b"CB10332\0");

#[derive(Clone, Copy)]
struct Commands {
    keygen: fn(&OsStr, &OsStr) -> Result<(), Failure>,
    seal: fn(&OsStr, &OsStr, &OsStr) -> Result<(), Failure>,
    open: fn(&OsStr, &OsStr, &OsStr) -> Result<(), Failure>,
}

impl Commands {
    const BASE: Self = Self {
        keygen: base::keygen,
        seal: base::seal,
        open: base::open,
    };
    const DITHER: Self = Self {
        keygen: dither::keygen,
        seal: dither::seal,
        open: dither::open,
    };
    const LARGE: Self = Self {
        keygen: large::keygen,
        seal: large::seal,
        open: large::open,
    };
}

fn run() -> Result<(), Failure> {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let mut operands = Vec::new();
    let mut suite = None;
    let mut args = args.iter().map(OsString::as_os_str);
    let mut options = true;
    while let Some(arg) = args.next() {
        if options && arg == "--" {
            options = false;
        } else if options
            && (arg == "--suite" || arg.to_str().is_some_and(|s| s.starts_with("--suite=")))
        {
            if suite.is_some() {
                return Err(Failure::usage("--suite may be given once"));
            }
            let value = if arg == "--suite" {
                args.next().and_then(OsStr::to_str)
            } else {
                arg.to_str().and_then(|arg| arg.strip_prefix("--suite="))
            }
            .ok_or_else(|| Failure::usage("--suite needs a suite name"))?;
            let name = value.to_ascii_lowercase();
            suite = Some(match name.as_str() {
                "769" | "cobalt-769" | "cobalt769" => Commands::BASE,
                "769d" | "cobalt-769d" | "cobalt769d" => Commands::DITHER,
                "1033" | "cobalt-1033" | "cobalt1033" => Commands::LARGE,
                _ => return Err(Failure::usage(format!("unknown suite '{value}'"))),
            });
        } else {
            operands.push(arg);
        }
    }
    let Some((&command, operands)) = operands.split_first() else {
        return Err(Failure::usage("missing command"));
    };
    let commands = suite.unwrap_or(Commands::BASE);
    let stdout = |text: &str| {
        let mut out = io::stdout().lock();
        writeln!(out, "{text}")
            .and_then(|()| out.flush())
            .map_err(|e| Failure::io("standard output", e))
    };
    match (command.to_str(), operands) {
        (Some("--help" | "-h" | "help"), _) => stdout(USAGE),
        (Some("--version" | "-V"), _) => stdout(concat!("cobalt769 ", env!("CARGO_PKG_VERSION"))),
        (Some("keygen"), &[public, seed]) => (commands.keygen)(public, seed),
        (Some("seal"), &[public, input, output]) => (commands.seal)(public, input, output),
        (Some("open"), &[seed, input, output]) => (commands.open)(seed, input, output),
        (Some("keygen"), _) => Err(Failure::usage("keygen takes <PUBLIC-KEY> <SEED>")),
        (Some("seal"), _) => Err(Failure::usage("seal takes <PUBLIC-KEY> <INPUT> <OUTPUT>")),
        (Some("open"), _) => Err(Failure::usage("open takes <SEED> <INPUT> <OUTPUT>")),
        _ => Err(Failure::usage(format!(
            "unknown command '{}'",
            show(command)
        ))),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("cobalt769: {}", failure.message);
            ExitCode::from(failure.status)
        }
    }
}
