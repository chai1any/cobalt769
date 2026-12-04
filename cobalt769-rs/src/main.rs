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
//! buffers whatever the file size.

use aes_gcm_siv::{
    Aes256GcmSiv, Nonce, Tag,
    aead::{AeadInPlace, KeyInit},
};
use cobalt769::{
    CT_BYTES, Ciphertext, PK_BYTES, PublicKey, SEED_BYTES, Seed, SharedSecret, decaps, encaps,
    keygen_from_seed,
};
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
  cobalt769 keygen <PUBLIC-KEY> <SEED>
  cobalt769 seal   <PUBLIC-KEY> <INPUT> <OUTPUT>
  cobalt769 open   <SEED> <INPUT> <OUTPUT>
  cobalt769 --help | --version

Commands:
  keygen  Write a new 922-byte public key and its 48-byte secret seed.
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

/// Envelope magic and version.
const MAGIC: &[u8; 8] = b"COBALT2\0";
/// Magic of the single-shot format of earlier builds.
const MAGIC_V1: &[u8; 8] = b"COBALT1\0";
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
const HEADER_BYTES: usize = MAGIC.len() + CT_BYTES + NONCE_BYTES;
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
struct ChunkCipher {
    cipher: Aes256GcmSiv,
    base_nonce: [u8; NONCE_BYTES],
    /// The header followed by the position of the current chunk.
    aad: [u8; HEADER_BYTES + POSITION_BYTES],
}

impl ChunkCipher {
    fn new(shared: &SharedSecret, header: &[u8; HEADER_BYTES]) -> Self {
        let mut aad = [0; HEADER_BYTES + POSITION_BYTES];
        aad[..HEADER_BYTES].copy_from_slice(header);
        let mut base_nonce = [0; NONCE_BYTES];
        base_nonce.copy_from_slice(&header[HEADER_BYTES - NONCE_BYTES..]);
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
        self.aad[HEADER_BYTES..].copy_from_slice(&position);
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

fn keygen(public_path: &OsStr, seed_path: &OsStr) -> Result<(), Failure> {
    for path in [public_path, seed_path] {
        if path == "-" {
            return Err(Failure::usage(
                "keygen writes keys to named files, not to -",
            ));
        }
    }
    if public_path == seed_path {
        return Err(Failure::usage("the public key and seed paths must differ"));
    }
    let stage = |path: &OsStr, bytes: &[u8]| -> Result<Staged, Failure> {
        let mut staged = Staged::create(path).map_err(|e| Failure::io(show(path), e))?;
        staged
            .file
            .write_all(bytes)
            .map_err(|e| Failure::io(show(path), e))?;
        Ok(staged)
    };
    let seed = Seed::generate().map_err(Failure::system)?;
    let (public, _) = keygen_from_seed(&seed);
    // Both files are complete under temporary names before either appears.
    // The public key is published first, and withdrawn again if the seed
    // cannot follow, so a failure never leaves half of a key pair behind.
    let public_file = stage(public_path, public.as_bytes())?;
    let seed_file = stage(seed_path, seed.as_bytes())?;
    public_file
        .commit()
        .map_err(|e| Failure::io(show(public_path), e))?;
    seed_file.commit().map_err(|e| {
        let _ = fs::remove_file(public_path);
        Failure::io(show(seed_path), e)
    })
}

fn seal(public_path: &OsStr, input_path: &OsStr, output_path: &OsStr) -> Result<(), Failure> {
    let public = read_key::<PK_BYTES>(public_path, "public key")?;
    let public = PublicKey::from_bytes(*public)
        .map_err(|e| Failure::malformed(format!("{}: {e}", show(public_path))))?;
    let mut input = open_input(input_path)?;
    let mut output = Sink::create(output_path)?;

    let (ciphertext, shared) = encaps(&public).map_err(Failure::system)?;
    let mut header = [0; HEADER_BYTES];
    let (magic, rest) = header.split_at_mut(MAGIC.len());
    let (kem, nonce) = rest.split_at_mut(CT_BYTES);
    magic.copy_from_slice(MAGIC);
    kem.copy_from_slice(ciphertext.as_bytes());
    getrandom::getrandom(nonce).map_err(Failure::system)?;
    output.write(&header)?;

    let mut cipher = ChunkCipher::new(&shared, &header);
    for_each_piece(&mut input, input_path, CHUNK_BYTES, |index, last, chunk| {
        let tag = cipher.encrypt(index, last, chunk)?;
        output.write(chunk)?;
        output.write(&tag)
    })?;
    output.finish()
}

fn open(seed_path: &OsStr, input_path: &OsStr, output_path: &OsStr) -> Result<(), Failure> {
    let seed = Seed::from_bytes(*read_key::<SEED_BYTES>(seed_path, "seed")?);
    let mut input = open_input(input_path)?;

    // The public framing is checked before any secret-key work.
    let mut header = [0; HEADER_BYTES];
    let read = fill(&mut input, &mut header).map_err(|e| Failure::io(show(input_path), e))?;
    if header.starts_with(MAGIC_V1) {
        return Err(Failure::malformed(
            "unsupported envelope version 1 (COBALT1)",
        ));
    }
    if !header.starts_with(MAGIC) {
        return Err(Failure::malformed("not a Cobalt-769 envelope"));
    }
    if read != HEADER_BYTES {
        return Err(Failure::malformed("the envelope header is truncated"));
    }
    let ciphertext = Ciphertext::try_from(&header[MAGIC.len()..][..CT_BYTES])
        .expect("the slice has the ciphertext length");

    let (_, secret) = keygen_from_seed(&seed);
    let shared = decaps(&secret, &ciphertext);
    let mut cipher = ChunkCipher::new(&shared, &header);
    let mut output = Sink::create(output_path)?;
    for_each_piece(
        &mut input,
        input_path,
        CHUNK_BYTES + TAG_BYTES,
        |index, last, sealed| {
            // A piece shorter than a tag means the stream was cut.
            let Some(len) = sealed.len().checked_sub(TAG_BYTES) else {
                return Err(Failure::authentication());
            };
            let (chunk, tag) = sealed.split_at_mut(len);
            cipher.decrypt(index, last, chunk, tag)?;
            output.write(chunk)
        },
    )?;
    output.finish()
}

fn run() -> Result<(), Failure> {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let args: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
    let Some((&command, operands)) = args.split_first() else {
        return Err(Failure::usage("missing command"));
    };
    let stdout = |text: &str| {
        let mut out = io::stdout().lock();
        writeln!(out, "{text}")
            .and_then(|()| out.flush())
            .map_err(|e| Failure::io("standard output", e))
    };
    match (command.to_str(), operands) {
        (Some("--help" | "-h" | "help"), _) => stdout(USAGE),
        (Some("--version" | "-V"), _) => stdout(concat!("cobalt769 ", env!("CARGO_PKG_VERSION"))),
        (Some("keygen"), &[public, seed]) => keygen(public, seed),
        (Some("seal"), &[public, input, output]) => seal(public, input, output),
        (Some("open"), &[seed, input, output]) => open(seed, input, output),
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
