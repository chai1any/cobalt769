const HEADER_BYTES: usize = MAGIC.len() + CT_BYTES + NONCE_BYTES;

pub(super) fn keygen(public_path: &OsStr, seed_path: &OsStr) -> Result<(), Failure> {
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

pub(super) fn seal(
    public_path: &OsStr,
    input_path: &OsStr,
    output_path: &OsStr,
) -> Result<(), Failure> {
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

    let mut cipher = ChunkCipher::<{ HEADER_BYTES + POSITION_BYTES }>::new(&shared, &header);
    for_each_piece(&mut input, input_path, CHUNK_BYTES, |index, last, chunk| {
        let tag = cipher.encrypt(index, last, chunk)?;
        output.write(chunk)?;
        output.write(&tag)
    })?;
    output.finish()
}

pub(super) fn open(
    seed_path: &OsStr,
    input_path: &OsStr,
    output_path: &OsStr,
) -> Result<(), Failure> {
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
        return Err(Failure::malformed("invalid envelope header for this suite"));
    }
    if read != HEADER_BYTES {
        return Err(Failure::malformed("the envelope header is truncated"));
    }
    let ciphertext = Ciphertext::try_from(&header[MAGIC.len()..][..CT_BYTES])
        .expect("the slice has the ciphertext length");

    let (_, secret) = keygen_from_seed(&seed);
    let shared = decaps(&secret, &ciphertext);
    let mut cipher = ChunkCipher::<{ HEADER_BYTES + POSITION_BYTES }>::new(&shared, &header);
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
