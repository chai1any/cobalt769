#!/usr/bin/env python3
"""Cobalt-769D reference KEM. The integer DFR certificate covers a fixed
message and key with fresh uniform encryption bytes. FO derives these bytes
from a domain-separated SHAKE256 invocation.
"""
import hashlib, hmac, math, os
import numpy as np

# ----------------------------------------------------------------------------- parameters
N = 769                            # ring degree (prime); modulus polynomial x^N - x - 1
Q = 769                            # public-key modulus, Q = N: Artin-Schreier, R_q = F_{769^769}
Q2 = 600                           # dithered rounding Q -> Q2
U2 = Q2 // 2                       # level spacing of one message bit in Z_Q2
NB, BL_LEN, KBITS = 24, 32, 11     # 24 blocks of the [32,11,12] extended BCH code on coefficients 0..767
MSG_BYTES = NB * KBITS // 8        # 33 bytes = 264 message bits
SEED_BYTES = 48                    # 384-bit key-generation seed
KBAR_BYTES = 48                    # 384-bit FO pre-key
Z_BYTES = 48                       # 384-bit implicit-rejection secret
SS_BYTES = 32                      # shared-secret length
CBD_BYTES = (2 * N + 7) // 8       # 193 bytes -> 769 CBD(1) coefficients (6 spare bits ignored)
DITHER_BITS = 32                   # one 32-bit word per coefficient, dither = word mod 769 (fixed length)
DITHER_BYTES = N * DITHER_BITS // 8
COIN_BYTES = CBD_BYTES + DITHER_BYTES
# word mod 769 is not exactly uniform: every value has probability <= (1 + 769/2^32)/769, so any event over the
# 769 independent dithers is at most (1 + 769/2^32)^769 < 1 + 2^-12 times likelier than under exact uniformity.
assert ((1 << DITHER_BITS) + Q) ** N * 4096 < 4097 * (1 << (DITHER_BITS * N))
CERT_BITS = 142                    # KeyGen accepts a key only if its integer DFR bound is <= 2^-CERT_BITS
PK_BYTES = (N * math.log2(Q) / 8).__ceil__()      # only used once, cross-checked exactly below
CT_BYTES = (N * math.log2(Q2) / 8).__ceil__()
assert 256 ** (PK_BYTES - 1) < Q ** N <= 256 ** PK_BYTES and 256 ** (CT_BYTES - 1) < Q2 ** N <= 256 ** CT_BYTES
PK_BOUND, CT_BOUND = Q ** N, Q2 ** N

def shake(dom, *parts, n):
    return hashlib.shake_256(dom + b"".join(parts)).digest(n)

# ----------------------------------------------------------------------------- 2048-point auxiliary-prime NTT
P = 998244353                      # 119 * 2^23 + 1, primitive root 3
NTT_N = 2048                       # >= 2N - 1 = 1537: the integer product never wraps cyclically
HALF_P = P // 2

def _twiddles():
    w = pow(3, (P - 1) // NTT_N, P)
    wi = pow(w, P - 2, P)
    fw, iv, m = [], [], NTT_N // 2
    while m >= 1:
        step = NTT_N // (2 * m)
        fw.append(np.array([pow(w, step * j, P) for j in range(m)], dtype=np.int64))
        iv.append(np.array([pow(wi, step * j, P) for j in range(m)], dtype=np.int64))
        m //= 2
    return fw, iv[::-1]

_FW, _IV = _twiddles()
_NINV = pow(NTT_N, P - 2, P)

def ntt(a):
    """forward transform of an integer vector of length <= 2048 (decimation in frequency, bit-reversed output)."""
    x = np.zeros(NTT_N, dtype=np.int64)
    x[:len(a)] = np.asarray(a, dtype=np.int64) % P
    x = x.reshape(1, NTT_N)
    for tw in _FW:
        m = len(tw)
        lo, hi = x[:, :m], x[:, m:]
        x = np.concatenate([(lo + hi) % P, (lo - hi) * tw % P], axis=1).reshape(-1, m)
    return x.ravel()

def intt(x):
    """inverse transform, result lifted to the centred interval (-P/2, P/2)."""
    x = x.reshape(-1, 1)
    for tw in _IV:
        m = len(tw)
        x = x.reshape(-1, 2 * m)
        lo, hi = x[:, :m], x[:, m:] * tw % P
        x = np.concatenate([lo + hi, lo - hi], axis=1) % P
    x = x.ravel() * _NINV % P
    return np.where(x > HALF_P, x - P, x)

def ring_reduce(c):
    """exact reduction of an integer polynomial of degree <= 2N-2 modulo x^N - x - 1:
    x^k = x^(k-768) + x^(k-769) for 769 <= k <= 1536 (one fold, the images have degree <= 768)."""
    d = c[:N].copy()
    hi = c[N:2 * N - 1]
    d[1:] += hi
    d[:N - 1] += hi
    return d

def mul_hat(a_hat, b):
    """exact integer product (a * b) in Z[x]/(x^N - x - 1), a given in the NTT domain.
    Valid whenever every reduced coefficient is below P/2 in absolute value (checked in the spec)."""
    return ring_reduce(intt(a_hat * ntt(b) % P))

def ring_mul(a, b):
    return mul_hat(ntt(a), b)

def schoolbook(a, b):
    return ring_reduce(np.convolve(np.asarray(a, dtype=np.int64), np.asarray(b, dtype=np.int64)))

def schoolbook_pure(a, b):
    c = [0] * (2 * N - 1)
    for i, ai in enumerate(a):
        if ai:
            for j, bj in enumerate(b):
                c[i + j] += ai * bj
    d = c[:N]
    for k in range(N, 2 * N - 1):
        d[k - N + 1] += c[k]
        d[k - N] += c[k]
    return d

# ----------------------------------------------------------------------------- inversion in the field R_q
def ring_inverse(a):
    """1/a in F_Q[x]/(x^N - x - 1) by the Bernstein-Yang divstep recurrence used in Streamlined NTRU Prime:
    exactly 2N-1 iterations of fixed-shape vector operations.  Returns (inverse, a_is_nonzero)."""
    f = np.zeros(N + 1, dtype=np.int64)
    f[0], f[N - 1], f[N] = 1, Q - 1, Q - 1            # reversed modulus 1 - x^(N-1) - x^N
    g = np.zeros(N + 1, dtype=np.int64)
    g[:N] = np.asarray(a, dtype=np.int64)[::-1] % Q
    v = np.zeros(N + 1, dtype=np.int64)
    r = np.zeros(N + 1, dtype=np.int64)
    r[0] = 1
    delta = 1
    for _ in range(2 * N - 1):
        v[1:] = v[:-1].copy()
        v[0] = 0
        f0, g0 = int(f[0]), int(g[0])
        if delta > 0 and g0 != 0:                     # reference code: a hardened version uses masks
            delta, f, g, v, r, f0, g0 = -delta, g, f, r, v, g0, f0
        delta += 1
        g = (f0 * g - g0 * f) % Q
        r = (f0 * r - g0 * v) % Q
        g[:-1] = g[1:].copy()
        g[-1] = 0
    scale = pow(int(f[0]), Q - 2, Q)
    return scale * v[N - 1::-1] % Q, delta == 0

# ----------------------------------------------------------------------------- [32,11,12] extended BCH code
def build_code():
    exp = [1] * 31
    for i in range(1, 31):
        v = exp[i - 1] << 1
        exp[i] = v ^ 0b100101 if v & 32 else v        # GF(32), x^5 + x^2 + 1
    log = {exp[i]: i for i in range(31)}
    def clmul(a, b):
        r = 0
        while b:
            if b & 1:
                r ^= a
            a <<= 1
            b >>= 1
        return r
    def minpoly(e):
        coset, x = set(), e
        while x not in coset:
            coset.add(x)
            x = 2 * x % 31
        poly = [1]
        for j in coset:
            new = [0] * (len(poly) + 1)
            for i, c in enumerate(poly):
                new[i + 1] ^= c
                if c:
                    new[i] ^= exp[(log[c] + j) % 31]
            poly = new
        return sum((c & 1) << i for i, c in enumerate(poly))
    g = 1
    for e in (1, 3, 5, 7):                            # roots alpha^1..alpha^10 -> BCH [31,11,11]
        g = clmul(g, minpoly(e))
    cws = []
    for m in range(1 << KBITS):
        c = clmul(m, g)
        bits = [(c >> i) & 1 for i in range(31)]
        cws.append(bits + [sum(bits) & 1])            # overall parity -> [32,11,12]
    return np.array(cws, dtype=np.int64)

CODE = build_code()                                   # CODE[m] = codeword of the 11-bit message m
CODE_W = CODE.sum(1)
CODE_NZ = CODE[1:]                                    # the 2047 non-zero codewords
CODE_NZ_W = CODE_NZ.sum(1)

# public layout: block b = coefficients {24j + b : j < 32}; coefficient 768 carries no message.
# Two coefficients of one block are never adjacent (adjacent outputs share the folded term c_(i+769)),
# and every block samples the position-dependent wrap-around noise profile evenly.
BLOCKS = np.arange(NB)[:, None] + NB * np.arange(BL_LEN)[None, :]
assert sorted(BLOCKS.ravel().tolist()) == list(range(N - 1))

def encode(m):
    bits = np.unpackbits(np.frombuffer(m, dtype=np.uint8), bitorder="little").reshape(NB, KBITS)
    idx = bits.astype(np.int64) @ (1 << np.arange(KBITS))
    v = np.zeros(N, dtype=np.int64)
    v[BLOCKS] = CODE[idx]            # table lookup; a hardened implementation uses a bitsliced G-matrix
    return v

def decode(W):
    """nearest-codeword decoding in the L1 torus metric on Z_Q2: fixed integer matrix product + argmin."""
    d0 = np.minimum(W, Q2 - W)                        # circular distance to level 0
    y = (U2 - 2 * d0)[BLOCKS]                         # cost of deciding "1" minus cost of "0"
    idx = np.argmin(y @ CODE.T, axis=1)
    bits = ((idx[:, None] >> np.arange(KBITS)) & 1).astype(np.uint8)
    return np.packbits(bits.ravel(), bitorder="little").tobytes()

# ----------------------------------------------------------------------------- sampling / packing
def cbd1(buf):
    """769 centred-binomial eta=1 coefficients from 193 bytes: fixed length, no rejection."""
    bits = np.unpackbits(np.frombuffer(buf, dtype=np.uint8), bitorder="little").astype(np.int64)
    return bits[0:2 * N:2] - bits[1:2 * N:2]

def pack(coeffs, base, nbytes):
    digits, acc = coeffs.tolist(), 0
    for start in range(64 * ((N - 1) // 64), -1, -64):       # Horner in limbs of <= 64 digits
        limb = 0
        for d in reversed(digits[start:start + 64]):
            limb = limb * base + d
        acc = acc * base ** 64 + limb
    return acc.to_bytes(nbytes, "little")

def unpack(buf, base):
    """digits of int(buf) mod base^N.  Canonicity (int(buf) < base^N) is checked by the callers."""
    acc, out, big = int.from_bytes(buf, "little"), [], base ** 64
    while len(out) < N:
        acc, limb = divmod(acc, big)
        for _ in range(min(64, N - len(out))):
            limb, d = divmod(limb, base)
            out.append(d)
    return np.array(out, dtype=np.int64)

def pk_is_canonical(pk):
    return isinstance(pk, (bytes, bytearray)) and len(pk) == PK_BYTES and 0 < int.from_bytes(pk, "little") < PK_BOUND

# ----------------------------------------------------------------------------- integer-only DFR certificate
_ROWS = BLOCKS.ravel()[:, None]                                           # the 768 message rows, block order
_COLS = np.arange(N)[None, :]
_K1 = (_ROWS - _COLS) % N                                                 # direct term and fold x^(k-769): circulant
_K2 = np.where((_COLS >= _ROWS) & (_ROWS >= 1), (_ROWS - _COLS - 1) % N, N)   # fold x^(k-768); index N -> 0

def mulmat_blocks(a):
    """integer matrices M_B (24 x 32 x 769) with (a*b)_i = sum_l M[i,l] b_l in Z[x]/(x^N - x - 1), i in block B.
    a*x^l = sum_j a_j x^(j+l);  j+l < 769 lands on i = j+l,  k = j+l >= 769 lands on i = k-769 and i = k-768."""
    ext = np.append(np.asarray(a, dtype=np.int32), np.int32(0))
    return (ext[_K1] + ext[_K2]).reshape(NB, BL_LEN, N)

def _root256_ceil(x):
    for _ in range(8):
        x = math.isqrt(x)
    return x + 1

FRAC = 16                                                                 # certificate resolution: 1/16 bit
CAP_BITS = 384                                                            # terms below 2^-384 are rounded up to it
POW_TAB = [_root256_ceil(1 << (256 * 64 - 256 * j // FRAC)) for j in range(FRAC)]   # >= 2^(64 - j/16), integers
INV_LN2_Q16 = 94548                                                       # 94548/65536 < 1/ln 2
T_UNIT = Q * U2 // 2                                                      # 115350 = q*q2/4 in the units of Z below
assert Q * U2 % 2 == 0 and INV_LN2_Q16 * 6931472 < 65536 * 10 ** 7         # ln 2 < 0.6931472
assert all(POW_TAB[j] ** 256 >= 1 << (256 * 64 - 16 * j) for j in range(FRAC))
assert 6 * 32 * 32 * T_UNIT * T_UNIT << 16 < 1 << 63

# the code is linear: c_i(m) = <m, G_i> over F_2, so (-1)^c_i(m) is the Walsh character of G_i and the
# quadratic form c^T A c of ALL 2048 codewords is one length-2048 Walsh-Hadamard transform (exact int64).
G_COL = (CODE[1 << np.arange(KBITS)] << np.arange(KBITS)[:, None]).sum(0)          # 32 column labels in [0,2048)
PAIR = (G_COL[:, None] ^ G_COL[None, :]).ravel()                                   # label of chi_i * chi_j
_BIDX = np.repeat(np.arange(NB), BL_LEN * BL_LEN)

def wht(x):
    n = x.shape[1]
    h = 1
    while h < n:
        y = x.reshape(NB, -1, 2, h)
        x = np.stack([y[:, :, 0] + y[:, :, 1], y[:, :, 0] - y[:, :, 1]], axis=2).reshape(NB, n)
        h *= 2
    return x

_W12 = np.flatnonzero(CODE_W == 12)                                        # the 496 minimum-weight words
_IDX12 = np.array([np.flatnonzero(CODE[m]) for m in _W12])                 # their supports, (496, 12)
_SIGN_LABEL = [[((1 << i) if i < 11 else 0) ^ ((1 << j) if j < 11 else 0) for j in range(12)] for i in range(12)]

def wht_rows(x):
    n = x.shape[1]
    h = 1
    while h < n:
        y = x.reshape(x.shape[0], -1, 2, h)
        x = np.stack([y[:, :, 0] + y[:, :, 1], y[:, :, 0] - y[:, :, 1]], axis=2).reshape(-1, n)
        h *= 2
    return x

def _hist(w, den, union_bits):
    """histogram (1/16-bit bins, rounded towards larger probability) of 2^union_bits * exp(-6 w^2 T^2 / den)."""
    x16 = (6 * w * w * T_UNIT * T_UNIT << 16) // den                      # floor(2^16 * exponent), < 2^63
    bits = ((x16 * INV_LN2_Q16) >> 16) - (union_bits << 16)               # lower bound on -log2(term), Q16
    k = np.clip(bits >> (16 - 4), 0, CAP_BITS * FRAC)
    return np.bincount(k.ravel(), minlength=CAP_BITS * FRAC + 1)

def dfr_certificate(f, g):
    """Integer C with  Pr_coins[decryption failure | key, message] <= C * 2^-(CAP_BITS+64)   (the "Fresh-Coins Per-Key DFR Bound for Cobalt-769D" theorem of the Cobalt-769 paper, v0.1.0, Section 6; fresh uniform coins).
    Exact noise identity:  q*(W - (q2/2) v) = Z  (mod q*q2),   Z = q2*(g*r) + D*f,
      r_l ~ CBD(1), independent (sub-Gaussian proxy 1/2);
      D_l = ideal dither rounding residue: given r, independent, mean 0, supported on two points q apart (proxy q^2/4).
    12 * proxy matrix of Z on block B:   S12 = 6*q2^2 * Mg_B Mg_B^T + 3*q^2 * Mf_B Mf_B^T   (exact integers).
    A wrong codeword at distance w with support S can win only if sum_{i in S} |Z_i| >= w*T, T = q*q2/4, hence
      for w > 12: Pr <= sum_B sum_S 2^w exp(-6 w^2 T^2 / L_S),          L_S = sum_{i,j in S} |S12_ij|
      for w = 12: the weight-12 words use the exact form instead:  sum_{s in {+-1}^S} exp(-6 w^2 T^2 / s^T S12 s),
                  all 2^11 sign classes of a word from one length-2048 Walsh-Hadamard transform over the signs.
    The result includes the factor 1 + 2^-12 for the 32-bit dither sampler.  Integer arithmetic only."""
    Mg, Mf = mulmat_blocks(g), mulmat_blocks(f)                           # entries |.| <= 2 and <= 6
    Gg = np.einsum("bik,bjk->bij", Mg, Mg).astype(np.int64)               # |entries| <= 4*769, 36*769 < 2^31
    Gf = np.einsum("bik,bjk->bij", Mf, Mf).astype(np.int64)
    S12 = 6 * Q2 * Q2 * Gg + 3 * Q * Q * Gf                               # (24, 32, 32), entries < 2^36
    A = np.abs(S12)
    va = np.zeros((NB, 1 << KBITS), dtype=np.int64)
    vb = np.zeros((NB, 1 << KBITS), dtype=np.int64)
    np.add.at(va, (np.arange(NB)[:, None], G_COL[None, :]), A.sum(2))
    np.add.at(vb, (_BIDX, np.tile(PAIR, NB)), A.ravel())
    # c_i = (1 - chi_i)/2  =>  4 c^T A c = sum(A) - 2 sum_i rowsum_i chi_i + sum_ij A_ij chi_i chi_j
    L = (A.sum(axis=(1, 2))[:, None] - 2 * wht(va) + wht(vb)) >> 2        # exact: 4 * c^T A c is divisible by 4
    w = np.broadcast_to(CODE_W[None, :], L.shape)
    sel = w > 12
    hist = _hist(w[sel], L[sel], w[sel])
    for b in range(NB):
        sub = S12[b][_IDX12[:, :, None], _IDX12[:, None, :]]          # (496, 12, 12)
        vec = np.zeros((len(_W12), 2048), dtype=np.int64)
        vec[:, 0] = np.trace(sub, axis1=1, axis2=2)
        for i in range(12):
            for j in range(i + 1, 12):
                vec[:, _SIGN_LABEL[i][j]] += 2 * sub[:, i, j]
        quad = wht_rows(vec)                                          # s^T S12 s, s_i = (-1)^bit_i, s_12 = +1
        assert int(quad.min()) >= 12 * 3 * Q * Q                      # Mf = I mod 2 on these rows
        hist += 2 * _hist(np.int64(12), quad, np.int64(0))            # s and -s give the same form
    total = 0
    for kk in np.flatnonzero(hist).tolist():
        ip, fr = divmod(kk, FRAC)
        total += int(hist[kk]) * (POW_TAB[fr] << (CAP_BITS - ip))
    return total + (total >> 12) + 1                                      # dither-sampler factor (1 + 2^-12)

CERT_LIMIT = 1 << (CAP_BITS + 64 - CERT_BITS)

def cert_log2(c):
    """display only: log2 of the certified bound."""
    return math.log2(c) - (CAP_BITS + 64)

# ----------------------------------------------------------------------------- KEM
def keygen(seed):
    assert len(seed) == SEED_BYTES
    z = shake(b"COBALT769D/z", seed, n=Z_BYTES)     # implicit-rejection secret
    attempt = 0
    while True:                                       # one XOF stream, consumed 386 bytes at a time
        stream = shake(b"COBALT769D/kg", seed, n=2 * CBD_BYTES * (attempt + 1))[2 * CBD_BYTES * attempt:]
        attempt += 1
        fp, g = cbd1(stream[:CBD_BYTES]), cbd1(stream[CBD_BYTES:])
        f = 2 * fp
        f[0] += 1                                     # f = 2f' + 1, never zero -> always invertible in the field
        cert = dfr_certificate(f, g)
        if cert > CERT_LIMIT or not g.any():
            continue
        finv, ok = ring_inverse(f)
        assert ok
        h = ring_mul(finv, g) % Q                     # h = g / f in R_q
        f_hat = ntt(f)
        assert not ((mul_hat(f_hat, h) - g) % Q).any()   # h*f == g in R_q
        pk = pack(h, Q, PK_BYTES)
        sk = {"f": f, "g": g, "z": z, "pk": pk, "hpk": hashlib.sha3_384(pk).digest(),
              "f_hat": f_hat, "h_hat": ntt(h), "cert": cert, "attempts": attempt}
        return pk, sk

def _encrypt(h_hat, m, coins):
    r = cbd1(coins[:CBD_BYTES])
    u = mul_hat(h_hat, r) % Q                         # h*r in R_q, coefficients in [0,q)
    d = dither(coins[CBD_BYTES:])                     # independent of r, (almost) uniform on {0..q-1}
    c = ((Q2 * u + d) // Q + U2 * encode(m)) % Q2     # randomized rounding of q2*u/q, then the message
    return c, r, u, d

def dither(buf):
    """769 dither values: little-endian 32-bit words reduced mod 769 (fixed length, no rejection)."""
    return np.frombuffer(buf, dtype="<u4").astype(np.int64) % Q

def _derive(hpk, m):
    out = shake(b"COBALT769D/G", hpk, m, n=KBAR_BYTES + COIN_BYTES)
    return out[:KBAR_BYTES], out[KBAR_BYTES:]

def _kdf(pre, ct):
    return shake(b"COBALT769D/K", pre, hashlib.sha3_384(ct).digest(), n=SS_BYTES)

def encaps(pk, m=None):
    if not pk_is_canonical(pk):
        raise ValueError("public key rejected: wrong length, all-zero, or non-canonical radix-769 encoding")
    m = os.urandom(MSG_BYTES) if m is None else m
    kbar, coins = _derive(hashlib.sha3_384(pk).digest(), m)
    c = _encrypt(ntt(unpack(pk, Q)), m, coins)[0]
    ct = pack(c, Q2, CT_BYTES)
    return ct, _kdf(kbar, ct)

def _decrypt(sk, c):
    cc = np.where(c > U2, c - Q2, c)                  # centred lift, |cc| <= q2/2
    w = mul_hat(sk["f_hat"], cc) % Q2                 # exact integer product c*f, then mod Q2
    return decode(w), w

def decaps(sk, ct):
    if not isinstance(ct, (bytes, bytearray)) or len(ct) != CT_BYTES:
        raise ValueError("ciphertext rejected: wrong length")           # public, input-independent of the key
    canonical = int.from_bytes(ct, "little") < CT_BOUND                  # strict radix-q2 check (public value)
    c = unpack(ct, Q2)
    m2, _ = _decrypt(sk, c)
    kbar, coins = _derive(sk["hpk"], m2)
    c2 = _encrypt(sk["h_hat"], m2, coins)[0]
    good = hmac.compare_digest(pack(c2, Q2, CT_BYTES), bytes(ct)) & canonical
    mask = -int(good) & 0xFF                          # branch-free select between kbar and z
    pre = bytes((a & mask) | (b & ~mask & 0xFF) for a, b in zip(kbar, sk["z"]))
    return _kdf(pre, ct)
