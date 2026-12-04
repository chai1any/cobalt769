#!/usr/bin/env python3
"""Byte-level Cobalt-1033 reference, using Python integers and NumPy."""
import hashlib
import hmac
import math
import os

import numpy as np

N = Q = 1033
Q2 = 448
U2 = Q2 // 2
NB, BL_LEN, KBITS = 32, 32, 11
MSG_BYTES = 44
SEED_BYTES = KBAR_BYTES = Z_BYTES = 48
SS_BYTES = 32
CBD_BYTES = (2 * N + 7) // 8
CERT_BITS = 180
PK_BOUND, CT_BOUND = Q**N, Q2**N
PK_BYTES = ((PK_BOUND - 1).bit_length() + 7) // 8
CT_BYTES = ((CT_BOUND - 1).bit_length() + 7) // 8
assert (PK_BYTES, CT_BYTES) == (1293, 1138)


def shake(dom, *parts, n):
    return hashlib.shake_256(dom + b"".join(parts)).digest(n)


P = 998244353
NTT_N = 4096
HALF_P = P // 2
# Each convolution coefficient has at most N products. Every KEM multiply pairs
# coefficients bounded by Q-1 and Q2/2 (or smaller). Center before folding.
assert 2 * N - 1 <= NTT_N and N * (Q - 1) * U2 < HALF_P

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
    """forward transform of an integer vector of length <= 4096 (decimation in frequency, bit-reversed output)."""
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
    x^k = x^(k-N+1) + x^(k-N) for N <= k <= 2N-2 (one fold)."""
    d = c[:N].copy()
    hi = c[N:2 * N - 1]
    d[1:] += hi
    d[:N - 1] += hi
    return d

def mul_hat(a_hat, b):
    """exact integer product (a * b) in Z[x]/(x^N - x - 1), a given in the NTT domain.
    Valid whenever every unfolded coefficient is below P/2 in absolute value."""
    return ring_reduce(intt(a_hat * ntt(b) % P))

def ring_mul(a, b):
    return mul_hat(ntt(a), b)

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

# Nine trailing coefficients carry no message.
BLOCKS = np.arange(NB)[:, None] + NB * np.arange(BL_LEN)[None, :]
assert sorted(BLOCKS.ravel().tolist()) == list(range(1024))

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
    """1033 centred-binomial eta=1 coefficients from 259 bytes: fixed length, no rejection."""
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


_ROWS = BLOCKS.ravel()[:, None]                                           # the 1024 message rows, block order
_COLS = np.arange(N)[None, :]
_K1 = (_ROWS - _COLS) % N                                                 # direct term and fold x^(k-N): circulant
_K2 = np.where((_COLS >= _ROWS) & (_ROWS >= 1), (_ROWS - _COLS - 1) % N, N)   # fold x^(k-N+1); index N -> 0

def mulmat_blocks(a):
    """integer matrices M_B (32 x 32 x 1033) with (a*b)_i = sum_l M[i,l] b_l in Z[x]/(x^N - x - 1), i in block B.
    a*x^l = sum_j a_j x^(j+l);  j+l < N lands on i = j+l,  k = j+l >= N lands on i = k-N and i = k-N+1."""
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
T_UNIT = Q * U2 // 2                                                      # (q/4) in the units of Z below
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

def dfr_certificate(f, g):
    """Return the numerator over 2^448 under the independent rounding-noise model.

    The scaled proxy Gram matrix is 6 Q2² Mg Mgᵀ + Q² Mf Mfᵀ. For a
    competitor of weight w and support S, the triangle inequality bounds
    every sign form by L = sum(abs(Gram[i,j]) for i,j in S). Sum
    2^w exp(-6 w² (Q Q2 / 4)² / L) over all competitors and blocks.
    """
    Mg, Mf = mulmat_blocks(g), mulmat_blocks(f)                           # entries |.| <= 2 and <= 6
    Gg = np.einsum("bik,bjk->bij", Mg, Mg).astype(np.int64)               # |entries| <= 4*N, 36*N < 2^31
    Gf = np.einsum("bik,bjk->bij", Mf, Mf).astype(np.int64)
    A = np.abs(6 * Q2 * Q2 * Gg + Q * Q * Gf)                             # (32, 32, 32), entries < 2^36
    va = np.zeros((NB, 1 << KBITS), dtype=np.int64)
    vb = np.zeros((NB, 1 << KBITS), dtype=np.int64)
    np.add.at(va, (np.arange(NB)[:, None], G_COL[None, :]), A.sum(2))
    np.add.at(vb, (_BIDX, np.tile(PAIR, NB)), A.ravel())
    # c_i = (1 - chi_i)/2  =>  4 c^T A c = sum(A) - 2 sum_i rowsum_i chi_i + sum_ij A_ij chi_i chi_j
    L4 = A.sum(axis=(1, 2))[:, None] - 2 * wht(va) + wht(vb)
    L = L4[:, 1:] >> 2                                                    # exact: L4 = 4 * c^T A c ; drop m = 0
    w = CODE_W[None, 1:]
    assert np.all(L > 0)
    x16 = (6 * w * w * T_UNIT * T_UNIT << 16) // L                        # floor(2^16 * exponent), < 2^63
    x16 = np.minimum(x16, 1 << 26)
    bits = ((x16 * INV_LN2_Q16) >> 16) - (w << 16)                        # lower bound on -log2(term), Q16
    k = np.clip(bits >> (16 - 4), 0, CAP_BITS * FRAC)                     # 1/16-bit units, rounded down, capped
    hist = np.bincount(k.ravel(), minlength=CAP_BITS * FRAC + 1)
    total = 0
    for kk in np.flatnonzero(hist).tolist():
        ip, fr = divmod(kk, FRAC)
        total += int(hist[kk]) * (POW_TAB[fr] << (CAP_BITS - ip))
    return total

CERT_LIMIT = 1 << (CAP_BITS + 64 - CERT_BITS)

def cert_log2(c):
    """display only: log2 of the certified bound."""
    return math.log2(c) - (CAP_BITS + 64)

# ----------------------------------------------------------------------------- KEM
def keygen(seed):
    assert len(seed) == SEED_BYTES
    z = shake(b"COBALT1033/z", seed, n=Z_BYTES)     # implicit-rejection secret
    attempt = 0
    while True:                                       # one XOF stream, consumed 518 bytes at a time
        stream = shake(b"COBALT1033/kg", seed, n=2 * CBD_BYTES * (attempt + 1))[2 * CBD_BYTES * attempt:]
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
    r = cbd1(coins)
    u = mul_hat(h_hat, r) % Q                         # h*r in R_q, coefficients in [0,q)
    y = 2 * u + Q * encode(m)                         # element of Z_2q : 2*(h r) + q*v
    c = ((y * Q2 + Q) // (2 * Q)) % Q2                # round(y*Q2/(2Q)); never a tie since Q is odd
    return c, r, u

def _derive(hpk, m):
    out = shake(b"COBALT1033/G", hpk, m, n=KBAR_BYTES + CBD_BYTES)
    return out[:KBAR_BYTES], out[KBAR_BYTES:]

def _kdf(pre, ct):
    return shake(b"COBALT1033/K", pre, hashlib.sha3_384(ct).digest(), n=SS_BYTES)

def encaps(pk, m=None):
    if not pk_is_canonical(pk):
        raise ValueError("public key rejected: wrong length, non-canonical radix-1033 encoding, or all-zero (h = 0)")
    m = os.urandom(MSG_BYTES) if m is None else m
    kbar, coins = _derive(hashlib.sha3_384(pk).digest(), m)
    c, _, _ = _encrypt(ntt(unpack(pk, Q)), m, coins)
    ct = pack(c, Q2, CT_BYTES)
    return ct, _kdf(kbar, ct)

def _decrypt(sk, c):
    cc = np.where(c > U2, c - Q2, c)                  # centred lift, |cc| <= 224
    w = mul_hat(sk["f_hat"], cc) % Q2                 # exact integer product c*f, then mod Q2
    return decode(w), w

def decaps(sk, ct):
    if not isinstance(ct, (bytes, bytearray)) or len(ct) != CT_BYTES:
        raise ValueError("ciphertext rejected: wrong length")           # public, input-independent of the key
    canonical = int.from_bytes(ct, "little") < CT_BOUND                  # strict radix-448 check (public value)
    c = unpack(ct, Q2)
    m2, _ = _decrypt(sk, c)
    kbar, coins = _derive(sk["hpk"], m2)
    c2, _, _ = _encrypt(sk["h_hat"], m2, coins)
    good = hmac.compare_digest(pack(c2, Q2, CT_BYTES), bytes(ct)) & canonical
    mask = -int(good) & 0xFF                          # branch-free select between kbar and z
    pre = bytes((a & mask) | (b & ~mask & 0xFF) for a, b in zip(kbar, sk["z"]))
    return _kdf(pre, ct)


def selftest():
    """Check the transform and certificate against direct integer arithmetic."""
    rng = np.random.default_rng(1033)
    for _ in range(20):
        a = rng.integers(1 - Q, Q, N)
        b = rng.integers(-U2, U2 + 1, N)
        assert np.array_equal(ring_mul(a, b), ring_reduce(np.convolve(a, b)))

    for number in (0, 51):
        pk, sk = keygen(number.to_bytes(SEED_BYTES, "little"))
        ct, ss = encaps(pk, bytes(MSG_BYTES))
        assert decaps(sk, ct) == ss
        assert sk["attempts"] == (2 if number == 51 else 1)
        grams = []
        for p in (sk["g"], sk["f"]):
            columns = []
            for _ in range(N):
                columns.append(p[BLOCKS])
                p = np.roll(p, 1)
                p[1] += p[0]  # multiplication by x, reducing x^N to x+1
            matrix = np.stack(columns, axis=-1)
            grams.append(matrix @ matrix.swapaxes(1, 2))
        gram = abs(6 * Q2**2 * grams[0] + Q**2 * grams[1])
        total = 0
        for block in gram:
            denominators = ((CODE[1:] @ block) * CODE[1:]).sum(1)
            for w, den in zip(CODE_W[1:].tolist(), denominators.tolist()):
                q16 = (6 * w * w * T_UNIT**2 << 16) // den
                bits = ((q16 * INV_LN2_Q16) >> 16) - (w << 16)
                k = max(0, min(CAP_BITS * FRAC, bits >> 12))
                integer, fraction = divmod(k, FRAC)
                total += POW_TAB[fraction] << (CAP_BITS - integer)
        assert total == sk["cert"]
    print("20 NTT products, two round trips and two direct certificate sums passed")


if __name__ == "__main__":
    selftest()
