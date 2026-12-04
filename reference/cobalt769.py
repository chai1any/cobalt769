#!/usr/bin/env python3
# Cobalt-769: BCH-coded NTRU-LWR KEM over the field F_769[x]/(x^769 - x - 1)   (stdlib + numpy)
import hashlib, hmac, math, os, sys, time
import numpy as np

# ----------------------------------------------------------------------------- parameters
N = 769                            # ring degree (prime); modulus polynomial x^N - x - 1
Q = 769                            # public-key modulus, Q = N: Artin-Schreier, R_q = F_{769^769}
Q2 = 360                           # ciphertext modulus (even), LWR rounding Q -> Q2
U2 = Q2 // 2                       # level spacing of one message bit in Z_Q2
NB, BL_LEN, KBITS = 24, 32, 11     # 24 blocks of the [32,11,12] extended BCH code on coefficients 0..767
MSG_BYTES = NB * KBITS // 8        # 33 bytes = 264 message bits
SEED_BYTES = 48                    # 384-bit key-generation seed
KBAR_BYTES = 48                    # 384-bit FO pre-key
Z_BYTES = 48                       # 384-bit implicit-rejection secret
SS_BYTES = 32                      # shared-secret length
CBD_BYTES = (2 * N + 7) // 8       # 193 bytes -> 769 CBD(1) coefficients (6 spare bits ignored)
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
    """True for a 922-byte radix-769 integer in [1, 769^769).  Zero is the polynomial h = 0, which KeyGen can never
    output (g != 0 and f is a unit) and under which h*r vanishes and the ciphertext carries the message in clear."""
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
T_UNIT = Q * U2 // 2                                                      # 69210 = (q/4) in the units of Z below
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
    """Integer C with  Pr[decryption failure | key] <= C * 2^-(CAP_BITS+64)  under the noise model of the spec.
    Exact noise identity:  769*(W - 180 v) = Z  (mod 769*360),   Z = 360*(g*r) + E*f,
    r_l ~ CBD(1) (sub-Gaussian proxy 1/2), E_l in [-384,384] (proxy 769^2/12).
    12 * proxy matrix of Z on block B:   S12 = 6*360^2 * Mg_B Mg_B^T + 769^2 * Mf_B Mf_B^T   (exact integers).
    Decoding can move to a codeword at distance w with support S only if sum_{i in S} |Z_i| >= w*69210, so
      Pr <= sum_B sum_S 2^w exp(-6 w^2 69210^2 / L_S),   L_S = sum_{i,j in S} |S12_ij|  >= 12 * max_signs s^T Sigma s.
    Integer arithmetic only (int32 Gram products < 2^31, everything else int64 / Python int): no float appears."""
    Mg, Mf = mulmat_blocks(g), mulmat_blocks(f)                           # entries |.| <= 2 and <= 6
    Gg = np.einsum("bik,bjk->bij", Mg, Mg).astype(np.int64)               # |entries| <= 4*769, 36*769 < 2^31
    Gf = np.einsum("bik,bjk->bij", Mf, Mf).astype(np.int64)
    A = np.abs(6 * Q2 * Q2 * Gg + Q * Q * Gf)                             # (24, 32, 32), entries < 2^35
    va = np.zeros((NB, 1 << KBITS), dtype=np.int64)
    vb = np.zeros((NB, 1 << KBITS), dtype=np.int64)
    np.add.at(va, (np.arange(NB)[:, None], G_COL[None, :]), A.sum(2))
    np.add.at(vb, (_BIDX, np.tile(PAIR, NB)), A.ravel())
    # c_i = (1 - chi_i)/2  =>  4 c^T A c = sum(A) - 2 sum_i rowsum_i chi_i + sum_ij A_ij chi_i chi_j
    L4 = A.sum(axis=(1, 2))[:, None] - 2 * wht(va) + wht(vb)
    L = L4[:, 1:] >> 2                                                    # exact: L4 = 4 * c^T A c ; drop m = 0
    w = CODE_W[None, 1:]
    x16 = (6 * w * w * T_UNIT * T_UNIT << 16) // L                        # floor(2^16 * exponent), < 2^63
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
    z = shake(b"COBALT769/z", seed, n=Z_BYTES)     # implicit-rejection secret
    attempt = 0
    while True:                                       # one XOF stream, consumed 386 bytes at a time
        stream = shake(b"COBALT769/kg", seed, n=2 * CBD_BYTES * (attempt + 1))[2 * CBD_BYTES * attempt:]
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
    out = shake(b"COBALT769/G", hpk, m, n=KBAR_BYTES + CBD_BYTES)
    return out[:KBAR_BYTES], out[KBAR_BYTES:]

def _kdf(pre, ct):
    return shake(b"COBALT769/K", pre, hashlib.sha3_384(ct).digest(), n=SS_BYTES)

def encaps(pk, m=None):
    if not pk_is_canonical(pk):
        raise ValueError("public key rejected: wrong length, non-canonical radix-769 encoding, or all-zero (h = 0)")
    m = os.urandom(MSG_BYTES) if m is None else m
    kbar, coins = _derive(hashlib.sha3_384(pk).digest(), m)
    c, _, _ = _encrypt(ntt(unpack(pk, Q)), m, coins)
    ct = pack(c, Q2, CT_BYTES)
    return ct, _kdf(kbar, ct)

def _decrypt(sk, c):
    cc = np.where(c > U2, c - Q2, c)                  # centred lift, |cc| <= 180
    w = mul_hat(sk["f_hat"], cc) % Q2                 # exact integer product c*f, then mod Q2
    return decode(w), w

def decaps(sk, ct):
    if not isinstance(ct, (bytes, bytearray)) or len(ct) != CT_BYTES:
        raise ValueError("ciphertext rejected: wrong length")           # public, input-independent of the key
    canonical = int.from_bytes(ct, "little") < CT_BOUND                  # strict radix-360 check (public value)
    c = unpack(ct, Q2)
    m2, _ = _decrypt(sk, c)
    kbar, coins = _derive(sk["hpk"], m2)
    c2, _, _ = _encrypt(sk["h_hat"], m2, coins)
    good = hmac.compare_digest(pack(c2, Q2, CT_BYTES), bytes(ct)) & canonical
    mask = -int(good) & 0xFF                          # branch-free select between kbar and z
    pre = bytes((a & mask) | (b & ~mask & 0xFF) for a, b in zip(kbar, sk["z"]))
    return _kdf(pre, ct)

# ----------------------------------------------------------------------------- core-SVP estimator (unstructured proxy)
def _delta(b):
    return ((math.pi * b) ** (1 / b) * b / (2 * math.pi * math.e)) ** (1 / (2 * (b - 1)))

def primal_usvp(n, q, var_s, var_e, m_max):
    """smallest BKZ block size b with sqrt(b)*sigma_e <= delta^(2b-d-1) * Vol^(1/d) (2016 estimate)."""
    best = None
    for m in range(m_max - 400, m_max + 1):
        d = n + m + 1
        lv = (m * math.log(q) + n * 0.5 * math.log(var_e / var_s)) / d
        ok = lambda b: 0.5 * math.log(var_e * b) <= (2 * b - d - 1) * math.log(_delta(b)) + lv
        lo, hi = 60, d
        if not ok(hi):
            continue
        while hi - lo > 1:
            mid = (lo + hi) // 2
            lo, hi = (lo, mid) if ok(mid) else (mid, hi)
        if best is None or hi < best[0]:
            best = (hi, m)
    return best

# ----------------------------------------------------------------------------- self-test
def selftest():
    rng = np.random.default_rng(2026)
    print("== Cobalt-769  ring Z_%d[x]/(x^%d - x - 1), q2=%d, code [32,11,12] x %d, message %d bits"
          % (Q, N, Q2, NB, 8 * MSG_BYTES))
    print("   seed %d bits | FO pre-key %d bits | rejection secret %d bits | shared secret %d bits"
          % (8 * SEED_BYTES, 8 * KBAR_BYTES, 8 * Z_BYTES, 8 * SS_BYTES))
    wd = {int(w): int((CODE_W == w).sum()) for w in sorted(set(CODE_W.tolist()))}
    assert wd == {0: 1, 12: 496, 16: 1054, 20: 496, 32: 1}
    assert len({tuple(c) for c in CODE.tolist()}) == 2048
    print("code weight enumerator:", wd, "-> d_min = 12 (verified by enumeration)")

    # 0. ring facts (exact)
    assert all(N % d for d in range(2, 28)) and (P - 1) % NTT_N == 0 and pow(3, (P - 1) // 2, P) == P - 1
    xp = np.zeros(N, dtype=np.int64); xp[1] = 1       # x^q computed by square-and-multiply in R_q
    acc = np.zeros(N, dtype=np.int64); acc[0] = 1
    for bit in bin(Q)[2:]:
        acc = ring_mul(acc, acc) % Q
        if bit == "1":
            acc = ring_mul(acc, xp) % Q
    expect = np.zeros(N, dtype=np.int64); expect[0] = expect[1] = 1
    assert np.array_equal(acc, expect)
    print("x^769 = x + 1 in R_q (Frobenius = translation x -> x+1 of order 769; no root in F_769 since a^769 - a - 1 = -1)"
          "\n   => x^769 - x - 1 irreducible over F_769 (Artin-Schreier), R_q is the field F_769^769")
    worst = (2 * N - 1)                               # coefficient 1 receives 1537 raw products
    assert worst * (U2 * 3) < HALF_P and worst * (Q - 1) < HALF_P
    print("NTT wrap bounds: |c*f| <= %d, |h*r| <= %d, both < P/2 = %d" % (worst * U2 * 3, worst * (Q - 1), HALF_P))

    # 1. NTT == schoolbook
    for _ in range(20):
        a, b = rng.integers(0, Q, N), rng.integers(-U2, U2 + 1, N)
        ref = ring_reduce(np.convolve(a.astype(object), b.astype(object)))
        assert np.array_equal(ring_mul(a, b), ref.astype(np.int64))
    a, b = rng.integers(0, Q, N), rng.integers(-1, 2, N)
    assert ring_mul(a, b).tolist() == schoolbook_pure(a.tolist(), b.tolist())
    a = rng.integers(0, Q, N)
    ai, ok = ring_inverse(a)
    one = ring_mul(a, ai) % Q
    assert ok and one[0] == 1 and not one[1:].any()
    assert not ring_inverse(np.zeros(N, dtype=np.int64))[1]
    print("NTT == schoolbook: 20 exact-integer (object dtype) + 1 pure-Python O(n^2) checks OK; divstep inverse OK")

    # 2. 50 full roundtrips, fresh key each time
    t_kg = t_enc = t_dec = t_cert = t_inv = 0.0
    certs, attempts = [], 0
    max_ratio = max_abs = 0.0
    for it in range(50):
        seed = os.urandom(SEED_BYTES)
        t = time.perf_counter(); pk, sk = keygen(seed); t_kg += time.perf_counter() - t
        pk_again, sk_again = keygen(seed)
        assert pk_again == pk and sk_again["cert"] == sk["cert"]
        certs.append(sk["cert"]); attempts += sk["attempts"]
        t = time.perf_counter(); ct, K1 = encaps(pk); t_enc += time.perf_counter() - t
        t = time.perf_counter(); K2 = decaps(sk, ct); t_dec += time.perf_counter() - t
        assert K1 == K2 and len(pk) == PK_BYTES and len(ct) == CT_BYTES and len(K1) == SS_BYTES
        t = time.perf_counter(); dfr_certificate(sk["f"], sk["g"]); t_cert += time.perf_counter() - t
        t = time.perf_counter(); ring_inverse(sk["f"]); t_inv += time.perf_counter() - t
        # exact integer decryption identity: 769*(W - 180 v) == 360*(g*r) + E*f   (mod 769*360)
        m = os.urandom(MSG_BYTES)
        kbar, coins = _derive(sk["hpk"], m)
        c, r, u = _encrypt(sk["h_hat"], m, coins)
        m_dec, W = _decrypt(sk, c)
        assert m_dec == m
        v = encode(m)
        E = Q * c - Q2 * u - Q * U2 * v
        E -= Q * Q2 * ((2 * E + Q * Q2) // (2 * Q * Q2))                 # centred mod 769*360
        assert int(np.abs(E).max()) <= (Q - 1) // 2
        Z = Q2 * schoolbook(sk["g"], r) + schoolbook(E, sk["f"])
        assert not ((Q * (W - U2 * v) - Z) % (Q * Q2)).any()
        a = np.abs(Z)[BLOCKS]
        max_ratio = max(max_ratio, float(((a @ CODE_NZ.T) / (CODE_NZ_W * T_UNIT)).max()))
        max_abs = max(max_abs, float(a.max()) / Q)
    print("50/50 KEM roundtrips OK (fresh 384-bit seed each; KeyGen re-run is bit-identical; integer noise identity exact)")

    # 3. tamper tests
    pk, sk = keygen(os.urandom(SEED_BYTES))
    for i in range(5):
        ct, K = encaps(pk)
        bad = bytearray(ct)
        bad[int(rng.integers(0, CT_BYTES - 1))] ^= 1 << int(rng.integers(0, 8))
        Kbad = decaps(sk, bytes(bad))
        assert Kbad != K and Kbad == decaps(sk, bytes(bad)) and decaps(sk, ct) == K
    print("5/5 tamper tests OK (implicit rejection: deterministic pseudorandom key, never the real one)")

    # 4. malformed / non-canonical public keys and ciphertexts
    def rejected(fn, *args):
        try:
            fn(*args)
        except ValueError:
            return True
        return False
    ct, K = encaps(pk)
    h_int = int.from_bytes(pk, "little")
    bad_pks = {"short (921 B)": pk[:-1],
               "long, redundant zero byte (923 B)": pk + b"\x00",
               "empty": b"",
               "value = 769^769 (smallest non-canonical)": PK_BOUND.to_bytes(PK_BYTES, "little"),
               "alias h + 769^769 of the real key": (h_int + PK_BOUND).to_bytes(PK_BYTES, "little"),
               "all 0xFF": b"\xff" * PK_BYTES,
               "all zero (h = 0)": bytes(PK_BYTES)}
    for name, bpk in bad_pks.items():
        assert rejected(encaps, bpk), name
    assert not pk_is_canonical(bytes(PK_BYTES)) and not pk_is_canonical(bytearray(PK_BYTES))
    assert not rejected(encaps, (PK_BOUND - 1).to_bytes(PK_BYTES, "little"))      # largest canonical value accepted
    assert not rejected(encaps, (1).to_bytes(PK_BYTES, "little"))                 # smallest non-zero value accepted
    print("malformed PK: %d/%d rejected by encaps(), including all-zero (h = 0); 1 and 769^769 - 1 accepted"
          % ((len(bad_pks),) * 2))
    c_int = int.from_bytes(ct, "little")
    assert rejected(decaps, sk, ct[:-1]) and rejected(decaps, sk, ct + b"\x00") and rejected(decaps, sk, b"")
    aliases = [c_int + k * CT_BOUND for k in range(1, 7) if c_int + k * CT_BOUND < 256 ** CT_BYTES]
    assert aliases
    for al in aliases:                                # same 769 digits as the valid ct, non-canonical integer
        act = al.to_bytes(CT_BYTES, "little")
        assert np.array_equal(unpack(act, Q2), unpack(ct, Q2))
        Ka = decaps(sk, act)
        assert Ka != K and Ka == _kdf(sk["z"], act)
    Kf = decaps(sk, b"\xff" * CT_BYTES)
    assert Kf == _kdf(sk["z"], b"\xff" * CT_BYTES)
    print("non-canonical CT: 3/3 wrong lengths raise; %d/%d digit-identical aliases c + k*360^769 and all-0xFF "
          "fall to implicit rejection" % (len(aliases), len(aliases)))

    # 5. sizes
    tot = PK_BYTES + CT_BYTES
    print("\nPK = %d B   CT = %d B   PK+CT = %d B   (ML-KEM-768: 2272 B -> %.2f%% smaller)"
          % (PK_BYTES, CT_BYTES, tot, 100 * (1 - tot / 2272)))
    print("secret key: 48-byte seed (expanded form re-derived by KeyGen)")

    # 6. decoding distance and DFR certificate
    lg = sorted(cert_log2(c) for c in certs)
    print("\nmax observed pairwise ratio  max_c' sum_S|Z_i| / (w*q/4) = %.3f   (failure needs >= 1)" % max_ratio)
    print("max observed |noise_i| = %.1f q2-units vs bit spacing U = %d" % (max_abs, U2))
    print("per-key integer DFR certificate log2: worst %.2f  median %.2f  best %.2f   (acceptance: <= -%d)"
          % (lg[-1], lg[len(lg) // 2], lg[0], CERT_BITS))
    print("KeyGen stream draws: %d for 50 keys (%.0f%% first-try acceptance)" % (attempts, 100 * 50 / attempts))

    # 7. timing (this Python reference)
    a, b = rng.integers(0, Q, N), rng.integers(-1, 2, N)
    reps = 300
    t = time.perf_counter()
    for _ in range(reps):
        ring_mul(a, b)
    t_mul = (time.perf_counter() - t) / reps
    ah = ntt(a)
    t = time.perf_counter()
    for _ in range(reps):
        mul_hat(ah, b)
    t_mul1 = (time.perf_counter() - t) / reps
    t = time.perf_counter()
    for _ in range(20):
        schoolbook(a, b)
    t_sb = (time.perf_counter() - t) / 20
    print("\nring multiplication: NTT %.3f ms (%.3f ms with one operand cached) | np.convolve schoolbook %.3f ms"
          % (1e3 * t_mul, 1e3 * t_mul1, 1e3 * t_sb))
    print("KeyGen %.1f ms total (integer DFR certificate %.1f ms, divstep inversion %.1f ms) | Encaps %.2f ms | "
          "Decaps %.2f ms   (averages over 50)"
          % (1e3 * t_kg / 50, 1e3 * t_cert / 50, 1e3 * t_inv / 50, 1e3 * t_enc / 50, 1e3 * t_dec / 50))

    # 8. core-SVP of the unstructured proxies (NOT a substitute for the lattice-estimator run)
    tau2 = (Q * Q - 1) / (12 * Q2 * Q2)
    print("\ncore-SVP, primal uSVP on the unstructured LWE proxy (classical 0.292b / quantum 0.265b):")
    for name, n, q, vs, ve in (("key  2h*f' - g = -h      (var 1/2, 1/2)", N, Q, 0.5, 0.5),
                               ("ct   round(h*r)          (var 1/2, %.4f)" % tau2, N, Q, 0.5, tau2),
                               ("ML-KEM-768 calibration   (n=768, q=3329, var 1, 1)", 768, 3329, 1.0, 1.0)):
        b, m = primal_usvp(n, q, vs, ve, n)
        print("  %-52s b=%d (m=%d): %.1f / %.1f" % (name, b, m, 0.292 * b, 0.265 * b))

if __name__ == "__main__":
    selftest()
