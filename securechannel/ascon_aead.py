MASK = 0xFFFFFFFFFFFFFFFF
CONST = ( 0x3C, 0x2D, 0x1E, 0x0F, 0xF0, 0xE1, 0xD2, 0xC3, 0xB4, 0xA5, 0x96, 0x87, 0x78, 0x69, 0x5A, 0x4B,)

IV_AEAD128 = 0x00001000808C0001
RATE = 16  
KEY_LEN = 16
NONCE_LEN = 16
TAG_LEN = 16

# 1.1  The permutation
def rotr(x, n):
    return ((x >> n) | (x << (64 - n))) & MASK

def substitution_layer(x):
    x0, x1, x2, x3, x4 = x
    y0 = (x4 & x1) ^ x3 ^ (x2 & x1) ^ x2 ^ (x1 & x0) ^ x1 ^ x0
    y1 = x4 ^ (x3 & x2) ^ (x3 & x1) ^ x3 ^ (x2 & x1) ^ x2 ^ x1 ^ x0
    y2 = (x4 & x3) ^ x4 ^ x2 ^ x1 ^ MASK
    y3 = (x4 & x0) ^ x4 ^ (x3 & x0) ^ x3 ^ x2 ^ x1 ^ x0
    y4 = (x4 & x1) ^ x4 ^ x3 ^ (x1 & x0) ^ x1
    return [y0, y1, y2, y3, y4]

def linear_layer(x):
    x0, x1, x2, x3, x4 = x
    return [
        x0 ^ rotr(x0, 19) ^ rotr(x0, 28),
        x1 ^ rotr(x1, 61) ^ rotr(x1, 39),
        x2 ^ rotr(x2, 1)  ^ rotr(x2, 6),
        x3 ^ rotr(x3, 10) ^ rotr(x3, 17),
        x4 ^ rotr(x4, 7)  ^ rotr(x4, 41),
    ]

def permutation(S, rounds):
    if not 1 <= rounds <= 16:
        raise ValueError("rounds must be between 1 and 16")
    S = list(S)
    for i in range(rounds):
        S[2] ^= CONST[16 - rounds + i]    
        S = substitution_layer(S)                   
        S = linear_layer(S)
    return S

# 1.2  Encoding and padding
def load(b):   # little endian hex to decimal
    return int.from_bytes(b, "little")

def store(x, n=8): # decimal to little endian hex
    return (x & MASK).to_bytes(8, "little")[:n]

def pad_block(block):
    n = len(block)
    if not 0 <= n < RATE:
        raise ValueError("partial block must be 0..15 bytes")
    if n < 8:
        return load(block) ^ (1 << (8 * n)), 0
    return load(block[:8]), load(block[8:]) ^ (1 << (8 * (n - 8)))


# 1.3  Ascon-AEAD128
def checking(name, value, length):
    if not isinstance(value, (bytes, bytearray)) or len(value) != length:
        raise ValueError(f"{name} must be exactly {length} bytes")

def initialize(key, nonce):
    k0, k1 = load(key[:8]), load(key[8:])
    n0, n1 = load(nonce[:8]), load(nonce[8:])
    S = permutation([IV_AEAD128, k0, k1, n0, n1], 12)
    S[3] ^= k0    
    S[4] ^= k1
    return S

def process_ad(S, ad):
    if len(ad) > 0:
        full = len(ad) - (len(ad) % RATE)
        for i in range(0, full, RATE):
            S[0] ^= load(ad[i:i + 8])
            S[1] ^= load(ad[i + 8:i + 16])
            S = permutation(S, 8)
        w0, w1 = pad_block(ad[full:])
        S[0] ^= w0
        S[1] ^= w1
        S = permutation(S, 8)
    S[4] ^= 1 << 63  
    return S

def finalize(S, key):
    k0, k1 = load(key[:8]), load(key[8:])
    S[2] ^= k0
    S[3] ^= k1
    S = permutation(S, 12)
    t0 = S[3] ^ k0
    t1 = S[4] ^ k1
    return store(t0) + store(t1)

def encrypt(key, nonce, ad, pt):
    checking("key", key, KEY_LEN)
    checking("nonce", nonce, NONCE_LEN)
    ad, pt = bytes(ad), bytes(pt)
    S = initialize(key, nonce)
    S = process_ad(S, ad)

    ct = bytearray()
    full = len(pt) - (len(pt) % RATE)
    for i in range(0, full, RATE):
        S[0] ^= load(pt[i:i + 8])
        S[1] ^= load(pt[i + 8:i + 16])
        ct += store(S[0]) + store(S[1])
        S = permutation(S, 8)

    last = pt[full:]
    n = len(last)
    w0, w1 = pad_block(last)
    S[0] ^= w0
    S[1] ^= w1
    ct += (store(S[0]) + store(S[1]))[:n]
    tag = finalize(S, key)
    return bytes(ct), tag

def tags_equal(a, b):
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    diff |= len(a) ^ len(b)
    return diff == 0

def decrypt(key, nonce, ad, ct, tag):
    checking("key", key, KEY_LEN)
    checking("nonce", nonce, NONCE_LEN)
    checking("tag", tag, TAG_LEN)
    ad, ct = bytes(ad), bytes(ct)
    S = initialize(key, nonce)
    S = process_ad(S, ad)

    pt = bytearray()
    full = len(ct) - (len(ct) % RATE)
    for i in range(0, full, RATE):
        c0 = load(ct[i:i + 8])
        c1 = load(ct[i + 8:i + 16])
        pt += store(S[0] ^ c0) + store(S[1] ^ c1)
        S[0], S[1] = c0, c1    
        S = permutation(S, 8)

    last = ct[full:]
    n = len(last)
    if n < 8:
        c0 = load(last)
        m = (1 << (8 * n)) - 1  
        pt += store((S[0] ^ c0) & m, n)
        S[0] = (S[0] & ~m & MASK) | c0
        S[0] ^= 1 << (8 * n)     
    else:
        c0 = load(last[:8])
        c1 = load(last[8:])
        m = (1 << (8 * (n - 8))) - 1
        pt += store(S[0] ^ c0) + store((S[1] ^ c1) & m, n - 8)
        S[0] = c0
        S[1] = (S[1] & ~m & MASK) | c1
        S[1] ^= 1 << (8 * (n - 8))

    expected = finalize(S, key)
    if not tags_equal(expected, bytes(tag)):
        return None
    return bytes(pt)