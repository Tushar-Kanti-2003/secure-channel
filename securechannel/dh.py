# hashlib.sha256 for SHA-256
# secrets -> CSPRNG for private exponents
import hashlib
import secrets

P_HEX = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
P = int(P_HEX, 16)
G = 2
P_BYTES = 256


def generate_private():
    return 2 + secrets.randbelow(P - 3)  

def public(priv):
    return pow(G, priv, P)

def shared(their_public, my_private):
    return pow(their_public, my_private, P).to_bytes(P_BYTES, "big")

def derive_key(S):
    return hashlib.sha256(S).digest()[:16]

def fingerprint(data):
    return hashlib.sha256(data).hexdigest()

# Miller-Rabin with random bases
def is_probable_prime(n, rounds=40):
    if n < 2:
        return False
    for sp in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % sp == 0:
            return n == sp
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def verify_group():
    return P.bit_length(), is_probable_prime(P), is_probable_prime((P - 1) // 2)

if __name__ == "__main__":
    bits, p_ok, q_ok = verify_group()
    print("bit length      :", bits)
    print("p probably prime:", p_ok)
    print("(p-1)/2 prime   :", q_ok)