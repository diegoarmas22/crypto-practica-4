#A1:  Primality and key generation
import math
import time
import secrets
from basics import egcd, modinv

_SMALL_PRIMES = (
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47,
    53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113,
)

def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin, after trial division by small primes.""" 
    if n < 2:
        return False
    for sp in _SMALL_PRIMES:
        if n == sp:
            return True
        if n % sp == 0:
            return False
    if n <= 3:
        return True
    if n % 2 == 0:
        return False

    #n - 1 = 2^r * d where d is odd
    r = 0
    d = n - 1
    while d % 2 == 0:
        d //= 2
        r += 1

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2  # random integer in [2, n - 2]
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
         continue

        composite = True
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                composite = False
                break

        if composite:
            return False

    return True


def random_prime(bits: int) -> int:
    """A random prime of exactly `bits` bits."""
    if bits < 2:
        raise ValueError("bits must be >= 2")
    if bits == 2:
        return secrets.choice([2, 3])

    while True:
        # Set top bit for exact bit width and lowest bit to force an odd number
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate


def generate_keypair(bits: int = 2048, e: int = 65537) -> tuple[tuple, tuple]:
    """Returns ((n, e), (n, d)). d comes from YOUR modinv."""
    if bits < 16:
        raise ValueError("bits must be >= 16")

    half = bits // 2
    other_half = bits - half

    while True:
        p = random_prime(half)
        q = random_prime(other_half)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)
        g, _, _ = egcd(e, phi)
        if g != 1:
            continue
        d = modinv(e, phi)
        return ((n, e), (n, d))

#check A1
checks = [
    (561, False),
    (2**67 - 1, False),
    (2**89 - 1, True),
    (2**127 - 1, True),
]
for n, expected in checks:
    got = is_probable_prime(n)
    print(f"is_probable_prime({n}) -> {got} (expected {expected})")

# Timing for 5 runs each
for bits in (1024, 2048):
    times = []
    for _ in range(5):
        t0 = time.perf_counter()
        generate_keypair(bits=bits)
        times.append(time.perf_counter() - t0)
    print(f"{bits}-bit avg over 5 runs: {sum(times) / len(times):.4f}s")

#Expected answers are met
#1024-bit avg over 5 runs: 0.2113s
#2048-bit avg over 5 runs: 1.0898s
    
#A2: Encrypt and decrypt

def encrypt(pub: tuple[int, int], m: int) -> int:
    """Encrypt integer message m with public key (n, e)."""
    n, e = pub
    # Enforce RSA domain bounds for message integer m
    if not (0 <= m < n):
        raise ValueError("message m must satisfy 0 <= m < n")
    return pow(m, e, n)


def decrypt(priv: tuple[int, int], c: int) -> int:
    """Decrypt integer ciphertext c with private key (n, d)."""
    n, d = priv
    # EnforceRSA domain bounds for ciphertext integer c
    if not (0 <= c < n):
        raise ValueError("ciphertext c must satisfy 0 <= c < n")
    return pow(c, d, n)


def sign(priv: tuple[int, int], m: int) -> int:
    """Sign integer message m with private key (n, d)."""
    n, d = priv
    # Enforce RSA domain bounds for message integer m
    if not (0 <= m < n):
        raise ValueError("message m must satisfy 0 <= m < n")
    return pow(m, d, n)


def verify(pub: tuple[int, int], m: int, s: int) -> bool:
    """Verify RSA signature s on integer message m under public key (n, e)."""
    n, e = pub
    if not (0 <= m < n) or not (0 <= s < n):
        return False
    return pow(s, e, n) == (m % n)

#A2 check

# Claasic toy key parameters (p = 61, q = 53)
p, q, e = 61, 53, 17
n = p * q
phi = (p - 1) * (q - 1)
d = modinv(e, phi)

assert (n, phi) == (3233, 3120)
assert d == 2753

pub_toy = (n, e)
priv_toy = (n, d)

c_toy = encrypt(pub_toy, 65)
m_toy = decrypt(priv_toy, 2790)

assert c_toy == 2790
assert m_toy == 65
print("Toy key checks passed:", (n, phi), d, c_toy, m_toy)

# Fresh 2048-bit keypair round-trip across 50 random messages
pub_2048, priv_2048 = generate_keypair(bits=2048)
n_2048, _ = pub_2048

for i in range(50):
    msg = secrets.randbelow(n_2048)
    ct = encrypt(pub_2048, msg)
    pt = decrypt(priv_2048, ct)
    assert pt == msg, f"Mismatch on iteration {i}"

    sig = sign(priv_2048, msg)
    assert verify(pub_2048, msg, sig) is True, f"Signature failed on iteration {i}"

print("Rndom messages passed!")

#Toy key checks passed: (3233, 3120) 2753 2790 65 -----> Random messages passed!

#A3: Textbook RSA is malleable 

def forge_product(
    pub: tuple[int, int], m1: int, s1: int, m2: int, s2: int
) -> tuple[int, int]:
    """Given valid signatures s1 on m1 and s2 on m2, return (m, s): a valid
    signature on a message that was never signed. No private key.""" 
    n, _ = pub
    #SA signature is multiplicative mod n: (m1^d * m2^d) = (m1 * m2)^d mod n
    m = (m1 * m2) % n
    s = (s1 * s2) % n
    return (m, s)

#check A3
pub_toy = (3233, 17)
m_forged, s_forged = forge_product(pub_toy, 2, 1027, 3, 1857)

assert (m_forged, s_forged) == (6, 2902)
assert verify(pub_toy, m_forged, s_forged) is True
print("A3 forgery passed:", (m_forged, s_forged))

#A3 forgery passed: (6, 2902)


