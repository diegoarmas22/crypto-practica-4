import secrets
from rsa import is_probable_prime
import time


def safe_prime(bits: int) -> int:
    """p = 2q + 1 with p and q both prime. Use your own is_probable_prime. """
    if bits < 3:
        raise ValueError("bits must be >= 3")

    # safe prime  q has (bits - 1) bits so p = 2q + 1 
    q_bits = bits - 1
    while True:
        q = secrets.randbits(q_bits) | (1 << (q_bits - 1)) | 1
        if not is_probable_prime(q):
            continue
        p = 2 * q + 1
        if p.bit_length() == bits and is_probable_prime(p):
            return p


def dh_keypair(p: int, g: int) -> tuple[int, int]:  # (private, public)
    """Generate a Diffie-Hellman keypair modulo p with base g. """
    if p <= 3:
        raise ValueError("p must be > 3")
    # Pick private exponent in [2, p - 2] 
    private = secrets.randbelow(p - 3) + 2
    public = pow(g, private, p)
    return (private, public)


def dh_shared(p: int, other_public: int, mine_private: int) -> int:
    """Compute shared secret (other_public ** mine_private) mod p. """
    if not (2 <= other_public <= p - 2):
        raise ValueError("other_public must be in [2, p - 2]")
    return pow(other_public, mine_private, p)

# Check B1
assert dh_shared(23, 19, 6) == 2
assert dh_shared(23, 8, 15) == 2

# 256-bit safe prime with g = 2
t0 = time.perf_counter()
p256 = safe_prime(256)
elapsed = time.perf_counter() - t0

a_priv, a_pub = dh_keypair(p256, 2)
b_priv, b_pub = dh_keypair(p256, 2)
s_alice = dh_shared(p256, b_pub, a_priv)
s_bob = dh_shared(p256, a_pub, b_priv)

assert s_alice == s_bob
print(f"256-bit safe prime generated in {elapsed:.4f}s. THe shared secret match: {s_alice == s_bob}")

#256-bit safe prime generated in 4.3818s. The shared secret match: True

