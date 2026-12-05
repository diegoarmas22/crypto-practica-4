import secrets
import pytest
from basics import modinv
from rsa import decrypt, encrypt, forge_product, generate_keypair, is_probable_prime, sign, verify

# Classic Carmichael numbers
CARMICHAEL_NUMBERS = [561, 1105, 1729, 2465, 2821, 6601]


def _primes_below(limit: int) -> list[int]:
    """Generate all prime numbers strictly below `limit` via sieve."""
    if limit <= 2:
        return []
    sieve = [True] * limit
    sieve[0] = sieve[1] = False
    for num in range(2, int(limit**0.5) + 1):
        if sieve[num]:
            sieve[num * num : limit : num] = [False] * len(range(num * num, limit, num))
    return [i for i, flag in enumerate(sieve) if flag]


def test_a2_toy_check_values():
    """Verify published toy RSA check values for p=61, q=53, e=17, m=65."""
    p, q, e = 61, 53, 17
    n = p * q
    phi = (p - 1) * (q - 1)
    d = modinv(e, phi)

    assert (n, phi) == (3233, 3120)
    assert d == 2753
    assert encrypt((3233, 17), 65) == 2790
    assert decrypt((3233, 2753), 2790) == 65


def test_is_probable_prime_primes_and_carmichael():
    """Check is_probable_prime on all primes < 10000 and Carmichael composites."""
    primes = _primes_below(10_000)
    prime_set = set(primes)

    for pr in primes:
        assert is_probable_prime(pr) is True, f"Expected prime {pr} to pass"

    for c_num in CARMICHAEL_NUMBERS:
        assert is_probable_prime(c_num) is False, f"Expected Carmichael {c_num} to be composite"

    # Spot-check a few non-Carmichael composites below 10000
    for comp in [4, 9, 15, 21, 91, 341, 9991]:
        if comp not in prime_set:
            assert is_probable_prime(comp) is False


def test_encrypt_rejects_message_ge_modulus():
    """Ensure encrypt rejects plaintexts m >= n."""
    pub_toy = (3233, 17)
    with pytest.raises(ValueError):
        encrypt(pub_toy, 3233)
    with pytest.raises(ValueError):
        encrypt(pub_toy, 4000)


def test_a2_2048_bit_round_trip():
    """Round-trip encrypt/decrypt and sign/verify over 50 random messages with a 2048-bit key."""
    pub, priv = generate_keypair(bits=2048)
    n, _ = pub
    assert n.bit_length() == 2048

    for _ in range(50):
        msg = secrets.randbelow(n)
        ct = encrypt(pub, msg)
        assert decrypt(priv, ct) == msg

        sig = sign(priv, msg)
        assert verify(pub, msg, sig) is True


def test_a3_forge_product():
    """Verify multiplicative signature forgery on toy key (m1=2, s1=1027, m2=3, s2=1857)."""
    pub_toy = (3233, 17)
    forged_m, forged_s = forge_product(pub_toy, 2, 1027, 3, 1857)
    assert (forged_m, forged_s) == (6, 2902)
    assert verify(pub_toy, forged_m, forged_s) is True
