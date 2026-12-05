import hashlib
from basics import xor_bytes
from dh import dh_keypair, dh_shared, safe_prime
from rsa import sign, verify, generate_keypair


def _kdf(secret: int) -> bytes:
    """Derive a 32-byte symmetric key from a Diffie-Hellman shared secret."""
    # Convert integer secret to big-endian bytes before SHA-256
    length = max(1, (secret.bit_length() + 7) // 8)
    return hashlib.sha256(secret.to_bytes(length, "big")).digest()


def _hash_mod_n(value: int, n: int) -> int:
    """Compute SHA-256 of integer value reduced modulo n."""
    length = max(1, (value.bit_length() + 7) // 8)
    digest = hashlib.sha256(value.to_bytes(length, "big")).digest()
    return int.from_bytes(digest, "big") % n


class Party:
    """Base participant in a Diffie-Hellman exchange."""
    
    def __init__(self, name: str, p: int, g: int):
        self.name = name
        self.p = p
        self.g = g
        self.priv, self.pub = dh_keypair(p, g)
        self.shared_secret: int | None = None
        self.key: bytes | None = None

    def set_peer_public(self, peer_pub: int) -> None:
        """Compute shared secret and derive symmetric key from peer public value."""
        self.shared_secret = dh_shared(self.p, peer_pub, self.priv)
        self.key = _kdf(self.shared_secret)


class Alice(Party):
    """Initiates DH exchange and sends an XOR-encrypted message."""

    def __init__(self, p: int, g: int, bob_rsa_pub: tuple[int, int] | None = None):
        super().__init__("Alice", p, g)
        self.bob_rsa_pub = bob_rsa_pub

    def encrypt_message(self, msg: bytes) -> bytes:
        """Encrypt a message (<= 32 bytes) using XOR with Alice's derived key."""
        if len(msg) > 32:
            raise ValueError("message must be at most 32 bytes")
        if self.key is None:
            raise RuntimeError("key not established")
        return xor_bytes(msg, self.key[: len(msg)])

    def verify_bob_dh(self, b_pub: int, sig: int) -> bool:
        """Verify Bob's signed DH public value using Bob's known RSA public key."""
        if self.bob_rsa_pub is None:
            raise RuntimeError("Bob's RSA public key not configured")
        n, _ = self.bob_rsa_pub
        h_val = _hash_mod_n(b_pub, n)
        return verify(self.bob_rsa_pub, h_val, sig)


class Bob(Party):
    """Responds in DH exchange, decrypts messages, and optionally signs DH public key."""

    def __init__(
        self,
        p: int,
        g: int,
        rsa_keypair: tuple[tuple[int, int], tuple[int, int]] | None = None,
    ):
        super().__init__("Bob", p, g)
        self.rsa_pub = rsa_keypair[0] if rsa_keypair else None
        self.rsa_priv = rsa_keypair[1] if rsa_keypair else None

    def signed_public(self) -> tuple[int, int]:
        """Return (B, sign(priv_bob, H(B))) where H is SHA-256 mod n."""
        if self.rsa_pub is None or self.rsa_priv is None:
            raise RuntimeError("Bob's RSA keypair not configured")
        n, _ = self.rsa_pub
        h_val = _hash_mod_n(self.pub, n)
        sig = sign(self.rsa_priv, h_val)
        return self.pub, sig

    def decrypt_message(self, ct: bytes) -> bytes:
        """Decrypt ciphertext using XOR with Bob's derived key."""
        if self.key is None:
            raise RuntimeError("key not established")
        return xor_bytes(ct, self.key[: len(ct)])

class Mallory:
    """Active Man-in-the-Middle attacker intercepting DH values and messages."""

    def __init__(self, p: int, g: int):
        self.p = p
        self.g = g
        # Separate DH keypairs for talking to Alice and to Bob
        self.priv_alice, self.pub_alice = dh_keypair(p, g)
        self.priv_bob, self.pub_bob = dh_keypair(p, g)
        self.key_alice: bytes | None = None
        self.key_bob: bytes | None = None

    def intercept_alice_pub(self, a_pub: int) -> int:
        """Store Alice's public value, derive K_AM, and send Mallory's public value to Bob."""
        self.key_alice = _kdf(dh_shared(self.p, a_pub, self.priv_alice))
        return self.pub_bob

    def intercept_bob_pub(self, b_pub: int) -> int:
        """Store Bob's public value, derive K_BM, and send Mallory's public value to Alice."""
        self.key_bob = _kdf(dh_shared(self.p, b_pub, self.priv_bob))
        return self.pub_alice

    def relay_alice_to_bob(self, ct_from_alice: bytes) -> tuple[bytes, bytes]:
        """Decrypt Alice's ciphertext, read plaintext, and re-encrypt it under K_BM for Bob."""
        if self.key_alice is None or self.key_bob is None:
            raise RuntimeError("Mallory keys not established")
        plaintext = xor_bytes(ct_from_alice, self.key_alice[: len(ct_from_alice)])
        ct_for_bob = xor_bytes(plaintext, self.key_bob[: len(plaintext)])
        return plaintext, ct_for_bob
    
#check B2
if __name__ == "__main__":
    p = safe_prime(256)
    g = 2

    # Unauthenticated MitM exchange and transcript
    alice = Alice(p, g)
    bob = Bob(p, g)
    mallory = Mallory(p, g)

    fake_a_for_bob = mallory.intercept_alice_pub(alice.pub)
    fake_b_for_alice = mallory.intercept_bob_pub(bob.pub)

    alice.set_peer_public(fake_b_for_alice)
    bob.set_peer_public(fake_a_for_bob)

    secret_msg = b"Meeting starts at 10:00!"
    ct_from_alice = alice.encrypt_message(secret_msg)
    stolen_pt, ct_for_bob = mallory.relay_alice_to_bob(ct_from_alice)
    bob_received = bob.decrypt_message(ct_for_bob)

    print(f"Alice sent pub: {alice.pub} -> Bob received Mallory's pub: {fake_a_for_bob}")
    print(f"Bob sent pub:   {bob.pub} -> Alice received Mallory's pub: {fake_b_for_alice}")
    print(f"Alice ciphertext: {ct_from_alice.hex()}")
    print(f"Mallory read:     {stolen_pt!r}")
    print(f"Mallory relayed:  {ct_for_bob.hex()}")
    print(f"Bob decrypted:    {bob_received!r}\n")

    # Authenticated DH exchange with Bob's RSA signature
    bob_rsa_pub, bob_rsa_priv = generate_keypair(bits=1024)
    alice_auth = Alice(p, g, bob_rsa_pub=bob_rsa_pub)
    bob_auth = Bob(p, g, rsa_keypair=(bob_rsa_pub, bob_rsa_priv))
    mallory_auth = Mallory(p, g)

    bob_pub_signed, bob_sig = bob_auth.signed_public()

    # Mallory substitutes Bob's DH public value with her own while keeping Bob's signature
    substituted_b = mallory_auth.intercept_bob_pub(bob_pub_signed)

    if not alice_auth.verify_bob_dh(substituted_b, bob_sig):
        print(
            f"Substitution detected! Mallory replaced B={bob_pub_signed} with "
            f"M={substituted_b}, failing RSA signature verification."
        )
    else:
        alice_auth.set_peer_public(substituted_b)
        print("ERROR: Substitution was not detected!")

#1) Alice sent pub: 43540257118883941606713864525646449855430520945326991529276521838425487300775 
#2) Bob received Mallory's pub: 32824702767878036752780241787429276717568597810746741524255540533863972343663
#3) Bob sent pub:   35088645671643475653496004731725428334922088573553129458663978740254660744454 
#4) Alice received Mallory's pub: 67452190501863903586119665525059647688865198962776151846136460900885937897490

# Alice ciphertext: 45602fa000ba944d5323ab41c3319eb1f0fcfb5641ebea64
        
#5) Mallory read: "Meeting starts at 10:00!"
#6) Mallory relayed:  d4ac515276ea32e2131954a6eeb4fd9a4aa1b9250937be66
#7) Bob decrypted: "Meeting starts at 10:00!""

#Substitution detected! Mallory replaced B=67525754778798897443871971596221390490536299056307654426043602831047335437855 with M=9973156375233332226114499146490885878672566772847387668395798275004481490414, failing RSA signature verification.