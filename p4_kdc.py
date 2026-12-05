"""KDC de juguete para la parte C de la Practica 4. Se da a los alumnos.

Contiene SOLO el KDC y las primitivas. El cliente y el servicio los escribes tu.
NO es Kerberos: AES-GCM en vez de los tipos de cifrado del RFC y JSON en vez de
ASN.1. El esqueleto del protocolo es fiel.

Requiere el paquete `cryptography` (pip install cryptography).

20357 Cryptography · Universidad CEU San Pablo
"""
import hashlib, json, secrets, time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

REALM = 'CEU.ES'
SKEW = 300                       # segundos de tolerancia, a cada lado
KRB_ITERS = 4096                 # RFC 3962


def string2key(password: str, salt: str, iters: int = KRB_ITERS) -> bytes:
    return hashlib.pbkdf2_hmac('sha1', password.encode(), salt.encode(), iters, 16)


def salt_for(principal: str) -> str:
    return REALM + principal


def enc(key: bytes, data: bytes) -> bytes:
    n = secrets.token_bytes(12)
    return n + AESGCM(key).encrypt(n, data, b'')


def dec(key: bytes, blob: bytes) -> bytes:
    """Raises cryptography.exceptions.InvalidTag if the key is wrong."""
    return AESGCM(key).decrypt(blob[:12], blob[12:], b'')


def pack(d: dict) -> bytes:
    return json.dumps(d, sort_keys=True).encode()


def unpack(b: bytes) -> dict:
    return json.loads(b)


class KDC:
    def __init__(self):
        self.keys = {}
        self.krbtgt = secrets.token_bytes(16)

    def add(self, principal: str, password: str):
        self.keys[principal] = string2key(password, salt_for(principal))

    def as_req(self, principal: str, preauth: bytes):
        """AS exchange. `preauth` = enc(K_client, pack({'t': time.time()})).
        Returns (tgt, enc_part); enc_part = enc(K_client, pack({'skey': hex}))."""
        k = self.keys[principal]
        ts = unpack(dec(k, preauth))
        if abs(ts['t'] - time.time()) > SKEW:
            raise PermissionError('SKEW')
        session = secrets.token_bytes(16)
        tgt = enc(self.krbtgt, pack({'cname': principal, 'skey': session.hex()}))
        return tgt, enc(k, pack({'skey': session.hex()}))

    def tgs_req(self, tgt: bytes, authenticator: bytes, service: str):
        """TGS exchange. `authenticator` = enc(session key, pack({'cname', 't'})).
        Returns (ticket, enc_part); ticket = enc(K_service, pack({'cname', 'skey'})),
        enc_part = enc(session key, pack({'skey': hex})) with the SERVICE session key."""
        t = unpack(dec(self.krbtgt, tgt))
        skey = bytes.fromhex(t['skey'])
        a = unpack(dec(skey, authenticator))
        if a['cname'] != t['cname'] or abs(a['t'] - time.time()) > SKEW:
            raise PermissionError('BAD AUTHENTICATOR')
        svc = secrets.token_bytes(16)
        ticket = enc(self.keys[service], pack({'cname': t['cname'], 'skey': svc.hex()}))
        return ticket, enc(skey, pack({'skey': svc.hex()}))


SERVICE = 'HTTP/intranet.ceu.es'
SERVICE_PASSWORD = 'k3ytab-Intranet-2026'      # lo que el servicio tiene en su keytab


def build_realm() -> KDC:
    kdc = KDC()
    kdc.add('alice', 'Primavera-2026!')
    kdc.add('bob', 'Otono-2026?')
    kdc.add(SERVICE, SERVICE_PASSWORD)
    return kdc
