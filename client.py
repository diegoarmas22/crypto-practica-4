import time
from cryptography.exceptions import InvalidTag
from p4_kdc import dec, enc, pack, salt_for, string2key, unpack
from p4_kdc import SERVICE, build_realm


def as_exchange(kdc, principal: str, password: str) -> tuple[bytes, bytes]:
    """Pre-authenticate. Returns (tgt, session_key)."""
    # Derive client long-term key locally without touching kdc.keys
    client_key = string2key(password, salt_for(principal))
    ts = time.time()
    preauth = enc(client_key, pack({"t": ts}))

    try:
        tgt, enc_part = kdc.as_req(principal, preauth)
        # Decrypt enc_part with client_key
        as_rep = unpack(dec(client_key, enc_part))
    except InvalidTag as exc:
        raise PermissionError("Authentication failed: invalid password") from exc

    session_key = bytes.fromhex(as_rep["skey"])
    return tgt, session_key


def make_authenticator(key: bytes, cname: str, t: float | None = None) -> tuple[bytes, float]:
    """enc(key, pack({'cname': cname, 't': t})), and the t it used."""
    used_t = time.time() if t is None else t
    auth_blob = enc(key, pack({"cname": cname, "t": used_t}))
    return auth_blob, used_t


def tgs_exchange(kdc, tgt: bytes, session_key: bytes, cname: str, service: str) -> tuple[bytes, bytes]:
    """Returns (service_ticket, service_session_key)."""
    authenticator, _ = make_authenticator(session_key, cname)
    service_ticket, enc_part = kdc.tgs_req(tgt, authenticator, service)
    # Decrypt enc_part with the TGT session_key to recover the service session key
    tgs_rep = unpack(dec(session_key, enc_part))
    service_session_key = bytes.fromhex(tgs_rep["skey"])
    return service_ticket, service_session_key


def verify_ap_rep(service_session_key: bytes, ap_rep: bytes, t_sent: float) -> bool:
    """Mutual authentication: True only if the service proved it holds the key."""
    try:
        rep_data = unpack(dec(service_session_key, ap_rep))
    except (InvalidTag, ValueError, KeyError, TypeError):
        # AES-GCM authentication tag failure proves the sender lacks service_session_key
        return False

    echoed_t = rep_data.get("t")
    return isinstance(echoed_t, (int, float)) and echoed_t == t_sent


#CHeck C1
kdc = build_realm()

# Alice logs in with her valid password 
tgt, tgt_session_key = as_exchange(kdc, "alice", "Primavera-2026!")

# Alice requests a service ticket for the intranet service
service_ticket, service_session_key = tgs_exchange(
    kdc, tgt, tgt_session_key, "alice", SERVICE
)

# Build an authenticator for the service
authenticator, t_sent = make_authenticator(service_session_key, "alice")
print("Alice login and TGS exchange succeeded! Authenticator timestamp:", t_sent)

# Wrong password fails authentication
try:
    as_exchange(kdc, "alice", "WrongPassword!")
    print("ERROR: Wrong password unexpectedly succeeded")
except (PermissionError, InvalidTag) as exc:
    print("Wrong password failed as expected:", type(exc).__name__)

#Alice login and TGS exchange succeeded! Authenticator timestamp: 1796378259.694401
#Wrong password failed as expected: PermissionError