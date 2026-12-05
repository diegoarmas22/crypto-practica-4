import secrets
import time
from cryptography.exceptions import InvalidTag
from client import as_exchange, make_authenticator, tgs_exchange, verify_ap_rep
from p4_kdc import (
    SERVICE,
    SERVICE_PASSWORD,
    SKEW,
    build_realm,
    dec,
    enc,
    pack,
    salt_for,
    string2key,
    unpack,
)


class Service:
    """Offline Kerberos-style service verifying tickets and authenticators."""

    def __init__(self, name: str, password: str):
        self.name = name
        self.key = string2key(password, salt_for(name))
        # Track accepted authenticators and their timestamps to block replays
        self._replay_cache: dict[tuple[str, float, bytes], float] = {}

    def _prune_cache(self, ref_time: float) -> None:
        # Remove authenticators that are too old to ever pass the skew check
        cutoff = ref_time - SKEW
        expired = [key for key, ts in self._replay_cache.items() if ts < cutoff]
        for key in expired:
            del self._replay_cache[key]

    def cache_size(self) -> int:
        # Return how many entries are currently stored in the replay cache
        return len(self._replay_cache)

    def accept(
        self, ticket: bytes, authenticator: bytes, now: float | None = None
    ) -> tuple[str, bytes]:
        ref_time = time.time() if now is None else now
        self._prune_cache(ref_time)

        try:
            # Decrypt service ticket with the service's own long-term key
            ticket_data = unpack(dec(self.key, ticket))
            ticket_cname = ticket_data["cname"]
            session_key = bytes.fromhex(ticket_data["skey"])

            # Decrypt authenticator with the session key from the ticket
            auth_data = unpack(dec(session_key, authenticator))
            auth_cname = auth_data["cname"]
            auth_t = auth_data["t"]
        except (InvalidTag, KeyError, ValueError, TypeError) as exc:
            raise PermissionError("Invalid ticket or authenticator") from exc

        if not isinstance(auth_t, (int, float)):
            raise PermissionError("Invalid authenticator timestamp")

        # Reject if client name in authenticator differs from ticket
        if auth_cname != ticket_cname:
            raise PermissionError("Authenticator client name mismatch")

        # Reject if timestamp skew exceeds SKEW in either direction
        if abs(auth_t - ref_time) > SKEW:
            raise PermissionError("Authenticator timestamp outside allowed skew")

        # Reject exact replay of an authenticator already accepted within the window
        cache_key = (ticket_cname, float(auth_t), authenticator)
        if cache_key in self._replay_cache:
            raise PermissionError("Replay detected: duplicate authenticator")

        self._replay_cache[cache_key] = float(auth_t)

        # Return client name and AP-REP echoing the authenticator's timestamp
        ap_rep = enc(session_key, pack({"t": auth_t}))
        return ticket_cname, ap_rep


# check C2
kdc = build_realm()
svc = Service(SERVICE, SERVICE_PASSWORD)

tgt, tgt_skey = as_exchange(kdc, "alice", "Primavera-2026!")
ticket, svc_skey = tgs_exchange(kdc, tgt, tgt_skey, "alice", SERVICE)

# Alice's ticket + fresh authenticator -> accepted as 'alice' and verify_ap_rep is True
auth_ok, t_ok = make_authenticator(svc_skey, "alice")
cname, ap_rep = svc.accept(ticket, auth_ok)
assert cname == "alice"
assert verify_ap_rep(svc_skey, ap_rep, t_ok) is True

# Alice's ticket + authenticator naming 'bob' -> rejected
auth_wrong_name, _ = make_authenticator(svc_skey, "bob")
try:
    svc.accept(ticket, auth_wrong_name)
    assert False, "Expected PermissionError for mismatched cname"
except PermissionError:
    pass

# Authenticator dated 301s in the future -> rejected (> SKEW of 300s)
now_ref = time.time()
auth_301, _ = make_authenticator(svc_skey, "alice", t=now_ref + 301)
try:
    svc.accept(ticket, auth_301, now=now_ref)
    assert False, "Expected PermissionError for 301s skew"
except PermissionError:
    pass

# Authenticator dated 120s in the future -> accepted (<= SKEW of 300s)
auth_120, t_120 = make_authenticator(svc_skey, "alice", t=now_ref + 120)
cname_120, ap_rep_120 = svc.accept(ticket, auth_120, now=now_ref)
assert cname_120 == "alice"
assert verify_ap_rep(svc_skey, ap_rep_120, t_120) is True

# Authenticator made with a random key instead of session key -> rejected
random_key = secrets.token_bytes(16)
bad_auth = enc(random_key, pack({"cname": "alice", "t": now_ref}))
try:
    svc.accept(ticket, bad_auth, now=now_ref)
    assert False, "Expected PermissionError for random key"
except PermissionError:
    pass

print("All C2 service test cases passed!")

#Alice login and TGS exchange succeeded! Authenticator timestamp: 1796379268.873644
#Wrong password failed as expected: PermissionError
#All C2 service test cases passed!

# check C3
svc_c3 = Service(SERVICE, SERVICE_PASSWORD)
replay_base = time.time()

# Same pair sent twice: first accepted, second rejected
rep_auth_1, rep_t_1 = make_authenticator(svc_skey, "alice", t=replay_base)
rep_cname_1, rep_ap_1 = svc_c3.accept(ticket, rep_auth_1, now=replay_base)
assert rep_cname_1 == "alice" and verify_ap_rep(svc_skey, rep_ap_1, rep_t_1) is True

try:
    svc_c3.accept(ticket, rep_auth_1, now=replay_base)
    assert False, "Expected PermissionError on replayed authenticator"
except PermissionError:
    pass

# Fresh authenticator on the same ticket: accepted
rep_auth_2, rep_t_2 = make_authenticator(svc_skey, "alice", t=replay_base + 1.0)
rep_cname_2, rep_ap_2 = svc_c3.accept(ticket, rep_auth_2, now=replay_base + 1.0)
assert rep_cname_2 == "alice" and verify_ap_rep(svc_skey, rep_ap_2, rep_t_2) is True

# Simulate one authentication per second for 20 minutes (1200s) using `now`
sim_svc = Service(SERVICE, SERVICE_PASSWORD)
sim_start = 1_700_000_000.0
for sec in range(1200):
    sim_now = sim_start + sec
    sim_auth, _ = make_authenticator(svc_skey, "alice", t=sim_now)
    sim_svc.accept(ticket, sim_auth, now=sim_now)

print(f"C3 replay cache entries after 20 minutes (1/s): {sim_svc.cache_size()}")

#C3 replay cache entries after 20 minutes (1/s): 301