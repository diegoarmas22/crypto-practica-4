import secrets
import time
import pytest
from cryptography.exceptions import InvalidTag
from client import as_exchange, make_authenticator, tgs_exchange, verify_ap_rep
from p4_kdc import SERVICE, SERVICE_PASSWORD, SKEW, build_realm, enc, pack
from service import Service


def test_c1_alice_login_success_and_wrong_password_failure():
    """Verify valid password succeeds and wrong password fails."""
    kdc = build_realm()
    tgt, tgt_skey = as_exchange(kdc, "alice", "Primavera-2026!")
    ticket, svc_skey = tgs_exchange(kdc, tgt, tgt_skey, "alice", SERVICE)
    assert tgt and tgt_skey and ticket and svc_skey

    with pytest.raises((PermissionError, InvalidTag)):
        as_exchange(kdc, "alice", "WrongPassword-2026")


def test_c2_service_acceptance_table():
    """Test every scenario listed in the C2 Service.accept table."""
    kdc = build_realm()
    svc = Service(SERVICE, SERVICE_PASSWORD)

    tgt, tgt_skey = as_exchange(kdc, "alice", "Primavera-2026!")
    ticket, svc_skey = tgs_exchange(kdc, tgt, tgt_skey, "alice", SERVICE)

    # Row 1: Alice's ticket and fresh authenticator -> accepted as 'alice', verify_ap_rep True
    auth_ok, t_ok = make_authenticator(svc_skey, "alice")
    cname, ap_rep = svc.accept(ticket, auth_ok)
    assert cname == "alice"
    assert verify_ap_rep(svc_skey, ap_rep, t_ok) is True

    # Row 2: Alice's ticket, authenticator naming 'bob' -> rejected
    auth_bob, _ = make_authenticator(svc_skey, "bob")
    with pytest.raises(PermissionError):
        svc.accept(ticket, auth_bob)

    now_ref = time.time()

    # Row 3: Authenticator dated 301s in the future -> rejected (> SKEW of 300s)
    auth_301, _ = make_authenticator(svc_skey, "alice", t=now_ref + 301)
    with pytest.raises(PermissionError):
        svc.accept(ticket, auth_301, now=now_ref)

    # Row 4: Authenticator dated 120s in the future -> accepted (<= SKEW of 300s)
    auth_120, t_120 = make_authenticator(svc_skey, "alice", t=now_ref + 120)
    cname_120, ap_rep_120 = svc.accept(ticket, auth_120, now=now_ref)
    assert cname_120 == "alice"
    assert verify_ap_rep(svc_skey, ap_rep_120, t_120) is True

    # Row 5: Authenticator made with a random key instead of session key -> rejected
    random_key = secrets.token_bytes(16)
    bad_key_auth = enc(random_key, pack({"cname": "alice", "t": now_ref}))
    with pytest.raises(PermissionError):
        svc.accept(ticket, bad_key_auth, now=now_ref)


def test_c3_replay_cache_and_expiration():
    """Verify replay rejection, fresh authenticator acceptance, and cache pruning."""
    kdc = build_realm()
    svc = Service(SERVICE, SERVICE_PASSWORD)

    tgt, tgt_skey = as_exchange(kdc, "alice", "Primavera-2026!")
    ticket, svc_skey = tgs_exchange(kdc, tgt, tgt_skey, "alice", SERVICE)

    t0 = 1_700_000_000.0
    auth1, t1 = make_authenticator(svc_skey, "alice", t=t0)

    # First acceptance succeeds; exact replay is rejected
    cname1, rep1 = svc.accept(ticket, auth1, now=t0)
    assert cname1 == "alice"
    assert verify_ap_rep(svc_skey, rep1, t1) is True

    with pytest.raises(PermissionError):
        svc.accept(ticket, auth1, now=t0)

    # Fresh authenticator on the same ticket is accepted
    auth2, t2 = make_authenticator(svc_skey, "alice", t=t0 + 1.0)
    cname2, rep2 = svc.accept(ticket, auth2, now=t0 + 1.0)
    assert cname2 == "alice"
    assert verify_ap_rep(svc_skey, rep2, t2) is True

    # Advance clock past SKEW so old cache entries are pruned
    t_later = t0 + SKEW + 10
    auth3, _ = make_authenticator(svc_skey, "alice", t=t_later)
    svc.accept(ticket, auth3, now=t_later)
    assert svc.cache_size() == 1

