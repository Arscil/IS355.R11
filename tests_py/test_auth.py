"""Kiểm thử đăng nhập (xác thực) và phân quyền theo role on-chain."""

import json

import pytest

from dapp.auth import (
    AuthError,
    LoginThrottle,
    UserStore,
    hash_password,
    login,
    onchain_roles,
    session_expired,
    verify_password,
)

PW = "Mat-khau-thu-1"


@pytest.fixture
def store(tmp_path):
    s = UserStore(tmp_path / "users.json")
    s.set_user("Exporter", PW, "exporter", "Dalat Coffee")
    s.set_user("khach", PW + "x", "admin")
    return s


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class FakeChain:
    """Giả lập contract: bảng (role, địa chỉ) đang được cấp."""

    def __init__(self, grants):
        self.grants = set(grants)

    def has_role(self, role, address):
        return (role, address) in self.grants


# --------------------------------------------------------------------------- mật khẩu
def test_password_is_not_stored_in_plaintext(store):
    raw = store.path.read_text(encoding="utf-8")
    assert PW not in raw
    rec = json.loads(raw)["users"]["exporter"]
    assert set(rec) >= {"salt", "hash", "iterations", "wallet"}


def test_same_password_gives_different_hashes():
    assert hash_password(PW)["hash"] != hash_password(PW)["hash"]  # salt ngẫu nhiên


def test_verify_password():
    rec = hash_password(PW)
    assert verify_password(PW, rec)
    assert not verify_password(PW + "!", rec)
    assert not verify_password(PW, {"salt": "zz", "hash": "zz"})  # bản ghi hỏng


def test_short_password_rejected(tmp_path):
    with pytest.raises(ValueError):
        UserStore(tmp_path / "u.json").set_user("a", "1234567", "importer")


# --------------------------------------------------------------------------- xác thực
def test_login_success_maps_account_to_wallet(store):
    user = store.authenticate("  EXPORTER ", PW)  # không phân biệt hoa thường, bỏ khoảng trắng
    assert (user.username, user.wallet, user.display_name) == ("exporter", "exporter", "Dalat Coffee")


@pytest.mark.parametrize("username,password", [("exporter", "sai-mat-khau"), ("khong-co", PW), ("", "")])
def test_login_failure_has_one_generic_message(store, username, password):
    with pytest.raises(AuthError) as exc:
        store.authenticate(username, password)
    assert str(exc.value) == "Sai tên đăng nhập hoặc mật khẩu"  # không lộ tên nào tồn tại


def test_password_of_another_account_does_not_work(store):
    with pytest.raises(AuthError):
        store.authenticate("khach", PW)


# --------------------------------------------------------------------------- chống dò mật khẩu
def test_lock_after_repeated_failures_then_unlock(store):
    clock = Clock()
    throttle = LoginThrottle(clock=clock, max_failed=3, lock_seconds=60)
    for _ in range(3):
        with pytest.raises(AuthError):
            login(store, throttle, "exporter", "sai")
    with pytest.raises(AuthError, match="tạm khóa"):
        login(store, throttle, "exporter", PW)  # đúng mật khẩu vẫn bị chặn khi đang khóa
    clock.t += 61
    assert login(store, throttle, "exporter", PW).username == "exporter"


def test_success_resets_failure_counter(store):
    throttle = LoginThrottle(clock=Clock(), max_failed=3)
    for _ in range(2):
        with pytest.raises(AuthError):
            login(store, throttle, "exporter", "sai")
    login(store, throttle, "exporter", PW)
    for _ in range(2):
        with pytest.raises(AuthError):
            login(store, throttle, "exporter", "sai")
    assert throttle.locked_for("exporter") == 0


def test_lock_is_per_account(store):
    throttle = LoginThrottle(clock=Clock(), max_failed=1)
    with pytest.raises(AuthError):
        login(store, throttle, "exporter", "sai")
    assert throttle.locked_for("exporter") > 0
    assert login(store, throttle, "khach", PW + "x").wallet == "admin"


# --------------------------------------------------------------------------- phân quyền từ contract
def test_roles_come_from_contract_not_from_account_file():
    chain = FakeChain({("exporter", "0xE"), ("importer", "0xE"), ("issuing_bank", "0xB")})
    assert onchain_roles(chain, "0xE") == ["importer", "exporter"]
    assert onchain_roles(chain, "0xB") == ["issuing_bank"]
    assert onchain_roles(chain, "0xOutsider") == []


def test_revoked_role_disappears_immediately():
    chain = FakeChain({("exporter", "0xE")})
    assert onchain_roles(chain, "0xE") == ["exporter"]
    chain.grants.clear()  # admin revokeRole trên contract
    assert onchain_roles(chain, "0xE") == []


def test_session_expiry():
    assert not session_expired(last_seen=1000, now=1000 + 60, ttl=1800)
    assert session_expired(last_seen=1000, now=1000 + 1801, ttl=1800)
