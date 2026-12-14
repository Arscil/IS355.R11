"""
Đăng nhập và phân quyền cho DApp.

Hai bước tách biệt:

1. XÁC THỰC (authentication) – ai đang dùng app?
   Tài khoản (tên đăng nhập + mật khẩu) lưu trong `users.json`. Mật khẩu KHÔNG lưu dạng rõ:
   chỉ lưu salt và giá trị PBKDF2-HMAC-SHA256. Mỗi tài khoản gắn với đúng một ví (khe khóa trong .env).

2. PHÂN QUYỀN (authorization) – tài khoản đó được làm gì?
   App KHÔNG tự gán vai trò. Sau khi đăng nhập, app hỏi contract `hasRole(role, địa chỉ ví)`:
   ví giữ role nào trên blockchain thì giao diện mở đúng chức năng của role đó.
   Admin thu hồi role trên contract thì lần tải trang kế tiếp tài khoản mất chức năng tương ứng.

Dòng lệnh:

    python -m dapp.auth init                 # tạo users.json từ users.seed.json
    python -m dapp.auth add <tên> <khe_ví>   # thêm / đổi mật khẩu một tài khoản (hỏi mật khẩu)
    python -m dapp.auth list                 # liệt kê tài khoản
"""

from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import secrets
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Mapping

ROOT = Path(__file__).resolve().parent.parent
USERS_FILE = ROOT / "users.json"
SEED_FILE = ROOT / "users.seed.json"

PBKDF2_ITERATIONS = 200_000
MIN_PASSWORD_LEN = 8
MAX_FAILED = 5            # số lần sai liên tiếp trước khi khóa tạm
LOCK_SECONDS = 60         # thời gian khóa tạm
SESSION_TTL = 30 * 60     # phiên hết hạn sau 30 phút không thao tác

BUSINESS_ROLES = ("importer", "issuing_bank", "exporter", "advising_bank")


class AuthError(Exception):
    """Đăng nhập thất bại (thông điệp an toàn để hiển thị cho người dùng)."""


@dataclass(frozen=True)
class User:
    username: str
    display_name: str
    wallet: str  # khe ví trong .env: admin | importer | issuing_bank | exporter | advising_bank


# --------------------------------------------------------------------------- mật khẩu
def hash_password(password: str, salt: bytes | None = None, iterations: int = PBKDF2_ITERATIONS) -> dict:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return {"salt": salt.hex(), "hash": digest.hex(), "iterations": iterations}


def verify_password(password: str, record: Mapping) -> bool:
    try:
        salt = bytes.fromhex(record["salt"])
        expected = bytes.fromhex(record["hash"])
        iterations = int(record.get("iterations", PBKDF2_ITERATIONS))
    except (KeyError, ValueError, TypeError):
        return False
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(digest, expected)


# Bản ghi giả để thời gian xử lý của "sai tên" và "sai mật khẩu" như nhau (không lộ tên nào tồn tại).
_DUMMY = hash_password("not-a-real-password", salt=b"\x00" * 16)


# --------------------------------------------------------------------------- kho tài khoản
class UserStore:
    def __init__(self, path: str | Path = USERS_FILE):
        self.path = Path(path)

    def exists(self) -> bool:
        return self.path.exists()

    def load(self) -> dict[str, dict]:
        if not self.path.exists():
            return {}
        return json.loads(self.path.read_text(encoding="utf-8")).get("users", {})

    def save(self, users: Mapping[str, Mapping]) -> None:
        self.path.write_text(
            json.dumps({"version": 1, "users": users}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )

    def set_user(self, username: str, password: str, wallet: str, display_name: str = "") -> None:
        username = normalize(username)
        if not username:
            raise ValueError("Tên đăng nhập trống")
        if len(password) < MIN_PASSWORD_LEN:
            raise ValueError(f"Mật khẩu phải có ít nhất {MIN_PASSWORD_LEN} ký tự")
        users = self.load()
        users[username] = {"display_name": display_name or username, "wallet": wallet, **hash_password(password)}
        self.save(users)

    def authenticate(self, username: str, password: str) -> User:
        record = self.load().get(normalize(username))
        ok = verify_password(password, record if record else _DUMMY)
        if not record or not ok:
            raise AuthError("Sai tên đăng nhập hoặc mật khẩu")
        return User(normalize(username), record.get("display_name", username), record["wallet"])


def normalize(username: str) -> str:
    return (username or "").strip().lower()


# --------------------------------------------------------------------------- chống dò mật khẩu
class LoginThrottle:
    """Đếm số lần sai liên tiếp theo tên đăng nhập; quá MAX_FAILED thì khóa LOCK_SECONDS giây."""

    def __init__(self, clock: Callable[[], float] = time.time, max_failed: int = MAX_FAILED,
                 lock_seconds: int = LOCK_SECONDS):
        self.clock = clock
        self.max_failed = max_failed
        self.lock_seconds = lock_seconds
        self._failed: dict[str, int] = {}
        self._locked_until: dict[str, float] = {}

    def locked_for(self, username: str) -> int:
        """Số giây còn bị khóa (0 = không khóa)."""
        return max(0, int(self._locked_until.get(normalize(username), 0) - self.clock() + 0.999))

    def fail(self, username: str) -> None:
        u = normalize(username)
        self._failed[u] = self._failed.get(u, 0) + 1
        if self._failed[u] >= self.max_failed:
            self._locked_until[u] = self.clock() + self.lock_seconds
            self._failed[u] = 0

    def success(self, username: str) -> None:
        u = normalize(username)
        self._failed.pop(u, None)
        self._locked_until.pop(u, None)


def login(store: UserStore, throttle: LoginThrottle, username: str, password: str) -> User:
    wait = throttle.locked_for(username)
    if wait:
        raise AuthError(f"Tài khoản tạm khóa do nhập sai nhiều lần. Thử lại sau {wait} giây.")
    try:
        user = store.authenticate(username, password)
    except AuthError:
        throttle.fail(username)
        raise
    throttle.success(username)
    return user


# --------------------------------------------------------------------------- phân quyền từ blockchain
def onchain_roles(chain, address: str, roles: Iterable[str] = BUSINESS_ROLES) -> list[str]:
    """Các role nghiệp vụ mà `address` ĐANG giữ trên contract (nguồn sự thật duy nhất cho quyền)."""
    return [r for r in roles if chain.has_role(r, address)]


def session_expired(last_seen: float, now: float, ttl: int = SESSION_TTL) -> bool:
    return now - last_seen > ttl


# --------------------------------------------------------------------------- dòng lệnh
def _cli(argv: list[str]) -> int:
    store = UserStore()
    cmd = argv[0] if argv else ""
    if cmd == "init":
        if not SEED_FILE.exists():
            print(f"Không thấy {SEED_FILE.name}. Sao chép users.seed.example.json thành {SEED_FILE.name} rồi sửa mật khẩu.")
            return 1
        seed = json.loads(SEED_FILE.read_text(encoding="utf-8"))
        store.save({})
        for acc in seed["accounts"]:
            store.set_user(acc["username"], acc["password"], acc["wallet"], acc.get("display_name", ""))
        print(f"Đã tạo {store.path.name} với {len(seed['accounts'])} tài khoản (mật khẩu đã băm PBKDF2).")
        return 0
    if cmd == "add" and len(argv) >= 3:
        pw = getpass.getpass("Mật khẩu: ")
        if pw != getpass.getpass("Nhập lại: "):
            print("Hai lần nhập không khớp.")
            return 1
        store.set_user(argv[1], pw, argv[2], " ".join(argv[3:]))
        print(f"Đã lưu tài khoản {normalize(argv[1])} → ví {argv[2]}.")
        return 0
    if cmd == "list":
        for name, rec in store.load().items():
            print(f"{name:<16} ví={rec['wallet']:<14} {rec.get('display_name', '')}")
        return 0
    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
