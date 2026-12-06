"""
RBAC cho dữ liệu trên IPFS (Giai đoạn 5 – tiêu chí 3 của rubric).

Hai lớp bảo vệ:

  Lớp 1 – Cổng truy cập (AccessGateway), kiểm tra ON-CHAIN trước khi trả dữ liệu:
     a. Người yêu cầu ký một thông điệp thử thách (challenge) bằng ví → chứng minh sở hữu địa chỉ.
        Thông điệp có hạn 5 phút và nonce dùng một lần (chống phát lại – replay).
     b. Địa chỉ phải là MỘT BÊN của L/C đó (getLC trên contract).
     c. Địa chỉ vẫn đang giữ đúng ROLE trên contract (hasRole) – thu hồi role là mất quyền ngay.
     d. Vai trò đó phải được chính sách (POLICY) cho phép đọc tài nguyên yêu cầu.
     e. CID lấy từ CHAIN chứ không lấy từ người dùng → không thể xin tải một CID tùy ý.

  Lớp 2 – Mật mã (dapp.crypto): dữ liệu trên IPFS là bản mã AES-256-GCM; khóa AES chỉ được bọc RSA
     cho các bên trong POLICY. Kể cả khi ai đó lấy được CID và tải thẳng từ gateway công cộng,
     họ cũng chỉ có bản mã.
"""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field
from typing import Callable, Protocol

from eth_account import Account
from eth_account.messages import encode_defunct

from .chain import LCState, LetterOfCredit
from .crypto import DOC_TYPES, Envelope
from .ipfs import IPFSStore, strip_ipfs_uri

PARTIES = ("importer", "issuing_bank", "exporter", "advising_bank")

# Tài nguyên -> các vai trò được phép đọc
POLICY: dict[str, frozenset[str]] = {
    "terms": frozenset(PARTIES),
    "doc:BL": frozenset(PARTIES),
    "doc:INVOICE": frozenset(PARTIES),
    "doc:CO": frozenset(PARTIES),
}

DOC_STATES = {LCState.Shipped, LCState.Paid, LCState.Closed}
CHALLENGE_TTL = 300  # giây
MSG_PREFIX = "TradeFinanceLC access request"


class AccessDenied(Exception):
    pass


class ChainReader(Protocol):
    def get_lc(self, lc_id: int) -> LetterOfCredit: ...
    def has_role(self, role: str, address: str) -> bool: ...


@dataclass
class Grant:
    lc_id: int
    resource: str
    address: str
    party: str
    cid: str
    expected_sha256: str | None  # hash on-chain (chỉ với chứng từ)


@dataclass
class AuditEntry:
    time: int
    address: str
    lc_id: int
    resource: str
    allowed: bool
    reason: str


def build_challenge(lc_id: int, resource: str, address: str, issued_at: int, nonce: str) -> str:
    return (
        f"{MSG_PREFIX}\n"
        f"lc: {lc_id}\n"
        f"resource: {resource}\n"
        f"address: {address}\n"
        f"issued_at: {issued_at}\n"
        f"nonce: {nonce}"
    )


def parse_challenge(message: str) -> dict:
    lines = message.split("\n")
    if not lines or lines[0] != MSG_PREFIX:
        raise AccessDenied("Thông điệp không đúng định dạng")
    out = {}
    for line in lines[1:]:
        k, _, v = line.partition(": ")
        out[k] = v
    try:
        return {
            "lc_id": int(out["lc"]),
            "resource": out["resource"],
            "address": out["address"],
            "issued_at": int(out["issued_at"]),
            "nonce": out["nonce"],
        }
    except (KeyError, ValueError) as exc:
        raise AccessDenied("Thông điệp thiếu trường bắt buộc") from exc


def sign_challenge(message: str, private_key) -> str:
    """Phía người dùng: ký thông điệp bằng ví (EIP-191 personal_sign)."""
    return Account.sign_message(encode_defunct(text=message), private_key=private_key).signature.hex()


class AccessGateway:
    def __init__(
        self,
        chain: ChainReader,
        ipfs: IPFSStore,
        policy: dict[str, frozenset[str]] | None = None,
        clock: Callable[[], float] = time.time,
    ):
        self.chain = chain
        self.ipfs = ipfs
        self.policy = policy or POLICY
        self.clock = clock
        self._issued: dict[str, int] = {}   # nonce -> issued_at (chưa dùng)
        self.audit: list[AuditEntry] = []

    # ------------------------------------------------------------------ bước 1: cấp challenge
    def challenge(self, lc_id: int, resource: str, address: str) -> str:
        if resource not in self.policy:
            raise AccessDenied(f"Tài nguyên không tồn tại: {resource}")
        nonce = secrets.token_hex(16)
        issued_at = int(self.clock())
        self._issued[nonce] = issued_at
        return build_challenge(lc_id, resource, address, issued_at, nonce)

    # ------------------------------------------------------------------ bước 2: xác thực + phân quyền
    def authorize(self, message: str, signature: str) -> Grant:
        req = parse_challenge(message)
        try:
            grant = self._authorize(req, message, signature)
        except AccessDenied as exc:
            self._log(req, False, str(exc))
            raise
        self._log(req, True, f"party={grant.party}")
        return grant

    def _authorize(self, req: dict, message: str, signature: str) -> Grant:
        # a. chống replay + hết hạn
        issued = self._issued.pop(req["nonce"], None)
        if issued is None or issued != req["issued_at"]:
            raise AccessDenied("Challenge không hợp lệ hoặc đã được dùng")
        if self.clock() - issued > CHALLENGE_TTL:
            raise AccessDenied("Challenge đã hết hạn")

        # a. chữ ký phải đúng của địa chỉ khai báo
        try:
            signer = Account.recover_message(encode_defunct(text=message), signature=signature)
        except Exception as exc:  # chữ ký sai định dạng
            raise AccessDenied("Chữ ký không hợp lệ") from exc
        if signer.lower() != req["address"].lower():
            raise AccessDenied("Chữ ký không khớp địa chỉ yêu cầu")

        # b. phải là một bên của L/C
        try:
            lc = self.chain.get_lc(req["lc_id"])
        except Exception as exc:
            raise AccessDenied(f"L/C #{req['lc_id']} không tồn tại") from exc
        party = lc.party_of(signer)
        if party is None:
            raise AccessDenied("Địa chỉ không phải một bên của L/C này")

        # c. role on-chain còn hiệu lực
        if not self.chain.has_role(party, signer):
            raise AccessDenied(f"Địa chỉ không còn giữ vai trò {party} trên contract")

        # d. chính sách
        resource = req["resource"]
        if party not in self.policy.get(resource, frozenset()):
            raise AccessDenied(f"Vai trò {party} không được đọc {resource}")

        # e. CID lấy từ chain
        if resource == "terms":
            cid, expected = lc.encrypted_terms, None
            if not cid.startswith("ipfs://"):
                raise AccessDenied("Điều khoản của L/C này không lưu trên IPFS")
        else:
            doc_type = resource.split(":", 1)[1]
            if lc.state not in DOC_STATES:
                raise AccessDenied(f"L/C đang ở trạng thái {lc.state.name}, chưa có chứng từ hợp lệ")
            idx = DOC_TYPES.index(doc_type)
            cid, expected = lc.doc_cids[idx], lc.doc_hashes[idx]
            if not cid:
                raise AccessDenied("Chứng từ chưa được nộp")

        return Grant(req["lc_id"], resource, signer, party, strip_ipfs_uri(cid), expected)

    # ------------------------------------------------------------------ bước 3: tải bản mã
    def fetch(self, grant: Grant) -> Envelope:
        return Envelope.from_dict(self.ipfs.get_json(grant.cid))

    def request(self, lc_id: int, resource: str, address: str, sign: Callable[[str], str]) -> tuple[Grant, Envelope]:
        """Tiện ích: challenge -> ký -> authorize -> fetch."""
        msg = self.challenge(lc_id, resource, address)
        grant = self.authorize(msg, sign(msg))
        return grant, self.fetch(grant)

    def _log(self, req: dict, allowed: bool, reason: str) -> None:
        self.audit.append(
            AuditEntry(int(self.clock()), req["address"], req["lc_id"], req["resource"], allowed, reason)
        )
