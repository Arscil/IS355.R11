"""
Nghiệp vụ off-chain gắn IPFS + mã hóa với contract L/C.

  publish_terms()     – Importer: mã hóa điều khoản, đưa envelope lên IPFS → encryptedTerms = "ipfs://CID".
  publish_documents() – Exporter: mã hóa 3 chứng từ PDF, đưa lên IPFS, tạo manifest + metadata NFT eBL.
  verify_documents()  – Advising Bank: qua AccessGateway tải từng chứng từ, giải mã, tính lại SHA-256
                        và so với hash on-chain → trả về 3 hash để gọi executePayment().
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Mapping

from .crypto import DOC_TYPES, KeyStore, open_document, open_terms, seal_document, seal_terms, sha256_hex
from .documents import DOC_FILENAMES, build_ebl_metadata
from .ipfs import IPFSStore
from .rbac import POLICY, AccessGateway


def recipients_for(resource: str, keys: KeyStore) -> dict:
    """Khóa AES chỉ được bọc cho đúng các vai trò mà POLICY cho phép."""
    return keys.public_keys(sorted(POLICY[resource]))


@dataclass
class PublishedDocs:
    documents: dict[str, dict]   # doc_type -> {cid, sha256, filename}
    manifest_cid: str
    metadata_cid: str

    @property
    def cids(self) -> list[str]:
        return [self.documents[t]["cid"] for t in DOC_TYPES]

    @property
    def hashes(self) -> list[str]:
        return [self.documents[t]["sha256"] for t in DOC_TYPES]

    @property
    def token_uri(self) -> str:
        return f"ipfs://{self.metadata_cid}"


def publish_terms(ipfs: IPFSStore, keys: KeyStore, terms: Mapping, lc_ref: str) -> str:
    env = seal_terms(terms, recipients_for("terms", keys), lc_ref)
    cid = ipfs.add_json(env.to_dict(), f"lc-{lc_ref}-terms.enc.json")
    return f"ipfs://{cid}"


def read_terms(gateway: AccessGateway, lc_id: int, address: str, sign: Callable[[str], str],
               party_key, lc_ref: str | None = None) -> dict:
    grant, env = gateway.request(lc_id, "terms", address, sign)
    return open_terms(env, grant.party, party_key, lc_ref or str(lc_id))


def publish_documents(ipfs: IPFSStore, keys: KeyStore, lc_id: int, pdfs: Mapping[str, bytes]) -> PublishedDocs:
    docs: dict[str, dict] = {}
    for doc_type in DOC_TYPES:
        filename = DOC_FILENAMES[doc_type]
        env, digest = seal_document(
            pdfs[doc_type], doc_type, recipients_for(f"doc:{doc_type}", keys), str(lc_id), filename=filename
        )
        cid = ipfs.add_json(env.to_dict(), f"lc-{lc_id}-{doc_type.lower()}.enc.json")
        docs[doc_type] = {"cid": cid, "sha256": digest, "filename": filename}

    manifest = {
        "type": "TradeFinanceLC/DocumentManifest",
        "version": 1,
        "lc_id": lc_id,
        "encryption": "AES-256-GCM + RSA-OAEP-SHA256 (per-document key)",
        "hash": "SHA-256 of plaintext PDF",
        "documents": docs,
        "access_policy": {k: sorted(v) for k, v in POLICY.items() if k.startswith("doc:")},
    }
    manifest_cid = ipfs.add_json(manifest, f"lc-{lc_id}-manifest.json")
    metadata_cid = ipfs.add_json(build_ebl_metadata(lc_id, manifest_cid, docs), f"lc-{lc_id}-ebl-metadata.json")
    return PublishedDocs(docs, manifest_cid, metadata_cid)


def check_compliance(pdfs: Mapping[str, bytes], terms: Mapping) -> list[str]:
    """
    Đối chiếu NỘI DUNG chứng từ với điều khoản L/C (bước "examination" của Advising Bank).
    Trả về danh sách sai lệch (rỗng = chứng từ phù hợp – complying presentation).
    """
    from .documents import _ascii

    def has(doc: str, value) -> bool:
        return _ascii(str(value)).encode("ascii") in pdfs[doc]

    issues = []
    checks = [
        ("BL", "port_of_loading", "Cảng xếp hàng trên B/L"),
        ("BL", "port_of_discharge", "Cảng dỡ hàng trên B/L"),
        ("BL", "goods", "Mô tả hàng hóa trên B/L"),
        ("INVOICE", "goods", "Mô tả hàng hóa trên Invoice"),
        ("CO", "goods", "Mô tả hàng hóa trên C/O"),
    ]
    for doc, key, label in checks:
        if terms.get(key) and not has(doc, terms[key]):
            issues.append(f"{label} không khớp điều khoản ({terms[key]})")
    if terms.get("amount") is not None and not has("INVOICE", f"{float(terms['amount']):,.2f}"):
        issues.append(f"Tổng tiền trên Invoice không bằng giá trị L/C ({terms['amount']})")
    return issues


def verify_documents(gateway: AccessGateway, lc_id: int, address: str, sign: Callable[[str], str],
                     party_key) -> dict[str, dict]:
    """
    Advising Bank: tải + giải mã + đối chiếu hash cả 3 chứng từ.
    Trả về {doc_type: {"sha256": hash tự tính, "match": bool, "size": n, "pdf": bytes}}.
    """
    out = {}
    for doc_type in DOC_TYPES:
        grant, env = gateway.request(lc_id, f"doc:{doc_type}", address, sign)
        data = open_document(env, doc_type, grant.party, party_key, str(lc_id))
        digest = sha256_hex(data)
        out[doc_type] = {
            "sha256": digest,
            "match": digest.lower() == (grant.expected_sha256 or "").lower(),
            "size": len(data),
            "pdf": data,
        }
    return out
