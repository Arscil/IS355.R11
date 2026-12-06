"""
Chạy trọn luồng L/C trên Sepolia với dữ liệu THẬT trên IPFS (Pinata) + mã hóa + RBAC.

    python -m dapp.demo_ipfs                 # luồng chuẩn + nhánh sai lệch chứng từ
    python -m dapp.demo_ipfs --skip-discrepancy

Kết quả (CID, link gateway, tx hash, nhật ký truy cập) lưu vào deployments/<network>-ipfs-demo.json;
3 file PDF Advising Bank tải về + giải mã được lưu vào demo_output/lc-<id>/ để minh họa.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from dotenv import load_dotenv
from web3 import Web3

from .chain import DEPLOY_DIR, ROOT, Chain, LCState, TxError
from .crypto import DOC_TYPES, KeyStore
from .documents import DOC_FILENAMES, generate_trade_documents
from .ipfs import PinataIPFS, gateway_url
from .rbac import AccessDenied, AccessGateway, sign_challenge
from .service import check_compliance, publish_documents, publish_terms, read_terms, verify_documents

TERMS = {
    "goods": "Robusta coffee beans Grade 1",
    "quantity": "20 MT",
    "unit_price": 2500,
    "amount": 50000,
    "currency": "TFUSD",
    "incoterm": "FOB Cat Lai",
    "port_of_loading": "Cat Lai, Ho Chi Minh City",
    "port_of_discharge": "Rotterdam",
    "shipment_date": "2026-12-05",
    "vessel": "MV SAIGON STAR",
    "origin_country": "Viet Nam",
    "exporter_name": "Dalat Coffee Export JSC",
    "importer_name": "EU Coffee Trading BV",
}

log: dict = {"steps": [], "ipfs": {}, "access_log": []}


def step(chain: Chain, label: str, role: str, fn) -> dict:
    res = chain.send(role, fn)
    print(f"  ✔ {label}  {chain.explorer_tx(res['hash'])}")
    log["steps"].append({"step": label, "role": role, "tx": res["hash"], "gasUsed": res["receipt"].gasUsed})
    return res


def signer(chain: Chain, role: str):
    acct = chain.account(role)
    return acct.address, (lambda msg: sign_challenge(msg, acct.key))


def lc_id_from(chain: Chain, receipt) -> int:
    return chain.lc.events.LCOpened().process_receipt(receipt)[0]["args"]["lcId"]


def present(chain, ipfs, keys, lc_id, variant=""):
    pdfs = generate_trade_documents(lc_id, TERMS, variant=variant)
    pub = publish_documents(ipfs, keys, lc_id, pdfs)
    for t in DOC_TYPES:
        print(f"    IPFS {t:8} {gateway_url(pub.documents[t]['cid'])}")
    print(f"    IPFS manifest  {gateway_url(pub.manifest_cid)}")
    print(f"    IPFS eBL meta  {gateway_url(pub.metadata_cid)}")
    hashes = [Web3.to_bytes(hexstr=h) for h in pub.hashes]
    amount = Web3.to_wei(TERMS["amount"], "ether")
    step(chain, f"Exporter submitDocuments #{lc_id}{' (' + variant + ')' if variant else ''}", "exporter",
         chain.lc.functions.submitDocuments(lc_id, pub.cids, hashes, amount, pub.token_uri))
    return pub


def examine(chain, gw, keys, lc_id, out_dir: Path | None):
    addr, sign = signer(chain, "advising_bank")
    res = verify_documents(gw, lc_id, addr, sign, keys.private_key("advising_bank"))
    for t in DOC_TYPES:
        print(f"    {t:8} sha256 {res[t]['sha256'][:18]}…  khớp on-chain: {res[t]['match']}")
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)
        for t in DOC_TYPES:
            (out_dir / DOC_FILENAMES[t]).write_bytes(res[t]["pdf"])
    terms = read_terms(gw, lc_id, addr, sign, keys.private_key("advising_bank"))
    issues = check_compliance({t: res[t]["pdf"] for t in DOC_TYPES}, terms)
    return res, issues


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    load_dotenv(ROOT / ".env")
    ap = argparse.ArgumentParser()
    ap.add_argument("--network", default="sepolia")
    ap.add_argument("--skip-discrepancy", action="store_true")
    args = ap.parse_args()

    chain = Chain(args.network)
    ipfs = PinataIPFS(cache_dir=ROOT / ".ipfs_cache")
    keys = KeyStore(ROOT / "keys")
    gw = AccessGateway(chain, ipfs)
    amount = Web3.to_wei(TERMS["amount"], "ether")
    a = {r: chain.account(r).address for r in ("importer", "issuing_bank", "exporter", "advising_bank", "admin")}
    print(f"\nMạng {chain.network} | TradeFinanceLC {chain.lc.address}\n")

    # ------------------------------------------------------------------ 1. Importer mở L/C
    print("1) Importer mã hóa điều khoản, đưa lên IPFS, mở L/C")
    lc_ref = str(chain.lc_count() + 1)
    terms_uri = publish_terms(ipfs, keys, TERMS, lc_ref)
    print(f"    IPFS terms     {gateway_url(terms_uri)}")
    deadline = chain.w3.eth.get_block("latest")["timestamp"] + 7 * 24 * 3600
    r = step(chain, "Importer openLC", "importer", chain.lc.functions.openLC(
        a["issuing_bank"], a["exporter"], a["advising_bank"], amount, deadline, terms_uri))
    lc_id = lc_id_from(chain, r["receipt"])
    if str(lc_id) != lc_ref:
        raise SystemExit(f"L/C id thực tế {lc_id} khác dự kiến {lc_ref} (có người mở L/C cùng lúc) – chạy lại.")
    log.update({"lc_id": lc_id, "terms_uri": terms_uri})

    # ------------------------------------------------------------------ 2. Issuing Bank đọc điều khoản (RBAC) rồi duyệt
    print("\n2) Issuing Bank đọc điều khoản qua cổng RBAC rồi duyệt (escrow)")
    addr, sign = signer(chain, "issuing_bank")
    terms = read_terms(gw, lc_id, addr, sign, keys.private_key("issuing_bank"))
    print(f"    giải mã được: {terms['goods']} | {terms['quantity']} | {terms['amount']} {terms['currency']}")
    step(chain, f"IssuingBank approveLC #{lc_id}", "issuing_bank", chain.lc.functions.approveLC(lc_id))

    out_dir = ROOT / "demo_output" / f"lc-{lc_id}"

    # ------------------------------------------------------------------ 3. (tùy chọn) nộp chứng từ sai → discrepancy
    if not args.skip_discrepancy:
        print("\n3a) Exporter nộp bộ chứng từ có B/L sai cảng xếp hàng")
        present(chain, ipfs, keys, lc_id, variant="wrong-port")
        print("    Advising Bank kiểm tra:")
        _, issues = examine(chain, gw, keys, lc_id, None)
        for i in issues:
            print(f"    ✘ {i}")
        if not issues:
            raise SystemExit("Lẽ ra phải phát hiện sai lệch")
        step(chain, f"AdvisingBank reportDiscrepancy #{lc_id}", "advising_bank",
             chain.lc.functions.reportDiscrepancy(lc_id, "; ".join(issues)))
        log["discrepancy"] = issues

    # ------------------------------------------------------------------ 3. nộp chứng từ đúng
    print("\n3) Exporter mã hóa 3 chứng từ PDF, đưa lên IPFS, nộp CID + hash, mint eBL")
    pub = present(chain, ipfs, keys, lc_id)
    log["ipfs"] = {
        "terms": gateway_url(terms_uri),
        **{t: gateway_url(pub.documents[t]["cid"]) for t in DOC_TYPES},
        "manifest": gateway_url(pub.manifest_cid),
        "ebl_metadata": gateway_url(pub.metadata_cid),
    }

    # ------------------------------------------------------------------ 4. RBAC: người ngoài bị từ chối
    print("\n4) Kiểm tra phân quyền truy cập IPFS")
    admin_addr, admin_sign = signer(chain, "admin")
    try:
        gw.request(lc_id, "doc:INVOICE", admin_addr, admin_sign)
        raise SystemExit("Lẽ ra ví Admin (không phải một bên) phải bị từ chối")
    except AccessDenied as exc:
        print(f"    ✔ Ví Admin (không thuộc L/C) bị từ chối: {exc}")
    imp_addr, _ = signer(chain, "importer")
    try:
        gw.request(lc_id, "doc:BL", imp_addr, admin_sign)  # giả danh Importer bằng chữ ký của ví khác
        raise SystemExit("Lẽ ra chữ ký giả danh phải bị từ chối")
    except AccessDenied as exc:
        print(f"    ✔ Giả danh Importer bằng chữ ký ví khác bị từ chối: {exc}")

    # ------------------------------------------------------------------ 5. Advising Bank đối chiếu và thanh toán
    print("\n5) Advising Bank tải chứng từ từ IPFS, giải mã, đối chiếu hash + điều khoản, thanh toán")
    res, issues = examine(chain, gw, keys, lc_id, out_dir)
    if issues or not all(res[t]["match"] for t in DOC_TYPES):
        raise SystemExit(f"Chứng từ không phù hợp: {issues}")
    print(f"    ✔ Chứng từ phù hợp. PDF đã giải mã lưu tại {out_dir.relative_to(ROOT)}")
    verified = [Web3.to_bytes(hexstr=res[t]["sha256"]) for t in DOC_TYPES]
    step(chain, f"AdvisingBank executePayment #{lc_id}", "advising_bank",
         chain.lc.functions.executePayment(lc_id, verified))

    # ------------------------------------------------------------------ 6. Kết quả
    lc = chain.get_lc(lc_id)
    owner = chain.nft_owner(lc.bl_nft_id)
    uri = chain.nft.functions.tokenURI(lc.bl_nft_id).call()
    print(f"\n6) eBL #{lc.bl_nft_id} thuộc về {owner} (Importer: {owner == a['importer']})")
    print(f"    tokenURI {uri}")
    step(chain, f"Importer closeLC #{lc_id}", "importer", chain.lc.functions.closeLC(lc_id))
    print(f"    Trạng thái cuối: {chain.get_lc(lc_id).state.name}")

    log["access_log"] = [e.__dict__ for e in gw.audit]
    log["ebl"] = {"tokenId": lc.bl_nft_id, "owner": owner, "tokenURI": uri}
    log["ranAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    out = DEPLOY_DIR / f"{chain.network}-ipfs-demo.json"
    out.write_text(json.dumps(log, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    print(f"\nHoàn tất. Đã lưu {out.relative_to(ROOT)}")


if __name__ == "__main__":
    try:
        main()
    except TxError as exc:
        raise SystemExit(f"Giao dịch bị contract từ chối khi giả lập (chưa gửi): {exc}")
