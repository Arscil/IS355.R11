"""
DApp Streamlit – Hệ thống tài trợ thương mại phi tập trung (L/C).

    streamlit run app.py

Người dùng phải ĐĂNG NHẬP (tài khoản trong users.json, mật khẩu băm PBKDF2). Mỗi tài khoản gắn một ví;
app đọc role của ví đó TỪ CONTRACT (hasRole) rồi mới mở chức năng tương ứng – giao diện không tự gán vai trò.
Mỗi ví có private key trong .env, mỗi vai trò có cặp khóa RSA riêng (thư mục keys/).
Mọi giao dịch được giả lập trước khi gửi: nếu contract sẽ từ chối, app báo lỗi mà không gửi giao dịch.
"""

from __future__ import annotations

import os
import time
from datetime import datetime
from pathlib import Path

import streamlit as st
from dotenv import load_dotenv
from web3 import Web3

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / ".env")

from dapp.auth import AuthError, LoginThrottle, UserStore, login, onchain_roles, session_expired  # noqa: E402
from dapp.chain import Chain, LCState, TxError  # noqa: E402
import json  # noqa: E402

from dapp.crypto import DOC_TYPES, DecryptionError, KeyStore, open_envelope, sha256_hex  # noqa: E402
from dapp.documents import DOC_FILENAMES, DOC_TITLES, generate_trade_documents  # noqa: E402
from dapp.ipfs import IPFSError, PinataIPFS, gateway_url, strip_ipfs_uri  # noqa: E402
from dapp.rbac import POLICY, AccessDenied, AccessGateway, sign_challenge  # noqa: E402
from dapp.service import (  # noqa: E402
    check_compliance,
    publish_documents,
    publish_terms,
    read_terms,
    verify_documents,
)

st.set_page_config(page_title="Trade Finance L/C", page_icon="🚢", layout="wide")

ROLES = {
    "importer": "Importer – người mua",
    "issuing_bank": "Issuing Bank – NH phát hành",
    "exporter": "Exporter – người bán",
    "advising_bank": "Advising Bank – NH thông báo",
}
NO_ROLE = "Tài khoản không có vai trò nghiệp vụ"
STATE_VI = {
    LCState.Created: "Chờ duyệt",
    LCState.Issued: "Đã phát hành",
    LCState.Shipped: "Đã nộp chứng từ",
    LCState.Paid: "Đã thanh toán",
    LCState.Closed: "Đã đóng",
    LCState.Rejected: "Bị từ chối",
    LCState.Cancelled: "Đã hủy",
}
STATE_ICON = {
    LCState.Created: "🟡", LCState.Issued: "🔵", LCState.Shipped: "🟣", LCState.Paid: "🟢",
    LCState.Closed: "⚫", LCState.Rejected: "🔴", LCState.Cancelled: "🟠",
}
DOC_VI = {"BL": "Vận đơn (B/L)", "INVOICE": "Hóa đơn thương mại", "CO": "Chứng nhận xuất xứ (C/O)"}
RESOURCE_VI = {"terms": "Điều khoản L/C", **{f"doc:{k}": v for k, v in DOC_VI.items()}}


# =========================================================================== services
@st.cache_resource(show_spinner="Đang kết nối blockchain và IPFS…")
def services():
    chain = Chain(os.environ.get("NETWORK", "sepolia"))
    ipfs = PinataIPFS(cache_dir=ROOT / ".ipfs_cache")
    keys = KeyStore(ROOT / "keys")
    gw = AccessGateway(chain, ipfs)
    return chain, ipfs, keys, gw, UserStore(ROOT / "users.json"), LoginThrottle()


chain, ipfs, keys, gw, users, throttle = services()


def bump():
    st.session_state["v"] = st.session_state.get("v", 0) + 1


@st.cache_data(ttl=30, show_spinner=False)
def cached_lc(lc_id: int, v: int):
    return chain.get_lc(lc_id)


@st.cache_data(ttl=30, show_spinner=False)
def cached_lcs_of(address: str, v: int):
    return chain.lcs_of(address)


@st.cache_data(ttl=30, show_spinner=False)
def cached_roles(address: str, v: int):
    """Role nghiệp vụ ví đang giữ trên contract – quyết định giao diện được mở chức năng nào."""
    return onchain_roles(chain, address)


@st.cache_data(ttl=30, show_spinner=False)
def cached_events(lc_id: int, v: int):
    return chain.lc_events(lc_id)


def V() -> int:
    return st.session_state.get("v", 0)


# =========================================================================== helpers
def short(addr: str) -> str:
    return f"{addr[:6]}…{addr[-4:]}" if addr else ""


def tfusd(wei: int) -> str:
    return f"{wei / 10**18:,.2f} TFUSD"


def ts(t: int) -> str:
    return datetime.fromtimestamp(t).strftime("%d/%m/%Y %H:%M") if t else "—"


def addr_link(addr: str) -> str:
    if chain.network == "sepolia":
        return f"[{short(addr)}](https://sepolia.etherscan.io/address/{addr})"
    return short(addr)


def tx_link(h: str) -> str:
    return f"[{h[:10]}…]({chain.explorer_tx(h)})" if chain.network == "sepolia" else h[:12]


def party_name(lc, addr: str) -> str:
    p = lc.party_of(addr)
    return ROLES.get(p, "—").split(" – ")[0] if p else short(addr)


def flash(kind: str, msg: str):
    st.session_state.setdefault("flash", []).append((kind, msg))


def show_flash():
    for kind, msg in st.session_state.pop("flash", []):
        getattr(st, kind)(msg)


def run_tx(label: str, role: str, fn) -> bool:
    """Giả lập → ký → gửi → chờ xác nhận. Không gửi nếu contract sẽ từ chối."""
    if role not in my_roles:  # chặn ở app; contract vẫn kiểm tra lại bằng onlyRole
        st.error(f"⛔ Tài khoản **{user.username}** không giữ role `{role}` trên contract nên không được **{label}**.")
        return False
    try:
        with st.spinner(f"{label}: đang giả lập, ký và gửi giao dịch…"):
            res = chain.send(user.wallet, fn)
    except TxError as exc:
        st.error(f"Contract từ chối **{label}**: `{exc}`. Giao dịch chưa được gửi nên không tốn phí.")
        return False
    flash("success", f"✅ {label} thành công – giao dịch {tx_link(res['hash'])}")
    bump()
    return True


def signer(role: str | None = None):
    """Ký bằng ví của tài khoản đang đăng nhập (tham số role chỉ để tương thích lời gọi cũ)."""
    acct = chain.account(user.wallet)
    return acct.address, (lambda msg: sign_challenge(msg, acct.key))


def get_terms(lc_id: int, role: str) -> dict | None:
    """Đọc điều khoản qua cổng RBAC (ký challenge bằng ví) rồi giải mã bằng khóa RSA của vai trò."""
    cache = st.session_state.setdefault("terms", {})
    if (lc_id, role) in cache:
        return cache[(lc_id, role)]
    addr, sign = signer(role)
    try:
        terms = read_terms(gw, lc_id, addr, sign, keys.private_key(role))
    except (AccessDenied, DecryptionError, IPFSError) as exc:
        st.warning(f"Không đọc được điều khoản: {exc}")
        return None
    cache[(lc_id, role)] = terms
    return terms


def show_terms(terms: dict):
    c1, c2, c3 = st.columns(3)
    c1.markdown(f"**Hàng hóa:** {terms.get('goods', '')}  \n**Số lượng:** {terms.get('quantity', '')}")
    c2.markdown(
        f"**Đơn giá:** {terms.get('unit_price', '')} {terms.get('currency', '')}  \n"
        f"**Tổng:** {terms.get('amount', '')} {terms.get('currency', '')}  \n**Incoterm:** {terms.get('incoterm', '')}"
    )
    c3.markdown(
        f"**Cảng xếp:** {terms.get('port_of_loading', '')}  \n**Cảng dỡ:** {terms.get('port_of_discharge', '')}  \n"
        f"**Ngày giao:** {terms.get('shipment_date', '')}"
    )


def lc_table(ids: list[int], states: set[LCState] | None = None) -> list:
    rows, lcs = [], []
    for i in sorted(ids, reverse=True):
        lc = cached_lc(i, V())
        if states and lc.state not in states:
            continue
        lcs.append(lc)
        rows.append({
            "L/C": f"#{lc.id}",
            "Trạng thái": f"{STATE_ICON[lc.state]} {STATE_VI[lc.state]}",
            "Giá trị": tfusd(lc.amount),
            "Hạn nộp chứng từ": ts(lc.deadline),
            "Importer": short(lc.importer),
            "Exporter": short(lc.exporter),
            "Sai lệch": lc.discrepancy_count,
        })
    if rows:
        st.dataframe(rows, hide_index=True, use_container_width=True)
    return lcs


def pick(lcs: list, key: str, label="Chọn L/C"):
    if not lcs:
        return None
    opts = {f"#{lc.id} – {STATE_VI[lc.state]} – {tfusd(lc.amount)}": lc for lc in lcs}
    return opts[st.selectbox(label, list(opts), key=key)]


# =========================================================================== đăng nhập
def logout(msg: str | None = None):
    for k in list(st.session_state.keys()):
        del st.session_state[k]
    if msg:
        st.session_state["login_msg"] = msg
    st.rerun()


def login_page():
    st.title("🚢 Trade Finance L/C")
    st.subheader("Đăng nhập")
    if not users.exists():
        st.error("Chưa có tệp tài khoản `users.json`. Tạo bằng lệnh: `python -m dapp.auth init` "
                 "(đọc tài khoản mẫu từ `users.seed.json`).")
        st.stop()
    if msg := st.session_state.pop("login_msg", None):
        st.info(msg)
    left, _ = st.columns([1, 1.4])
    with left, st.form("login"):
        username = st.text_input("Tên đăng nhập")
        password = st.text_input("Mật khẩu", type="password")
        submitted = st.form_submit_button("Đăng nhập", type="primary", use_container_width=True)
    if submitted:
        try:
            st.session_state["user"] = login(users, throttle, username, password)
            st.session_state["last_seen"] = time.time()
            st.rerun()
        except AuthError as exc:
            st.error(f"⛔ {exc}")
    st.caption("Sau khi đăng nhập, quyền của tài khoản được đọc từ hợp đồng thông minh (`hasRole`), "
               "không do giao diện tự gán.")
    st.stop()


user = st.session_state.get("user")
if user is None:
    login_page()
if session_expired(st.session_state.get("last_seen", 0), time.time()):
    logout("Phiên đăng nhập đã hết hạn, vui lòng đăng nhập lại.")
st.session_state["last_seen"] = time.time()

me = chain.account(user.wallet).address
my_roles = cached_roles(me, V())

# =========================================================================== sidebar
with st.sidebar:
    st.title("🚢 Trade Finance L/C")
    st.markdown(f"👤 **{user.display_name}**  \n`{user.username}`")
    st.markdown(f"**Ví:** {addr_link(me)}")
    try:
        st.markdown(
            f"**ETH:** {Web3.from_wei(chain.eth_balance(me), 'ether'):.5f}  \n"
            f"**TFUSD:** {tfusd(chain.token_balance(me))}"
        )
    except Exception as exc:  # RPC chập chờn
        st.caption(f"Không đọc được số dư: {exc}")
    if my_roles:
        st.markdown("**Role on-chain:** " + ", ".join(f"✅ {ROLES[r].split(' – ')[0]}" for r in my_roles))
    else:
        st.markdown("**Role on-chain:** ❌ không có")
    # Một ví có thể giữ nhiều role: chỉ được chọn trong các role contract đã cấp.
    role = st.selectbox("Làm việc với vai trò", my_roles, format_func=ROLES.get) if len(my_roles) > 1 \
        else (my_roles[0] if my_roles else None)
    if st.button("🚪 Đăng xuất", use_container_width=True):
        logout("Đã đăng xuất.")
    st.divider()
    st.caption(f"Mạng: **{chain.network}** (chainId {chain.chain_id})")
    st.caption("Contract: " + addr_link(chain.lc.address))
    st.caption("Escrow đang giữ: " + tfusd(chain.token_balance(chain.lc.address)))
    if st.button("🔄 Làm mới dữ liệu", use_container_width=True):
        bump()
        st.session_state.pop("terms", None)
        st.rerun()

show_flash()
st.header(ROLES.get(role, NO_ROLE))

tab_ops, tab_detail, tab_rbac = st.tabs(["📋 Nghiệp vụ", "🔎 Chi tiết & lịch sử L/C", "🔐 Phân quyền IPFS"])

my_ids = cached_lcs_of(me, V()) if role else []


# =========================================================================== tab nghiệp vụ
def ops_importer():
    with st.expander("➕ Mở L/C mới", expanded=not my_ids):
        with st.form("open_lc"):
            c1, c2 = st.columns(2)
            goods = c1.text_input("Hàng hóa", "Robusta coffee beans Grade 1")
            quantity = c1.text_input("Số lượng", "20 MT")
            unit_price = c1.number_input("Đơn giá (TFUSD)", value=2500.0, min_value=0.0)
            amount = c1.number_input("Giá trị L/C (TFUSD)", value=50000.0, min_value=1.0)
            incoterm = c1.text_input("Incoterm", "FOB Cat Lai")
            pol = c2.text_input("Cảng xếp hàng", "Cat Lai, Ho Chi Minh City")
            pod = c2.text_input("Cảng dỡ hàng", "Rotterdam")
            ship = c2.text_input("Ngày giao hàng", "2026-12-05")
            exp_name = c2.text_input("Tên người bán", "Dalat Coffee Export JSC")
            imp_name = c2.text_input("Tên người mua", "EU Coffee Trading BV")
            d1, d2 = st.columns(2)
            dl_val = d1.number_input("Hạn nộp chứng từ sau", value=7, min_value=1)
            dl_unit = d2.selectbox("Đơn vị", ["ngày", "phút (để demo hủy quá hạn)"])
            submitted = st.form_submit_button("Mã hóa điều khoản, đưa lên IPFS và mở L/C", type="primary")
        if submitted:
            terms = {
                "goods": goods, "quantity": quantity, "unit_price": unit_price, "amount": amount,
                "currency": "TFUSD", "incoterm": incoterm, "port_of_loading": pol, "port_of_discharge": pod,
                "shipment_date": ship, "exporter_name": exp_name, "importer_name": imp_name,
                "origin_country": "Viet Nam", "vessel": "MV SAIGON STAR",
            }
            lc_ref = str(chain.lc_count() + 1)
            with st.spinner("Mã hóa AES-256-GCM, bọc khóa RSA cho 4 bên, upload IPFS…"):
                uri = publish_terms(ipfs, keys, terms, lc_ref)
            st.info(f"Điều khoản đã mã hóa: [{uri}]({gateway_url(uri)})")
            secs = dl_val * (86400 if dl_unit == "ngày" else 60)
            deadline = chain.w3.eth.get_block("latest")["timestamp"] + int(secs)
            a = lambda r: chain.account(r).address  # noqa: E731
            if run_tx("Mở L/C", "importer", chain.lc.functions.openLC(
                    a("issuing_bank"), a("exporter"), a("advising_bank"),
                    Web3.to_wei(amount, "ether"), deadline, uri)):
                st.rerun()

    allowance = chain.allowance(me)
    if allowance < 10**30:
        st.warning(f"Contract mới được phép trích {tfusd(allowance)} từ ví của bạn.")
        if st.button("Cho phép contract trích token để ký quỹ (approve)"):
            if run_tx("Approve TFUSD", "importer", chain.token.functions.approve(chain.lc.address, 2**256 - 1)):
                st.rerun()

    st.subheader("L/C của tôi")
    lcs = lc_table(my_ids)
    lc = pick(lcs, "imp_pick")
    if not lc:
        return
    now = int(time.time())
    c1, c2, c3 = st.columns(3)
    if c1.button("🔓 Xem điều khoản (giải mã)", key="imp_terms"):
        t = get_terms(lc.id, "importer")
        if t:
            show_terms(t)
    if lc.state == LCState.Issued:
        expired = now > lc.deadline
        if c2.button("Hủy L/C và nhận lại tiền ký quỹ", disabled=not expired,
                     help=None if expired else f"Chỉ hủy được sau hạn {ts(lc.deadline)}"):
            if run_tx(f"Hủy L/C #{lc.id}", "importer", chain.lc.functions.cancelLC(lc.id)):
                st.rerun()
    if lc.state == LCState.Paid and c3.button("Đóng L/C", type="primary"):
        if run_tx(f"Đóng L/C #{lc.id}", "importer", chain.lc.functions.closeLC(lc.id)):
            st.rerun()

    st.subheader("NFT vận đơn tôi đang sở hữu")
    ebls = chain.ebls_of(me)
    if not ebls:
        st.caption("Chưa có. NFT vận đơn được chuyển cho bạn khi L/C được thanh toán.")
    for tid in ebls:
        uri = chain.nft.functions.tokenURI(tid).call()
        st.markdown(f"🧾 **eBL #{tid}** – metadata: [{uri}]({gateway_url(uri)})")


def ops_issuing():
    st.subheader("L/C chờ duyệt")
    pending = lc_table(my_ids, {LCState.Created})
    lc = pick(pending, "iss_pick")
    if not lc:
        st.caption("Không có L/C nào chờ duyệt.")
    else:
        t = get_terms(lc.id, "issuing_bank")
        if t:
            show_terms(t)
        bal, allw = chain.token_balance(lc.importer), chain.allowance(lc.importer)
        allw_txt = "không giới hạn" if allw > 10**40 else tfusd(allw)
        st.caption(f"Importer có {tfusd(bal)}; đã cho phép contract trích: {allw_txt}.")
        c1, c2 = st.columns([1, 2])
        if c1.button("✅ Duyệt và ký quỹ", type="primary"):
            if run_tx(f"Duyệt L/C #{lc.id}", "issuing_bank", chain.lc.functions.approveLC(lc.id)):
                st.rerun()
        reason = c2.text_input("Lý do từ chối", key="rej_reason")
        if c2.button("❌ Từ chối"):
            if run_tx(f"Từ chối L/C #{lc.id}", "issuing_bank", chain.lc.functions.rejectLC(lc.id, reason)):
                st.rerun()
    st.subheader("Tất cả L/C do tôi phát hành")
    lc_table(my_ids)


def ops_exporter():
    st.subheader("L/C chờ giao hàng & nộp chứng từ")
    issued = lc_table(my_ids, {LCState.Issued})
    lc = pick(issued, "exp_pick")
    if lc:
        if lc.discrepancy_count:
            st.error(f"Ngân hàng đã từ chối bộ chứng từ trước ({lc.discrepancy_count} lần): {lc.discrepancy_note}")
        st.caption(f"Hạn nộp chứng từ: {ts(lc.deadline)}")
        t = get_terms(lc.id, "exporter")
        if t:
            show_terms(t)
        mode = st.radio("Chứng từ", ["Tự sinh bộ chứng từ PDF từ điều khoản", "Tải lên 3 file PDF"], horizontal=True)
        pdfs = None
        if mode.startswith("Tự sinh"):
            wrong = st.checkbox("Cố ý ghi sai cảng xếp hàng trên B/L (demo sai lệch chứng từ)")
            if t:
                pdfs = generate_trade_documents(lc.id, t, variant="wrong-port" if wrong else "")
        else:
            ups = {d: st.file_uploader(DOC_VI[d], type="pdf", key=f"up_{d}") for d in DOC_TYPES}
            if all(ups.values()):
                pdfs = {d: f.getvalue() for d, f in ups.items()}
        if st.button("🔐 Mã hóa, đưa lên IPFS và nộp chứng từ", type="primary", disabled=pdfs is None):
            with st.spinner("Mã hóa 3 chứng từ, upload IPFS, tạo manifest và metadata NFT…"):
                pub = publish_documents(ipfs, keys, lc.id, pdfs)
            for d in DOC_TYPES:
                st.markdown(f"- {DOC_VI[d]}: [{pub.documents[d]['cid'][:20]}…]({gateway_url(pub.documents[d]['cid'])})")
            hashes = [Web3.to_bytes(hexstr=h) for h in pub.hashes]
            if run_tx(f"Nộp chứng từ L/C #{lc.id}", "exporter", chain.lc.functions.submitDocuments(
                    lc.id, pub.cids, hashes, lc.amount, pub.token_uri)):
                st.rerun()

    st.subheader("Chứng từ đang chờ ngân hàng kiểm tra")
    shipped = lc_table(my_ids, {LCState.Shipped})
    lc2 = pick(shipped, "exp_claim")
    if lc2:
        end = lc2.submitted_at + 5 * 86400
        st.caption(f"Ngân hàng có 5 ngày kiểm tra (đến {ts(end)}). Quá hạn, bạn được tự nhận tiền (UCP 600).")
        if st.button("Nhận tiền do ngân hàng quá hạn kiểm tra", disabled=time.time() <= end):
            if run_tx(f"Nhận tiền L/C #{lc2.id}", "exporter",
                      chain.lc.functions.claimPaymentAfterExamination(lc2.id)):
                st.rerun()


def ops_advising():
    st.subheader("Bộ chứng từ chờ kiểm tra")
    shipped = lc_table(my_ids, {LCState.Shipped})
    lc = pick(shipped, "adv_pick")
    if not lc:
        st.caption("Không có bộ chứng từ nào chờ kiểm tra.")
        return
    st.caption(f"Hạn kiểm tra: {ts(lc.submitted_at + 5 * 86400)}")
    key = f"exam_{lc.id}_{lc.submitted_at}"
    if st.button("📥 Tải từ IPFS, giải mã và đối chiếu", type="primary"):
        addr, sign = signer("advising_bank")
        try:
            with st.spinner("Ký xác thực, kiểm tra quyền on-chain, tải và giải mã 3 chứng từ…"):
                res = verify_documents(gw, lc.id, addr, sign, keys.private_key("advising_bank"))
                terms = get_terms(lc.id, "advising_bank") or {}
                issues = check_compliance({d: res[d]["pdf"] for d in DOC_TYPES}, terms)
            st.session_state[key] = (res, issues)
        except (AccessDenied, DecryptionError, IPFSError) as exc:
            st.error(f"Không tải được chứng từ: {exc}")
    if key not in st.session_state:
        return
    res, issues = st.session_state[key]
    rows = []
    for i, d in enumerate(DOC_TYPES):
        rows.append({
            "Chứng từ": DOC_VI[d],
            "CID (bản mã)": strip_ipfs_uri(lc.doc_cids[i])[:24] + "…",
            "SHA-256 tự tính": res[d]["sha256"][:18] + "…",
            "Khớp hash on-chain": "✅" if res[d]["match"] else "❌",
        })
    st.dataframe(rows, hide_index=True, use_container_width=True)
    cols = st.columns(3)
    for c, d in zip(cols, DOC_TYPES):
        c.download_button(f"⬇ {DOC_FILENAMES[d]}", res[d]["pdf"], DOC_FILENAMES[d], "application/pdf", key=f"dl_{d}")
    hashes_ok = all(res[d]["match"] for d in DOC_TYPES)
    if issues:
        st.error("Phát hiện sai lệch so với điều khoản:\n\n" + "\n".join(f"- {x}" for x in issues))
    elif hashes_ok:
        st.success("Chứng từ phù hợp: hash khớp on-chain, nội dung khớp điều khoản.")
    c1, c2 = st.columns([1, 2])
    waived = bool(issues) and c1.checkbox("Người mua chấp nhận sai lệch (waiver)", key=f"waive_{key}")
    can_pay = hashes_ok and (not issues or waived)
    if c1.button("💸 Thanh toán", type="primary", disabled=not can_pay):
        verified = [Web3.to_bytes(hexstr=res[d]["sha256"]) for d in DOC_TYPES]
        if run_tx(f"Thanh toán L/C #{lc.id}", "advising_bank", chain.lc.functions.executePayment(lc.id, verified)):
            st.session_state.pop(key, None)
            st.rerun()
    note = c2.text_area("Ghi chú sai lệch", "; ".join(issues), key=f"note_{key}")
    if c2.button("⚠️ Báo sai lệch, trả chứng từ"):
        if run_tx(f"Báo sai lệch L/C #{lc.id}", "advising_bank", chain.lc.functions.reportDiscrepancy(lc.id, note)):
            st.session_state.pop(key, None)
            st.rerun()


with tab_ops:
    if role is None:
        st.info("Ví của tài khoản này không giữ role nghiệp vụ nào trên contract nên không có chức năng nào được mở. "
                "Dùng tab **Phân quyền IPFS** để thử truy cập dữ liệu của một L/C và thấy bị từ chối, "
                "hoặc tab **Chi tiết** để xem dữ liệu công khai trên chain.")
    else:
        {"importer": ops_importer, "issuing_bank": ops_issuing,
         "exporter": ops_exporter, "advising_bank": ops_advising}[role]()


# =========================================================================== tab chi tiết
with tab_detail:
    total = chain.lc_count()
    if not total:
        st.caption("Chưa có L/C nào.")
    else:
        default = max(my_ids) if my_ids else total
        lc_id = int(st.number_input("Số L/C", min_value=1, max_value=total, value=default))
        lc = cached_lc(lc_id, V())
        steps = [LCState.Created, LCState.Issued, LCState.Shipped, LCState.Paid, LCState.Closed]
        if lc.state in (LCState.Rejected, LCState.Cancelled):
            st.markdown(f"### {STATE_ICON[lc.state]} {STATE_VI[lc.state]}")
        else:
            st.markdown(" → ".join(
                f"**{STATE_VI[s]}**" if s == lc.state else (f"✔ {STATE_VI[s]}" if s < lc.state else STATE_VI[s])
                for s in steps))
        m = st.columns(4)
        for col, (label, value) in zip(m, [
            ("Giá trị", tfusd(lc.amount)),
            ("Hạn nộp chứng từ", ts(lc.deadline)),
            ("Số lần sai lệch", str(lc.discrepancy_count)),
            ("eBL NFT", f"#{lc.bl_nft_id}" if lc.bl_nft_id else "—"),
        ]):
            col.markdown(f"<small>{label}</small><br><span style='font-size:1.35rem;font-weight:600'>{value}</span>",
                         unsafe_allow_html=True)
        c1, c2 = st.columns(2)
        c1.markdown(
            "**Các bên**  \n"
            f"Importer: {addr_link(lc.importer)}  \nIssuing Bank: {addr_link(lc.issuing_bank)}  \n"
            f"Exporter: {addr_link(lc.exporter)}  \nAdvising Bank: {addr_link(lc.advising_bank)}"
        )
        lines = ["**Dữ liệu trên IPFS (bản mã)**"]
        if lc.encrypted_terms.startswith("ipfs://"):
            lines.append(f"Điều khoản: [{lc.encrypted_terms[:28]}…]({gateway_url(lc.encrypted_terms)})")
        else:
            lines.append(f"Điều khoản: `{lc.encrypted_terms[:40]}` (dữ liệu mẫu, không trên IPFS)")
        for i, d in enumerate(DOC_TYPES):
            cid = lc.doc_cids[i]
            if cid:
                link = f"[{cid[:20]}…]({gateway_url(cid)})" if cid.startswith(("Qm", "baf")) else f"`{cid}`"
                lines.append(f"{DOC_VI[d]}: {link}  \n  `sha256 {lc.doc_hashes[i][:22]}…`")
        if lc.bl_nft_id and lc.state in (LCState.Paid, LCState.Closed):
            lines.append(f"Chủ eBL #{lc.bl_nft_id}: {party_name(lc, chain.nft_owner(lc.bl_nft_id))}")
        c2.markdown("  \n".join(lines))
        if lc.reject_reason:
            st.error(f"Lý do từ chối: {lc.reject_reason}")
        if lc.discrepancy_note:
            st.warning(f"Sai lệch gần nhất: {lc.discrepancy_note}")

        st.markdown("#### Lịch sử trên blockchain")
        try:
            evs = cached_events(lc_id, V())
        except Exception as exc:
            st.caption(f"Không đọc được lịch sử event: {exc}")
            evs = []
        names = {
            "LCOpened": "Mở L/C", "LCIssued": "Phát hành, ký quỹ", "LCRejected": "Từ chối",
            "LCDocumentsSubmitted": "Nộp chứng từ, mint eBL", "LCDiscrepancyReported": "Báo sai lệch",
            "LCPaymentExecuted": "Thanh toán, chuyển eBL", "LCCancelled": "Hủy, hoàn tiền", "LCClosed": "Đóng",
        }
        st.dataframe([{
            "Thời gian": ts(e["time"]) if e["time"] else f"block {e['block']}",
            "Sự kiện": names.get(e["event"], e["event"]),
            "Thực hiện bởi": party_name(lc, next((v for k, v in e["args"].items()
                                                  if k in ("importer", "issuingBank", "exporter", "advisingBank",
                                                           "triggeredBy")), "")) if e["args"] else "",
            "Giao dịch": chain.explorer_tx(e["tx"]),
        } for e in evs], hide_index=True, use_container_width=True,
            column_config={"Giao dịch": st.column_config.LinkColumn(display_text=r"tx/(0x.{8})")})


# =========================================================================== tab RBAC
with tab_rbac:
    st.markdown(
        "Thử đọc dữ liệu của một L/C trên IPFS **với ví của tài khoản đang đăng nhập**. Cổng truy cập yêu cầu ký thông điệp bằng ví, "
        "kiểm tra on-chain rằng ví là **một bên của L/C** và **đang giữ đúng role**, rồi mới trả bản mã; "
        "bản mã chỉ giải được bằng khóa RSA của các bên được phép."
    )
    total = chain.lc_count()
    c1, c2 = st.columns(2)
    rid = int(c1.number_input("L/C", min_value=1, max_value=max(total, 1), value=max(total, 1), key="rb_lc"))
    res_key = c2.selectbox("Tài nguyên", list(POLICY), format_func=RESOURCE_VI.get)
    if st.button("Yêu cầu truy cập", type="primary"):
        addr, sign = signer()
        try:
            grant, env = gw.request(rid, res_key, addr, sign)
            st.success(f"✅ Được phép – vai trò **{grant.party}**, CID lấy từ chain: `{grant.cid}`")
            data = open_envelope(env, grant.party, keys.private_key(grant.party))
            if res_key == "terms":
                show_terms(json.loads(data))
            else:
                ok = sha256_hex(data) == grant.expected_sha256
                st.markdown(f"Giải mã được {len(data):,} byte PDF – hash khớp on-chain: {'✅' if ok else '❌'}")
                st.download_button("⬇ Tải PDF đã giải mã", data, env.filename or "document.pdf", "application/pdf")
        except AccessDenied as exc:
            st.error(f"⛔ Bị từ chối: {exc}")
        except (DecryptionError, IPFSError) as exc:
            st.error(f"⛔ Không giải mã được: {exc}")
    if gw.audit:
        st.markdown("#### Nhật ký truy cập")
        st.dataframe([{
            "Thời gian": ts(e.time), "Ví": short(e.address), "L/C": e.lc_id,
            "Tài nguyên": RESOURCE_VI.get(e.resource, e.resource),
            "Kết quả": "✅ cho phép" if e.allowed else "⛔ từ chối", "Chi tiết": e.reason,
        } for e in reversed(gw.audit)], hide_index=True, use_container_width=True)
