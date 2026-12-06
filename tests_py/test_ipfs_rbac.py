"""Test IPFS + RBAC không cần mạng: IPFS giả lập trong bộ nhớ, chain giả lập bằng FakeChain."""

import pytest
from eth_account import Account

from dapp import crypto
from dapp.chain import LCState, LetterOfCredit
from dapp.crypto import DOC_TYPES, KeyStore
from dapp.documents import build_ebl_metadata, generate_trade_documents, make_pdf
from dapp.ipfs import IPFSError, MemoryIPFS, strip_ipfs_uri
from dapp.rbac import CHALLENGE_TTL, AccessDenied, AccessGateway, sign_challenge
from dapp.service import publish_documents, publish_terms, read_terms, verify_documents

PARTIES = ("importer", "issuing_bank", "exporter", "advising_bank")
TERMS = {
    "goods": "Cà phê Robusta loại 1",
    "quantity": "20 tấn",
    "unit_price": 2500,
    "amount": 50000,
    "currency": "TFUSD",
    "incoterm": "FOB",
    "port_of_loading": "Cat Lai, Ho Chi Minh City",
    "port_of_discharge": "Rotterdam",
    "exporter_name": "Công ty XK Đà Lạt",
    "importer_name": "EU Coffee Trading BV",
}


# --------------------------------------------------------------------------- fakes
class FakeChain:
    def __init__(self):
        self.lcs = {}
        self.roles = set()

    def get_lc(self, lc_id):
        if lc_id not in self.lcs:
            raise ValueError("LC does not exist")
        return self.lcs[lc_id]

    def has_role(self, role, address):
        return (role, address.lower()) in self.roles


class Clock:
    def __init__(self, t=1_800_000_000):
        self.t = t

    def __call__(self):
        return self.t


@pytest.fixture(scope="module")
def keystore(tmp_path_factory):
    store = KeyStore(tmp_path_factory.mktemp("keys"))
    for p in PARTIES:
        store.generate(p)
    return store


@pytest.fixture
def env(keystore):
    wallets = {p: Account.create() for p in PARTIES}
    wallets["outsider"] = Account.create()
    chain = FakeChain()
    for p in PARTIES:
        chain.roles.add((p, wallets[p].address.lower()))
    ipfs = MemoryIPFS()
    clock = Clock()
    gw = AccessGateway(chain, ipfs, clock=clock)

    terms_uri = publish_terms(ipfs, keystore, TERMS, "1")
    pdfs = generate_trade_documents(1, TERMS)
    pub = publish_documents(ipfs, keystore, 1, pdfs)

    chain.lcs[1] = LetterOfCredit(
        id=1, importer=wallets["importer"].address, issuing_bank=wallets["issuing_bank"].address,
        exporter=wallets["exporter"].address, advising_bank=wallets["advising_bank"].address,
        amount=50000, deadline=0, state=LCState.Shipped, encrypted_terms=terms_uri,
        doc_cids=pub.cids, doc_hashes=pub.hashes, invoice_amount=50000, submitted_at=0,
        bl_nft_id=1, discrepancy_count=0, reject_reason="", discrepancy_note="",
    )
    return {"w": wallets, "chain": chain, "ipfs": ipfs, "gw": gw, "clock": clock, "pub": pub, "pdfs": pdfs}


def signer(wallet):
    return lambda msg: sign_challenge(msg, wallet.key)


# --------------------------------------------------------------------------- IPFS & documents
def test_memory_ipfs_is_content_addressed():
    ipfs = MemoryIPFS()
    a = ipfs.add_bytes(b"x", "a")
    assert ipfs.add_bytes(b"x", "b") == a
    assert ipfs.get_bytes(f"ipfs://{a}") == b"x"
    with pytest.raises(IPFSError):
        ipfs.get_bytes("memdoesnotexist")
    assert strip_ipfs_uri("ipfs://Qm123/meta.json") == "Qm123/meta.json"


def test_generated_pdfs_are_valid_and_differ():
    pdfs = generate_trade_documents(7, TERMS)
    assert set(pdfs) == set(DOC_TYPES)
    for data in pdfs.values():
        assert data.startswith(b"%PDF-1.4") and data.rstrip().endswith(b"%%EOF")
    assert len({crypto.sha256_hex(d) for d in pdfs.values()}) == 3
    wrong = generate_trade_documents(7, TERMS, variant="wrong-port")
    assert wrong["BL"] != pdfs["BL"] and wrong["INVOICE"] == pdfs["INVOICE"]
    assert b"Hai Phong" in wrong["BL"]


def test_make_pdf_strips_vietnamese_diacritics():
    assert b"Ca phe Da Lat" in make_pdf("T", ["Cà phê Đà Lạt"])


def test_published_data_on_ipfs_is_ciphertext_only(env):
    """≥3 loại dữ liệu trên IPFS và không loại nào lộ nội dung gốc."""
    ipfs, pub = env["ipfs"], env["pub"]
    assert len(ipfs.blobs) == 6  # terms + 3 chứng từ + manifest + metadata NFT
    everything = b"".join(ipfs.blobs.values())
    assert b"Robusta" not in everything and b"Rotterdam" not in everything
    assert b"%PDF" not in everything

    meta = ipfs.get_json(pub.metadata_cid)
    assert meta["name"].startswith("Electronic Bill of Lading")
    assert meta["properties"]["manifest"] == f"ipfs://{pub.manifest_cid}"
    manifest = ipfs.get_json(pub.manifest_cid)
    assert manifest["documents"]["BL"]["sha256"] == crypto.sha256_hex(env["pdfs"]["BL"])
    assert pub.token_uri == f"ipfs://{pub.metadata_cid}"


def test_ebl_metadata_contains_no_trade_terms():
    meta = build_ebl_metadata(1, "bafymanifest", {"BL": {"cid": "c", "sha256": "0x1"}})
    traits = {a["trait_type"].lower() for a in meta["attributes"]}
    assert traits.isdisjoint({"goods", "port of discharge", "incoterm", "unit price"})
    assert "Robusta" not in str(meta)


# --------------------------------------------------------------------------- RBAC: allowed
@pytest.mark.parametrize("party", PARTIES)
def test_every_party_can_read_terms(env, keystore, party):
    w = env["w"][party]
    assert read_terms(env["gw"], 1, w.address, signer(w), keystore.private_key(party)) == TERMS


def test_advising_bank_verifies_all_documents_against_chain(env, keystore):
    w = env["w"]["advising_bank"]
    res = verify_documents(env["gw"], 1, w.address, signer(w), keystore.private_key("advising_bank"))
    assert all(r["match"] for r in res.values())
    assert [res[t]["sha256"] for t in DOC_TYPES] == env["pub"].hashes
    assert res["BL"]["pdf"] == env["pdfs"]["BL"]
    assert all(e.allowed for e in env["gw"].audit)


def test_tampered_onchain_hash_is_detected(env, keystore):
    env["chain"].lcs[1].doc_hashes[0] = crypto.sha256_hex(b"something else")
    w = env["w"]["advising_bank"]
    res = verify_documents(env["gw"], 1, w.address, signer(w), keystore.private_key("advising_bank"))
    assert res["BL"]["match"] is False and res["INVOICE"]["match"] is True


# --------------------------------------------------------------------------- RBAC: denied
def test_outsider_is_denied(env):
    w = env["w"]["outsider"]
    with pytest.raises(AccessDenied, match="không phải một bên"):
        env["gw"].request(1, "doc:BL", w.address, signer(w))
    assert env["gw"].audit[-1].allowed is False


def test_signature_from_another_wallet_is_denied(env):
    victim = env["w"]["importer"].address
    attacker = env["w"]["outsider"]
    with pytest.raises(AccessDenied, match="không khớp"):
        env["gw"].request(1, "terms", victim, signer(attacker))


def test_revoked_role_loses_access_immediately(env):
    w = env["w"]["exporter"]
    env["chain"].roles.discard(("exporter", w.address.lower()))
    with pytest.raises(AccessDenied, match="không còn giữ vai trò"):
        env["gw"].request(1, "terms", w.address, signer(w))


def test_policy_restriction(env):
    env["gw"].policy = {**env["gw"].policy, "terms": frozenset({"importer", "issuing_bank"})}
    w = env["w"]["exporter"]
    with pytest.raises(AccessDenied, match="không được đọc"):
        env["gw"].request(1, "terms", w.address, signer(w))


def test_challenge_replay_and_expiry(env):
    gw, w = env["gw"], env["w"]["importer"]
    msg = gw.challenge(1, "terms", w.address)
    sig = sign_challenge(msg, w.key)
    gw.authorize(msg, sig)
    with pytest.raises(AccessDenied, match="đã được dùng"):
        gw.authorize(msg, sig)  # replay

    msg2 = gw.challenge(1, "terms", w.address)
    env["clock"].t += CHALLENGE_TTL + 1
    with pytest.raises(AccessDenied, match="hết hạn"):
        gw.authorize(msg2, sign_challenge(msg2, w.key))


def test_forged_challenge_is_denied(env):
    w = env["w"]["importer"]
    forged = "TradeFinanceLC access request\nlc: 1\nresource: terms\naddress: %s\nissued_at: 1\nnonce: abc" % w.address
    with pytest.raises(AccessDenied, match="không hợp lệ"):
        env["gw"].authorize(forged, sign_challenge(forged, w.key))


def test_documents_not_readable_before_shipment(env):
    env["chain"].lcs[1].state = LCState.Issued
    w = env["w"]["advising_bank"]
    with pytest.raises(AccessDenied, match="chưa có chứng từ"):
        env["gw"].request(1, "doc:CO", w.address, signer(w))


def test_unknown_lc_and_resource(env):
    w = env["w"]["importer"]
    with pytest.raises(AccessDenied, match="không tồn tại"):
        env["gw"].request(99, "terms", w.address, signer(w))
    with pytest.raises(AccessDenied, match="không tồn tại"):
        env["gw"].challenge(1, "doc:PACKING_LIST", w.address)


def test_party_wallet_with_wrong_rsa_key_cannot_decrypt(env, keystore):
    """Lớp 2: qua được cổng (đúng ví) nhưng dùng nhầm private key RSA của bên khác vẫn không giải mã được."""
    w = env["w"]["exporter"]
    with pytest.raises(crypto.DecryptionError):
        read_terms(env["gw"], 1, w.address, signer(w), keystore.private_key("importer"))


# --------------------------------------------------------------------------- examination
def test_compliance_check_accepts_matching_documents():
    from dapp.service import check_compliance
    assert check_compliance(generate_trade_documents(1, TERMS), TERMS) == []


def test_compliance_check_flags_wrong_port_of_loading():
    from dapp.service import check_compliance
    issues = check_compliance(generate_trade_documents(1, TERMS, variant="wrong-port"), TERMS)
    assert len(issues) == 1 and "xếp hàng" in issues[0]


def test_compliance_check_flags_wrong_amount():
    from dapp.service import check_compliance
    issues = check_compliance(generate_trade_documents(1, {**TERMS, "amount": 49000}), TERMS)
    assert any("Invoice" in i for i in issues)
