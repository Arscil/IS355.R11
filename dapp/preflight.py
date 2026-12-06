"""
Kiểm tra trước buổi demo – chạy 10 phút trước khi thuyết trình:

    python -m dapp.preflight

Kiểm tra: RPC Sepolia, contract, role của 4 ví, ETH đủ trả gas, token Importer + allowance,
khóa RSA, Pinata (xác thực + gateway), Etherscan API. Tất cả là thao tác ĐỌC, không gửi giao dịch.
"""

from __future__ import annotations

import os
import sys
import time

import requests
from dotenv import load_dotenv
from web3 import Web3

from .chain import ROOT, Chain
from .crypto import KeyStore, fingerprint

PARTIES = ("importer", "issuing_bank", "exporter", "advising_bank")
MIN_ETH = {"admin": 0.001, "importer": 0.001, "issuing_bank": 0.0005, "exporter": 0.001, "advising_bank": 0.0005}

results: list[tuple[bool, str]] = []


def check(ok: bool, msg: str, warn: bool = False) -> bool:
    icon = "✔" if ok else ("!" if warn else "✘")
    print(f"  {icon} {msg}")
    if not warn:
        results.append((ok, msg))
    return ok


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    load_dotenv(ROOT / ".env")
    network = os.environ.get("NETWORK", "sepolia")
    print(f"\nKiểm tra trước demo – mạng {network}\n")

    print("Blockchain")
    t0 = time.time()
    try:
        chain = Chain(network)
        block = chain.w3.eth.block_number
        check(True, f"RPC hoạt động, block {block} ({(time.time() - t0) * 1000:.0f} ms)")
    except Exception as exc:
        check(False, f"Không kết nối được RPC: {exc}")
        return summary()
    check(len(chain.w3.eth.get_code(chain.lc.address)) > 2, f"Contract TradeFinanceLC tồn tại tại {chain.lc.address}")
    gp = chain.gas_price or chain.w3.eth.gas_price
    check(True, f"Giá gas dùng khi gửi: {Web3.from_wei(gp, 'gwei')} gwei")
    base = chain.w3.eth.get_block("latest").get("baseFeePerGas", 0)
    check(gp >= base, f"Giá gas ≥ base fee hiện tại ({Web3.from_wei(base, 'gwei'):.9f} gwei)")

    print("\nVí và vai trò")
    for role in ("admin", *PARTIES):
        try:
            addr = chain.account(role).address
        except KeyError as exc:
            check(False, str(exc))
            continue
        eth = float(Web3.from_wei(chain.eth_balance(addr), "ether"))
        check(eth >= MIN_ETH[role], f"{role:13} {addr[:10]}… ETH {eth:.5f} (cần ≥ {MIN_ETH[role]})")
        if role in PARTIES:
            check(chain.has_role(role, addr), f"{role:13} có role on-chain")
    imp = chain.account("importer").address
    bal = chain.token_balance(imp)
    check(bal >= Web3.to_wei(50000, "ether"), f"Importer có {bal / 1e18:,.0f} TFUSD (đủ mở ít nhất 1 L/C 50.000)")
    check(chain.allowance(imp) >= Web3.to_wei(50000, "ether"), "Importer đã approve cho contract trích token")

    print("\nKhóa RSA")
    keys = KeyStore(ROOT / "keys")
    for p in PARTIES:
        try:
            pk = keys.private_key(p)
            check(True, f"{p:13} fp {fingerprint(pk.public_key())}")
        except Exception as exc:
            check(False, f"{p:13} lỗi khóa: {exc}")

    print("\nIPFS (Pinata)")
    jwt = os.environ.get("PINATA_JWT", "")
    try:
        r = requests.get("https://api.pinata.cloud/data/testAuthentication",
                         headers={"Authorization": f"Bearer {jwt}"}, timeout=20)
        check(r.status_code == 200, f"Pinata JWT hợp lệ (HTTP {r.status_code})")
    except requests.RequestException as exc:
        check(False, f"Không gọi được Pinata: {exc}")
    lc_count = chain.lc_count()
    sample = None
    for i in range(lc_count, 0, -1):
        uri = chain.get_lc(i).encrypted_terms
        if uri.startswith("ipfs://"):
            sample = uri[7:]
            break
    if sample:
        gw = os.environ.get("PINATA_GATEWAY") or "https://gateway.pinata.cloud"
        t0 = time.time()
        try:
            r = requests.get(f"{gw.rstrip('/').removesuffix('/ipfs')}/ipfs/{sample}", timeout=30)
            check(r.status_code == 200, f"Gateway tải được dữ liệu ({r.status_code}, {time.time() - t0:.1f}s)")
        except requests.RequestException as exc:
            check(False, f"Gateway lỗi: {exc}")

    print("\nEtherscan (lịch sử event)")
    try:
        evs = chain.lc_events(lc_count) if lc_count else []
        check(True, f"Đọc được {len(evs)} event của L/C #{lc_count}")
    except Exception as exc:
        check(False, f"Etherscan API lỗi: {exc}")

    summary()


def summary() -> None:
    bad = [m for ok, m in results if not ok]
    print()
    if bad:
        print(f"✘ {len(bad)} mục CHƯA ổn – sửa trước khi demo:")
        for m in bad:
            print(f"   - {m}")
        sys.exit(1)
    print(f"✔ Tất cả {len(results)} mục đều ổn. Sẵn sàng demo.")


if __name__ == "__main__":
    main()
