/**
 * Chạy kịch bản demo trên mạng đã deploy, lưu tx hash làm bằng chứng "test trên testnet".
 *
 *  Kịch bản A – Luồng chuẩn: open -> approve (escrow) -> submit docs (mint eBL) -> verify & pay -> close
 *  Kịch bản B – Sai lệch chứng từ: present -> reportDiscrepancy (burn eBL) -> present lại -> pay
 *  Kịch bản C – Từ chối: open -> rejectLC
 *  Kịch bản D – Quá hạn: open (hạn ngắn) -> approve -> chờ hết hạn -> cancelLC (hoàn tiền)
 *  Kiểm tra RBAC: gọi thử (staticCall, không tốn gas) bằng ví sai vai trò, phải bị từ chối.
 *
 * Chạy: npm run demo:sepolia  (hoặc demo:local)
 * Bỏ kịch bản D (mất ~3 phút trên Sepolia): đặt DEMO_SKIP_CANCEL=1
 */
const path = require("path");
const { ethers, network } = require("hardhat");
const { DEPLOY_DIR, loadDeployment, saveJson, getRoleSigners, isLive, explorerTx } = require("./common");

const CONFIRMATIONS = isLive() ? 1 : 1;
const LC_AMOUNT = ethers.parseEther("50000");
const results = [];

function sha256Of(text) {
  return ethers.sha256(ethers.toUtf8Bytes(text));
}

// Dữ liệu mẫu; ở GĐ5 sẽ thay bằng CID/hash thật của 3 file PDF trên IPFS
function sampleDocs(tag) {
  const contents = [`BILL_OF_LADING ${tag}`, `COMMERCIAL_INVOICE ${tag}`, `CERTIFICATE_OF_ORIGIN ${tag}`];
  return {
    cids: [`demo-bl-${tag}`, `demo-invoice-${tag}`, `demo-co-${tag}`],
    hashes: contents.map(sha256Of),
    uri: `ipfs://demo-ebl-metadata-${tag}.json`,
  };
}

async function step(scenario, label, txPromise) {
  const tx = await txPromise;
  const receipt = await tx.wait(CONFIRMATIONS);
  console.log(`  ✔ ${label}  gas=${receipt.gasUsed}  ${explorerTx(tx.hash)}`);
  results.push({ scenario, step: label, txHash: tx.hash, gasUsed: receipt.gasUsed.toString() });
  return receipt;
}

async function expectRevert(label, callPromise) {
  try {
    await callPromise;
    throw new Error(`KHÔNG bị từ chối: ${label}`);
  } catch (err) {
    if (err.message.startsWith("KHÔNG bị từ chối")) throw err;
    const raw = err.reason || err.shortMessage || err.message.split("\n")[0];
    const m = raw.match(/reverted with (?:reason string|custom error) '([^'(]+)/);
    const reason = m ? m[1] : raw;
    console.log(`  ✔ bị từ chối đúng: ${label} -> ${reason}`);
    results.push({ scenario: "RBAC", step: label, reverted: true, reason });
  }
}

async function nextLcId(lc, receipt) {
  const ev = receipt.logs.map((l) => lc.interface.parseLog(l)).find((e) => e && e.name === "LCOpened");
  return ev.args.lcId;
}

async function openLC(lc, s, deadlineSeconds, terms) {
  const now = (await ethers.provider.getBlock("latest")).timestamp;
  return lc
    .connect(s.importer)
    .openLC(s.issuingBank.address, s.exporter.address, s.advisingBank.address, LC_AMOUNT, now + deadlineSeconds, terms);
}

async function main() {
  const dep = loadDeployment();
  const s = await getRoleSigners(ethers);
  const lc = await ethers.getContractAt("TradeFinanceLC", dep.contracts.TradeFinanceLC);
  const token = await ethers.getContractAt("StableToken", dep.contracts.StableToken);
  const nft = await ethers.getContractAt("BillOfLadingNFT", dep.contracts.BillOfLadingNFT);
  const fmt = async (addr) => ethers.formatEther(await token.balanceOf(addr));

  console.log(`\nMạng: ${network.name} | TradeFinanceLC: ${dep.contracts.TradeFinanceLC}\n`);

  // ------------------------------------------------------------ A
  console.log("A) Luồng chuẩn");
  let r = await step("A", "Importer openLC", openLC(lc, s, 7 * 24 * 3600, "AES_GCM_CIPHERTEXT_DEMO_A"));
  const idA = await nextLcId(lc, r);
  await step("A", `IssuingBank approveLC #${idA} (escrow)`, lc.connect(s.issuingBank).approveLC(idA));
  console.log(`    escrow trong contract: ${await fmt(dep.contracts.TradeFinanceLC)} TFUSD`);
  const docsA = sampleDocs(`A${idA}`);
  await step(
    "A",
    `Exporter submitDocuments #${idA}`,
    lc.connect(s.exporter).submitDocuments(idA, docsA.cids, docsA.hashes, LC_AMOUNT, docsA.uri)
  );
  const nftA = (await lc.getLC(idA)).blNftId;
  await step(
    "A",
    `AdvisingBank executePayment #${idA}`,
    lc.connect(s.advisingBank).executePayment(idA, docsA.hashes)
  );
  console.log(`    Exporter: ${await fmt(s.exporter.address)} TFUSD | chủ eBL #${nftA}: ${await nft.ownerOf(nftA)}`);
  await step("A", `Importer closeLC #${idA}`, lc.connect(s.importer).closeLC(idA));

  // ------------------------------------------------------------ RBAC
  console.log("\nKiểm tra phân quyền (staticCall, không gửi giao dịch)");
  await expectRevert(
    "Exporter tự mở L/C",
    lc.connect(s.exporter).openLC.staticCall(
      s.issuingBank.address, s.exporter.address, s.advisingBank.address, LC_AMOUNT, 9999999999, "x"
    )
  );
  await expectRevert("Importer đóng L/C đã đóng", lc.connect(s.importer).closeLC.staticCall(idA));
  await expectRevert("Admin tự mint eBL giả", nft.connect(s.admin).mintBL.staticCall(s.admin.address, "ipfs://fake"));

  // ------------------------------------------------------------ B
  console.log("\nB) Sai lệch chứng từ rồi nộp lại");
  r = await step("B", "Importer openLC", openLC(lc, s, 7 * 24 * 3600, "AES_GCM_CIPHERTEXT_DEMO_B"));
  const idB = await nextLcId(lc, r);
  await step("B", `IssuingBank approveLC #${idB}`, lc.connect(s.issuingBank).approveLC(idB));
  const wrong = sampleDocs(`B${idB}-wrong`);
  await step(
    "B",
    `Exporter submitDocuments #${idB} (B/L sai)`,
    lc.connect(s.exporter).submitDocuments(idB, wrong.cids, wrong.hashes, LC_AMOUNT, wrong.uri)
  );
  await expectRevert(
    "AdvisingBank trả tiền khi hash file tải về không khớp",
    lc.connect(s.advisingBank).executePayment.staticCall(idB, [sha256Of("tampered"), wrong.hashes[1], wrong.hashes[2]])
  );
  await step(
    "B",
    `AdvisingBank reportDiscrepancy #${idB}`,
    lc.connect(s.advisingBank).reportDiscrepancy(idB, "Port of loading on B/L differs from L/C terms")
  );
  const fixed = sampleDocs(`B${idB}-fixed`);
  await step(
    "B",
    `Exporter submitDocuments #${idB} (đã sửa)`,
    lc.connect(s.exporter).submitDocuments(idB, fixed.cids, fixed.hashes, LC_AMOUNT, fixed.uri)
  );
  await step("B", `AdvisingBank executePayment #${idB}`, lc.connect(s.advisingBank).executePayment(idB, fixed.hashes));

  // ------------------------------------------------------------ C
  console.log("\nC) Ngân hàng từ chối");
  r = await step("C", "Importer openLC", openLC(lc, s, 7 * 24 * 3600, "AES_GCM_CIPHERTEXT_DEMO_C"));
  const idC = await nextLcId(lc, r);
  await step("C", `IssuingBank rejectLC #${idC}`, lc.connect(s.issuingBank).rejectLC(idC, "Insufficient collateral"));

  // ------------------------------------------------------------ D
  if (process.env.DEMO_SKIP_CANCEL === "1") {
    console.log("\nD) Bỏ qua (DEMO_SKIP_CANCEL=1)");
  } else {
    console.log("\nD) Quá hạn -> Importer hủy, nhận lại tiền");
    const window = isLive() ? 180 : 3600;
    r = await step("D", `Importer openLC (hạn ${window}s)`, openLC(lc, s, window, "AES_GCM_CIPHERTEXT_DEMO_D"));
    const idD = await nextLcId(lc, r);
    await step("D", `IssuingBank approveLC #${idD}`, lc.connect(s.issuingBank).approveLC(idD));
    const deadline = (await lc.getLC(idD)).deadline;
    if (isLive()) {
      process.stdout.write("    chờ hết hạn");
      while (BigInt((await ethers.provider.getBlock("latest")).timestamp) <= deadline) {
        process.stdout.write(".");
        await new Promise((res) => setTimeout(res, 15000));
      }
      console.log();
    } else {
      await ethers.provider.send("evm_increaseTime", [window + 1]);
      await ethers.provider.send("evm_mine", []);
    }
    const before = await fmt(s.importer.address);
    await step("D", `Importer cancelLC #${idD}`, lc.connect(s.importer).cancelLC(idD));
    console.log(`    Importer: ${before} -> ${await fmt(s.importer.address)} TFUSD`);
  }

  const out = path.join(DEPLOY_DIR, `${network.name}-demo.json`);
  saveJson(out, { network: network.name, ranAt: new Date().toISOString(), results });
  console.log(`\nHoàn tất. Đã lưu ${path.relative(process.cwd(), out)}`);
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
