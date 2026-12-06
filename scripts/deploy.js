/**
 * Deploy StableToken (ERC-20), BillOfLadingNFT (ERC-721) và TradeFinanceLC, sau đó:
 *  - cấp MINTER_ROLE của NFT cho contract L/C và THU HỒI quyền mint của ví deploy,
 *  - cấp 4 vai trò nghiệp vụ cho 4 ví,
 *  - nạp token TFUSD cho Importer và để Importer approve cho contract L/C,
 *  - ghi địa chỉ + ABI vào thư mục deployments/ (dùng cho DApp Python ở các giai đoạn sau).
 *
 * Chạy: npm run deploy:sepolia   (hoặc deploy:local khi đang chạy `npm run node`)
 */
const fs = require("fs");
const path = require("path");
const hre = require("hardhat");
const { ethers, network } = hre;
const {
  DEPLOY_DIR,
  deploymentFile,
  saveJson,
  getRoleSigners,
  isLive,
  explorerAddress,
  explorerTx,
} = require("./common");

const CONFIRMATIONS = isLive() ? 2 : 1;

async function send(label, txPromise, log) {
  const tx = await txPromise;
  const receipt = await tx.wait(CONFIRMATIONS);
  console.log(`  ✔ ${label}  gas=${receipt.gasUsed}  ${explorerTx(tx.hash)}`);
  log.push({ step: label, txHash: tx.hash, gasUsed: receipt.gasUsed.toString() });
  return receipt;
}

async function deploy(name, args, log) {
  const factory = await ethers.getContractFactory(name);
  const contract = await factory.deploy(...args);
  const tx = contract.deploymentTransaction();
  const receipt = await tx.wait(CONFIRMATIONS);
  const address = await contract.getAddress();
  console.log(`  ✔ ${name} → ${explorerAddress(address)}  gas=${receipt.gasUsed}`);
  log.push({ step: `deploy ${name}`, txHash: tx.hash, gasUsed: receipt.gasUsed.toString() });
  return { contract, address, blockNumber: receipt.blockNumber };
}

async function main() {
  const signers = await getRoleSigners(ethers);
  const { admin, importer, issuingBank, exporter, advisingBank } = signers;
  const chainId = Number((await ethers.provider.getNetwork()).chainId);
  const initialFunds = ethers.parseEther(process.env.INITIAL_IMPORTER_FUNDS || "1000000");

  console.log(`\nMạng: ${network.name} (chainId ${chainId})`);
  for (const [name, s] of Object.entries(signers)) {
    const bal = await ethers.provider.getBalance(s.address);
    console.log(`  ${name.padEnd(13)} ${s.address}  ${ethers.formatEther(bal)} ETH`);
    if (isLive() && bal === 0n) {
      throw new Error(`Ví ${name} chưa có Sepolia ETH, hãy xin từ faucet trước.`);
    }
  }
  console.log();

  const log = [];

  console.log("1) Deploy contracts");
  const token = await deploy("StableToken", [], log);
  const nft = await deploy("BillOfLadingNFT", [], log);
  const lc = await deploy("TradeFinanceLC", [token.address, nft.address], log);

  console.log("2) Cấu hình quyền mint eBL");
  const MINTER_ROLE = await nft.contract.MINTER_ROLE();
  await send("NFT: grant MINTER_ROLE -> TradeFinanceLC", nft.contract.grantRole(MINTER_ROLE, lc.address), log);
  await send("NFT: revoke MINTER_ROLE of deployer", nft.contract.revokeRole(MINTER_ROLE, admin.address), log);

  console.log("3) Cấp vai trò nghiệp vụ");
  const roles = {
    IMPORTER_ROLE: [await lc.contract.IMPORTER_ROLE(), importer.address],
    ISSUING_BANK_ROLE: [await lc.contract.ISSUING_BANK_ROLE(), issuingBank.address],
    EXPORTER_ROLE: [await lc.contract.EXPORTER_ROLE(), exporter.address],
    ADVISING_BANK_ROLE: [await lc.contract.ADVISING_BANK_ROLE(), advisingBank.address],
  };
  for (const [name, [role, addr]] of Object.entries(roles)) {
    await send(`grant ${name} -> ${addr}`, lc.contract.grantRole(role, addr), log);
  }

  console.log("4) Nạp token cho Importer");
  await send(
    `mint ${ethers.formatEther(initialFunds)} TFUSD -> Importer`,
    token.contract.mint(importer.address, initialFunds),
    log
  );
  await send(
    "Importer approve TradeFinanceLC (MaxUint256)",
    token.contract.connect(importer).approve(lc.address, ethers.MaxUint256),
    log
  );

  // ---------------------------------------------------------------- output
  const deployment = {
    network: network.name,
    chainId,
    deployedAt: new Date().toISOString(),
    startBlock: token.blockNumber,
    contracts: {
      StableToken: token.address,
      BillOfLadingNFT: nft.address,
      TradeFinanceLC: lc.address,
    },
    accounts: Object.fromEntries(Object.entries(signers).map(([k, s]) => [k, s.address])),
    transactions: log,
  };
  saveJson(deploymentFile(), deployment);

  const abiDir = path.join(DEPLOY_DIR, "abi");
  fs.mkdirSync(abiDir, { recursive: true });
  for (const name of ["StableToken", "BillOfLadingNFT", "TradeFinanceLC"]) {
    const artifact = await hre.artifacts.readArtifact(name);
    saveJson(path.join(abiDir, `${name}.json`), artifact.abi);
  }

  console.log(`\nĐã lưu ${path.relative(process.cwd(), deploymentFile())} và ABI trong deployments/abi/`);
  if (network.name === "hardhat") {
    console.log("Lưu ý: mạng 'hardhat' mất khi script kết thúc. Dùng `npm run node` + `npm run deploy:local` để giữ lại.");
  }
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
