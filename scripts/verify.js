/**
 * Verify 3 contract trên Etherscan dựa vào deployments/<network>.json.
 * Chạy: npm run verify:sepolia   (cần ETHERSCAN_API_KEY trong .env)
 */
const hre = require("hardhat");
const { loadDeployment } = require("./common");

async function verify(address, constructorArguments) {
  try {
    await hre.run("verify:verify", { address, constructorArguments });
  } catch (err) {
    if (/already verified/i.test(err.message)) {
      console.log(`  ${address} đã được verify trước đó.`);
    } else {
      throw err;
    }
  }
}

async function main() {
  const { contracts } = loadDeployment();
  await verify(contracts.StableToken, []);
  await verify(contracts.BillOfLadingNFT, []);
  await verify(contracts.TradeFinanceLC, [contracts.StableToken, contracts.BillOfLadingNFT]);
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
