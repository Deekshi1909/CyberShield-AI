const fs = require("fs");
const path = require("path");
const hre = require("hardhat");

async function main() {
  const [deployer] = await hre.ethers.getSigners();
  console.log("Deploying CyberShieldAudit with account:", deployer.address);

  const CyberShieldAudit = await hre.ethers.getContractFactory("CyberShieldAudit");
  const contract = await CyberShieldAudit.deploy();
  await contract.waitForDeployment();

  const address = await contract.getAddress();
  const deployTx = contract.deploymentTransaction();
  const receipt = deployTx ? await deployTx.wait() : null;

  console.log("CyberShieldAudit deployed to:", address);
  if (receipt) {
    console.log("Deployment tx hash:", receipt.hash, "block:", receipt.blockNumber);
  }

  const artifact = await hre.artifacts.readArtifact("CyberShieldAudit");
  const deploymentsDir = path.join(__dirname, "..", "deployments");
  fs.mkdirSync(deploymentsDir, { recursive: true });

  const deploymentInfo = {
    contractName: "CyberShieldAudit",
    address,
    network: hre.network.name,
    chainId: Number((await hre.ethers.provider.getNetwork()).chainId),
    deployer: deployer.address,
    txHash: receipt ? receipt.hash : null,
    blockNumber: receipt ? receipt.blockNumber : null,
    deployedAt: new Date().toISOString(),
    abi: artifact.abi,
  };

  const outPath = path.join(deploymentsDir, "CyberShieldAudit.json");
  fs.writeFileSync(outPath, JSON.stringify(deploymentInfo, null, 2));
  console.log("Saved deployment artifact to:", outPath);
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
