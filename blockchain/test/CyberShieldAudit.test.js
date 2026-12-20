const { expect } = require("chai");
const { ethers } = require("hardhat");

describe("CyberShieldAudit", function () {
  async function deployFixture() {
    const [owner, analyst] = await ethers.getSigners();
    const Factory = await ethers.getContractFactory("CyberShieldAudit");
    const contract = await Factory.deploy();
    await contract.waitForDeployment();
    return { contract, owner, analyst };
  }

  it("records a SHA-256 alert hash and emits AlertHashRecorded", async function () {
    const { contract, owner } = await deployFixture();
    const alertId = "ALT-20261201-0001";
    const alertHash = ethers.sha256(ethers.toUtf8Bytes('{"alert_id":"ALT-20261201-0001"}'));

    await expect(contract.recordAlertHash(alertId, alertHash))
      .to.emit(contract, "AlertHashRecorded");

    const record = await contract.getAlertRecord(alertId);
    expect(record.alertHash).to.equal(alertHash);
    expect(record.recorder).to.equal(owner.address);
    expect(record.exists).to.equal(true);
    expect(await contract.getRecordedCount()).to.equal(1n);
    expect(await contract.getAlertIdAt(0)).to.equal(alertId);
  });

  it("rejects duplicate alert IDs to prevent silent overwriting", async function () {
    const { contract } = await deployFixture();
    const alertId = "ALT-DUP-001";
    const hash1 = ethers.sha256(ethers.toUtf8Bytes("original"));
    const hash2 = ethers.sha256(ethers.toUtf8Bytes("tampered"));

    await contract.recordAlertHash(alertId, hash1);
    await expect(contract.recordAlertHash(alertId, hash2)).to.be.revertedWith(
      "Alert hash already recorded"
    );
  });

  it("verifies integrity as true for matching hash and false for tampered hash", async function () {
    const { contract } = await deployFixture();
    const alertId = "ALT-VERIFY-001";
    const originalHash = ethers.sha256(ethers.toUtf8Bytes('{"severity":"HIGH"}'));
    const tamperedHash = ethers.sha256(ethers.toUtf8Bytes('{"severity":"LOW"}'));

    await contract.recordAlertHash(alertId, originalHash);

    const [validTrue, storedTrue, existsTrue] = await contract.verifyIntegrity(
      alertId,
      originalHash
    );
    expect(existsTrue).to.equal(true);
    expect(storedTrue).to.equal(originalHash);
    expect(validTrue).to.equal(true);

    const [validFalse, storedFalse, existsFalse] = await contract.verifyIntegrity(
      alertId,
      tamperedHash
    );
    expect(existsFalse).to.equal(true);
    expect(storedFalse).to.equal(originalHash);
    expect(validFalse).to.equal(false);
  });

  it("returns exists=false for unknown alert IDs", async function () {
    const { contract } = await deployFixture();
    const someHash = ethers.sha256(ethers.toUtf8Bytes("missing"));
    const [isValid, storedHash, exists] = await contract.verifyIntegrity("UNKNOWN", someHash);
    expect(isValid).to.equal(false);
    expect(exists).to.equal(false);
    expect(storedHash).to.equal(ethers.ZeroHash);
  });
});
