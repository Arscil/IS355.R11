const { expect } = require("chai");
const { ethers } = require("hardhat");
const { time } = require("@nomicfoundation/hardhat-network-helpers");

const State = {
  Created: 0,
  Issued: 1,
  Shipped: 2,
  Paid: 3,
  Closed: 4,
  Rejected: 5,
  Cancelled: 6,
};

const DAY = 24 * 3600;

describe("Trade Finance L/C System - Complete Lifecycle & Security Tests", function () {
  let stableToken, blNFT, tradeFinanceLC, lcAddress;
  let admin, importer, issuingBank, exporter, advisingBank, unauthorizedUser;

  const IMPORTER_ROLE = ethers.id("IMPORTER_ROLE");
  const ISSUING_BANK_ROLE = ethers.id("ISSUING_BANK_ROLE");
  const EXPORTER_ROLE = ethers.id("EXPORTER_ROLE");
  const ADVISING_BANK_ROLE = ethers.id("ADVISING_BANK_ROLE");
  const MINTER_ROLE = ethers.id("MINTER_ROLE");

  const LC_AMOUNT = ethers.parseEther("50000"); // 50,000 TFUSD
  const INITIAL_IMPORTER_BALANCE = ethers.parseEther("100000");

  const sampleDocCIDs = [
    "QmXoypizjW3WknFiJnKLwHCnL72vedxjQkDDP1mXWo6uco", // Bill of Lading
    "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx", // Commercial Invoice
    "QmPZ9qBzzyAtRaQQQUZrJ2D1GvF2XjV3VzC5K6L9P2M4A1", // Certificate of Origin
  ];

  // SHA-256 of the original (plaintext) files, as the off-chain app computes them
  const sampleDocHashes = [
    ethers.sha256(ethers.toUtf8Bytes("BILL_OF_LADING_PDF_CONTENT")),
    ethers.sha256(ethers.toUtf8Bytes("COMMERCIAL_INVOICE_PDF_CONTENT")),
    ethers.sha256(ethers.toUtf8Bytes("CERTIFICATE_OF_ORIGIN_PDF_CONTENT")),
  ];

  const blTokenURI = "ipfs://QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG/bl_metadata.json";
  const encryptedTerms = "AES_GCM_ENCRYPTED_PAYLOAD_TERMS_AND_SPECIFICATIONS_DEMO";

  // ---------------------------------------------------------------- helpers
  async function openLC(deadlineOffset = 7 * DAY, amount = LC_AMOUNT) {
    const deadline = (await time.latest()) + deadlineOffset;
    await tradeFinanceLC
      .connect(importer)
      .openLC(issuingBank.address, exporter.address, advisingBank.address, amount, deadline, encryptedTerms);
    return { id: await tradeFinanceLC.getLCCount(), deadline };
  }

  async function openAndIssue(deadlineOffset) {
    const lc = await openLC(deadlineOffset);
    await tradeFinanceLC.connect(issuingBank).approveLC(lc.id);
    return lc;
  }

  async function openIssueAndShip(deadlineOffset) {
    const lc = await openAndIssue(deadlineOffset);
    await tradeFinanceLC
      .connect(exporter)
      .submitDocuments(lc.id, sampleDocCIDs, sampleDocHashes, LC_AMOUNT, blTokenURI);
    return lc;
  }

  beforeEach(async function () {
    [admin, importer, issuingBank, exporter, advisingBank, unauthorizedUser] = await ethers.getSigners();

    stableToken = await (await ethers.getContractFactory("StableToken")).deploy();
    blNFT = await (await ethers.getContractFactory("BillOfLadingNFT")).deploy();
    tradeFinanceLC = await (await ethers.getContractFactory("TradeFinanceLC")).deploy(
      await stableToken.getAddress(),
      await blNFT.getAddress()
    );
    lcAddress = await tradeFinanceLC.getAddress();

    // Only the L/C contract may mint/burn eBL NFTs
    await blNFT.grantRole(MINTER_ROLE, lcAddress);
    await blNFT.revokeRole(MINTER_ROLE, admin.address);

    await tradeFinanceLC.grantRole(IMPORTER_ROLE, importer.address);
    await tradeFinanceLC.grantRole(ISSUING_BANK_ROLE, issuingBank.address);
    await tradeFinanceLC.grantRole(EXPORTER_ROLE, exporter.address);
    await tradeFinanceLC.grantRole(ADVISING_BANK_ROLE, advisingBank.address);

    await stableToken.mint(importer.address, INITIAL_IMPORTER_BALANCE);
    await stableToken.connect(importer).approve(lcAddress, ethers.MaxUint256);
  });

  // ======================================================================
  describe("1. Deployment & Roles Configuration", function () {
    it("should set correct token addresses and initial admin", async function () {
      expect(await tradeFinanceLC.stableToken()).to.equal(await stableToken.getAddress());
      expect(await tradeFinanceLC.blNFT()).to.equal(await blNFT.getAddress());
      expect(await tradeFinanceLC.hasRole(await tradeFinanceLC.DEFAULT_ADMIN_ROLE(), admin.address)).to.be.true;
      expect(await tradeFinanceLC.EXAMINATION_PERIOD()).to.equal(5 * DAY);
    });

    it("should grant appropriate operational roles to parties", async function () {
      expect(await tradeFinanceLC.hasRole(IMPORTER_ROLE, importer.address)).to.be.true;
      expect(await tradeFinanceLC.hasRole(ISSUING_BANK_ROLE, issuingBank.address)).to.be.true;
      expect(await tradeFinanceLC.hasRole(EXPORTER_ROLE, exporter.address)).to.be.true;
      expect(await tradeFinanceLC.hasRole(ADVISING_BANK_ROLE, advisingBank.address)).to.be.true;
      expect(await tradeFinanceLC.hasRole(IMPORTER_ROLE, unauthorizedUser.address)).to.be.false;
    });

    it("should give MINTER_ROLE of the eBL NFT only to the L/C contract", async function () {
      expect(await blNFT.hasRole(MINTER_ROLE, lcAddress)).to.be.true;
      expect(await blNFT.hasRole(MINTER_ROLE, admin.address)).to.be.false;
      await expect(blNFT.mintBL(admin.address, "ipfs://fake")).to.be.revertedWithCustomError(
        blNFT,
        "AccessControlUnauthorizedAccount"
      );
    });

    it("should reject zero addresses in the constructor", async function () {
      const F = await ethers.getContractFactory("TradeFinanceLC");
      await expect(F.deploy(ethers.ZeroAddress, await blNFT.getAddress())).to.be.revertedWith(
        "Invalid stableToken address"
      );
      await expect(F.deploy(await stableToken.getAddress(), ethers.ZeroAddress)).to.be.revertedWith(
        "Invalid blNFT address"
      );
    });

    it("should support ERC721 / AccessControl interfaces on the NFT", async function () {
      expect(await blNFT.supportsInterface("0x80ac58cd")).to.be.true; // ERC721
      expect(await blNFT.supportsInterface("0x7965db0b")).to.be.true; // AccessControl
    });
  });

  // ======================================================================
  describe("2. Happy Path - Complete L/C Lifecycle", function () {
    it("should execute full lifecycle: open -> approve -> present docs -> verify & pay -> close", async function () {
      const deadline = (await time.latest()) + 7 * DAY;

      // Step 1: Open L/C
      await expect(
        tradeFinanceLC
          .connect(importer)
          .openLC(issuingBank.address, exporter.address, advisingBank.address, LC_AMOUNT, deadline, encryptedTerms)
      )
        .to.emit(tradeFinanceLC, "LCOpened")
        .withArgs(1, importer.address, exporter.address, issuingBank.address, advisingBank.address, LC_AMOUNT, deadline);

      let lc = await tradeFinanceLC.getLC(1);
      expect(lc.state).to.equal(State.Created);
      expect(lc.encryptedTerms).to.equal(encryptedTerms);

      // Step 2: Issuing Bank approves -> tokens escrowed
      await expect(tradeFinanceLC.connect(issuingBank).approveLC(1))
        .to.emit(tradeFinanceLC, "LCIssued")
        .withArgs(1, issuingBank.address, LC_AMOUNT);
      expect(await stableToken.balanceOf(lcAddress)).to.equal(LC_AMOUNT);
      expect(await stableToken.balanceOf(importer.address)).to.equal(INITIAL_IMPORTER_BALANCE - LC_AMOUNT);
      expect((await tradeFinanceLC.getLC(1)).state).to.equal(State.Issued);

      // Step 3: Exporter presents 3 documents -> eBL minted into escrow
      await expect(
        tradeFinanceLC.connect(exporter).submitDocuments(1, sampleDocCIDs, sampleDocHashes, LC_AMOUNT, blTokenURI)
      )
        .to.emit(tradeFinanceLC, "LCDocumentsSubmitted")
        .withArgs(1, exporter.address, 1, sampleDocCIDs, sampleDocHashes, LC_AMOUNT);

      lc = await tradeFinanceLC.getLC(1);
      expect(lc.state).to.equal(State.Shipped);
      expect(lc.blNftId).to.equal(1);
      expect(lc.invoiceAmount).to.equal(LC_AMOUNT);
      expect(await tradeFinanceLC.examinationDeadline(1)).to.equal(lc.submittedAt + BigInt(5 * DAY));
      expect(await blNFT.ownerOf(1)).to.equal(lcAddress);
      expect(await blNFT.tokenURI(1)).to.equal(blTokenURI);

      const [storedCIDs, storedHashes] = await tradeFinanceLC.getLCDocuments(1);
      expect(storedCIDs).to.deep.equal(sampleDocCIDs);
      expect(storedHashes).to.deep.equal(sampleDocHashes);

      // Step 4: Advising Bank re-computes hashes from IPFS files and settles
      await expect(tradeFinanceLC.connect(advisingBank).executePayment(1, sampleDocHashes))
        .to.emit(tradeFinanceLC, "LCPaymentExecuted")
        .withArgs(1, advisingBank.address, exporter.address, LC_AMOUNT, 1, importer.address);

      expect(await stableToken.balanceOf(exporter.address)).to.equal(LC_AMOUNT);
      expect(await stableToken.balanceOf(lcAddress)).to.equal(0);
      expect(await blNFT.ownerOf(1)).to.equal(importer.address); // Title transfer
      expect((await tradeFinanceLC.getLC(1)).state).to.equal(State.Paid);

      // Step 5: Close
      await expect(tradeFinanceLC.connect(importer).closeLC(1)).to.emit(tradeFinanceLC, "LCClosed").withArgs(1);
      expect((await tradeFinanceLC.getLC(1)).state).to.equal(State.Closed);
    });

    it("should index L/Cs by party for dashboards", async function () {
      await openLC();
      await openLC();
      expect(await tradeFinanceLC.getLCsByParty(importer.address)).to.deep.equal([1n, 2n]);
      expect(await tradeFinanceLC.getLCsByParty(issuingBank.address)).to.deep.equal([1n, 2n]);
      expect(await tradeFinanceLC.getLCsByParty(exporter.address)).to.deep.equal([1n, 2n]);
      expect(await tradeFinanceLC.getLCsByParty(advisingBank.address)).to.deep.equal([1n, 2n]);
      expect(await tradeFinanceLC.getLCsByParty(unauthorizedUser.address)).to.deep.equal([]);

      expect(await tradeFinanceLC.isParty(1, exporter.address)).to.be.true;
      expect(await tradeFinanceLC.isParty(1, unauthorizedUser.address)).to.be.false;
      expect(await tradeFinanceLC.examinationDeadline(1)).to.equal(0);
    });

    it("should not duplicate the index when one bank is both issuing and advising", async function () {
      await tradeFinanceLC.grantRole(ADVISING_BANK_ROLE, issuingBank.address);
      const deadline = (await time.latest()) + DAY;
      await tradeFinanceLC
        .connect(importer)
        .openLC(issuingBank.address, exporter.address, issuingBank.address, LC_AMOUNT, deadline, encryptedTerms);
      expect(await tradeFinanceLC.getLCsByParty(issuingBank.address)).to.deep.equal([1n]);
    });

    it("should allow any party or admin to close a paid L/C, but not outsiders", async function () {
      const { id } = await openIssueAndShip();
      await tradeFinanceLC.connect(advisingBank).executePayment(id, sampleDocHashes);

      await expect(tradeFinanceLC.connect(unauthorizedUser).closeLC(id)).to.be.revertedWith(
        "Not authorized to close LC"
      );
      await expect(tradeFinanceLC.connect(admin).closeLC(id)).to.emit(tradeFinanceLC, "LCClosed");
    });
  });

  // ======================================================================
  describe("3. Rejection Workflow", function () {
    it("should allow Issuing Bank to reject L/C with reason", async function () {
      const { id } = await openLC();
      const reason = "Credit limit exceeded for the applicant.";

      await expect(tradeFinanceLC.connect(issuingBank).rejectLC(id, reason))
        .to.emit(tradeFinanceLC, "LCRejected")
        .withArgs(id, issuingBank.address, reason);

      const lc = await tradeFinanceLC.getLC(id);
      expect(lc.state).to.equal(State.Rejected);
      expect(lc.rejectReason).to.equal(reason);
      expect(await stableToken.balanceOf(lcAddress)).to.equal(0);

      await expect(tradeFinanceLC.connect(issuingBank).approveLC(id)).to.be.revertedWith(
        "Invalid LC state for this action"
      );
    });

    it("should require a non-empty reject reason and the assigned bank", async function () {
      const { id } = await openLC();
      await expect(tradeFinanceLC.connect(issuingBank).rejectLC(id, "")).to.be.revertedWith("Reject reason required");

      await tradeFinanceLC.grantRole(ISSUING_BANK_ROLE, unauthorizedUser.address);
      await expect(tradeFinanceLC.connect(unauthorizedUser).rejectLC(id, "x")).to.be.revertedWith(
        "Caller is not assigned Issuing Bank for this LC"
      );
    });
  });

  // ======================================================================
  describe("4. Document Examination & Discrepancy Workflow", function () {
    it("should refuse payment when a re-computed hash does not match the presented hash", async function () {
      const { id } = await openIssueAndShip();
      const tampered = ethers.sha256(ethers.toUtf8Bytes("TAMPERED_FILE"));

      await expect(
        tradeFinanceLC.connect(advisingBank).executePayment(id, [tampered, sampleDocHashes[1], sampleDocHashes[2]])
      ).to.be.revertedWith("B/L hash mismatch");
      await expect(
        tradeFinanceLC.connect(advisingBank).executePayment(id, [sampleDocHashes[0], tampered, sampleDocHashes[2]])
      ).to.be.revertedWith("Invoice hash mismatch");
      await expect(
        tradeFinanceLC.connect(advisingBank).executePayment(id, [sampleDocHashes[0], sampleDocHashes[1], tampered])
      ).to.be.revertedWith("C/O hash mismatch");
    });

    it("should reject a presentation whose invoice amount differs from the L/C amount", async function () {
      const { id } = await openAndIssue();
      await expect(
        tradeFinanceLC
          .connect(exporter)
          .submitDocuments(id, sampleDocCIDs, sampleDocHashes, LC_AMOUNT - 1n, blTokenURI)
      ).to.be.revertedWith("Invoice amount does not match LC amount");
    });

    it("should let Advising Bank report discrepancies, burn the eBL and allow re-presentation", async function () {
      const { id } = await openIssueAndShip();
      const note = "Port of loading on B/L differs from L/C terms";

      await expect(tradeFinanceLC.connect(advisingBank).reportDiscrepancy(id, note))
        .to.emit(tradeFinanceLC, "LCDiscrepancyReported")
        .withArgs(id, advisingBank.address, note, 1);

      let lc = await tradeFinanceLC.getLC(id);
      expect(lc.state).to.equal(State.Issued);
      expect(lc.discrepancyCount).to.equal(1);
      expect(lc.discrepancyNote).to.equal(note);
      expect(lc.blNftId).to.equal(0);
      expect(lc.docCIDs[0]).to.equal("");
      await expect(blNFT.ownerOf(1)).to.be.revertedWithCustomError(blNFT, "ERC721NonexistentToken");
      expect(await stableToken.balanceOf(lcAddress)).to.equal(LC_AMOUNT); // funds stay in escrow

      // Exporter re-presents corrected documents -> new eBL #2
      await tradeFinanceLC
        .connect(exporter)
        .submitDocuments(id, sampleDocCIDs, sampleDocHashes, LC_AMOUNT, blTokenURI);
      lc = await tradeFinanceLC.getLC(id);
      expect(lc.state).to.equal(State.Shipped);
      expect(lc.blNftId).to.equal(2);

      await tradeFinanceLC.connect(advisingBank).executePayment(id, sampleDocHashes);
      expect(await blNFT.ownerOf(2)).to.equal(importer.address);
      expect(await stableToken.balanceOf(exporter.address)).to.equal(LC_AMOUNT);
    });

    it("should validate discrepancy reports (note, assigned bank, examination period)", async function () {
      const { id } = await openIssueAndShip();

      await expect(tradeFinanceLC.connect(advisingBank).reportDiscrepancy(id, "")).to.be.revertedWith(
        "Discrepancy note required"
      );

      await tradeFinanceLC.grantRole(ADVISING_BANK_ROLE, unauthorizedUser.address);
      await expect(tradeFinanceLC.connect(unauthorizedUser).reportDiscrepancy(id, "x")).to.be.revertedWith(
        "Caller is not assigned Advising Bank for this LC"
      );
      await expect(tradeFinanceLC.connect(unauthorizedUser).executePayment(id, sampleDocHashes)).to.be.revertedWith(
        "Caller is not assigned Advising Bank for this LC"
      );

      await time.increase(5 * DAY + 1);
      await expect(tradeFinanceLC.connect(advisingBank).reportDiscrepancy(id, "late")).to.be.revertedWith(
        "Examination period has ended"
      );
    });

    it("should let the Exporter claim payment if the bank does not act within the examination period", async function () {
      const { id } = await openIssueAndShip();

      await expect(tradeFinanceLC.connect(exporter).claimPaymentAfterExamination(id)).to.be.revertedWith(
        "Examination period not ended"
      );

      await time.increase(5 * DAY + 1);

      await expect(tradeFinanceLC.connect(exporter).claimPaymentAfterExamination(id))
        .to.emit(tradeFinanceLC, "LCPaymentExecuted")
        .withArgs(id, exporter.address, exporter.address, LC_AMOUNT, 1, importer.address);

      expect(await stableToken.balanceOf(exporter.address)).to.equal(LC_AMOUNT);
      expect(await blNFT.ownerOf(1)).to.equal(importer.address);
      expect((await tradeFinanceLC.getLC(id)).state).to.equal(State.Paid);
    });

    it("should only let the assigned Exporter claim after examination", async function () {
      const { id } = await openIssueAndShip();
      await time.increase(5 * DAY + 1);
      await tradeFinanceLC.grantRole(EXPORTER_ROLE, unauthorizedUser.address);
      await expect(tradeFinanceLC.connect(unauthorizedUser).claimPaymentAfterExamination(id)).to.be.revertedWith(
        "Caller is not assigned Exporter for this LC"
      );
    });
  });

  // ======================================================================
  describe("5. Expiration & Cancellation Workflow", function () {
    let id, deadline;

    beforeEach(async function () {
      ({ id, deadline } = await openAndIssue(3 * DAY));
    });

    it("should revert if Importer tries to cancel before deadline", async function () {
      await expect(tradeFinanceLC.connect(importer).cancelLC(id)).to.be.revertedWith(
        "LC deadline has not expired yet"
      );
    });

    it("should revert if Exporter tries to submit documents after deadline", async function () {
      await time.increaseTo(deadline + 10);
      await expect(
        tradeFinanceLC.connect(exporter).submitDocuments(id, sampleDocCIDs, sampleDocHashes, LC_AMOUNT, blTokenURI)
      ).to.be.revertedWith("LC deadline has expired");
    });

    it("should allow Importer to cancel after deadline and receive full token refund", async function () {
      await time.increaseTo(deadline + 3600);
      const before = await stableToken.balanceOf(importer.address);

      await expect(tradeFinanceLC.connect(importer).cancelLC(id))
        .to.emit(tradeFinanceLC, "LCCancelled")
        .withArgs(id, importer.address, LC_AMOUNT);

      expect(await stableToken.balanceOf(importer.address)).to.equal(before + LC_AMOUNT);
      expect(await stableToken.balanceOf(lcAddress)).to.equal(0);
      expect((await tradeFinanceLC.getLC(id)).state).to.equal(State.Cancelled);
    });

    it("should only let the Importer of this L/C cancel it", async function () {
      await tradeFinanceLC.grantRole(IMPORTER_ROLE, unauthorizedUser.address);
      await time.increaseTo(deadline + 1);
      await expect(tradeFinanceLC.connect(unauthorizedUser).cancelLC(id)).to.be.revertedWith(
        "Caller is not the Importer of this LC"
      );
    });

    it("should allow cancellation after a discrepancy if the deadline then passes", async function () {
      await tradeFinanceLC
        .connect(exporter)
        .submitDocuments(id, sampleDocCIDs, sampleDocHashes, LC_AMOUNT, blTokenURI);
      await tradeFinanceLC.connect(advisingBank).reportDiscrepancy(id, "Invoice description mismatch");
      await time.increaseTo(deadline + 1);
      await tradeFinanceLC.connect(importer).cancelLC(id);
      expect((await tradeFinanceLC.getLC(id)).state).to.equal(State.Cancelled);
      expect(await stableToken.balanceOf(importer.address)).to.equal(INITIAL_IMPORTER_BALANCE);
    });
  });

  // ======================================================================
  describe("6. Role-Based Access Control (RBAC) & Input Constraints", function () {
    let deadline;

    beforeEach(async function () {
      deadline = (await time.latest()) + 7 * DAY;
    });

    it("should prevent unauthorized accounts from opening L/C", async function () {
      await expect(
        tradeFinanceLC
          .connect(unauthorizedUser)
          .openLC(issuingBank.address, exporter.address, advisingBank.address, LC_AMOUNT, deadline, encryptedTerms)
      ).to.be.revertedWithCustomError(tradeFinanceLC, "AccessControlUnauthorizedAccount");
    });

    it("should validate amount, deadline, terms and party addresses when opening L/C", async function () {
      const open = (ib, ex, ab, amount, dl, terms) =>
        tradeFinanceLC.connect(importer).openLC(ib, ex, ab, amount, dl, terms);
      const I = issuingBank.address;
      const E = exporter.address;
      const A = advisingBank.address;
      const Z = ethers.ZeroAddress;

      await expect(open(I, E, A, 0, deadline, encryptedTerms)).to.be.revertedWith("LC amount must be greater than zero");
      await expect(open(I, E, A, LC_AMOUNT, (await time.latest()) - 100, encryptedTerms)).to.be.revertedWith(
        "Deadline must be in the future"
      );
      await expect(open(Z, E, A, LC_AMOUNT, deadline, encryptedTerms)).to.be.revertedWith("Invalid issuing bank");
      await expect(open(I, Z, A, LC_AMOUNT, deadline, encryptedTerms)).to.be.revertedWith("Invalid exporter");
      await expect(open(I, E, Z, LC_AMOUNT, deadline, encryptedTerms)).to.be.revertedWith("Invalid advising bank");
      await expect(open(I, E, A, LC_AMOUNT, deadline, "")).to.be.revertedWith("Encrypted terms required");
      await expect(open(E, E, A, LC_AMOUNT, deadline, encryptedTerms)).to.be.revertedWith(
        "Target is not an Issuing Bank"
      );
      await expect(open(I, A, A, LC_AMOUNT, deadline, encryptedTerms)).to.be.revertedWith("Target is not an Exporter");
      await expect(open(I, E, I, LC_AMOUNT, deadline, encryptedTerms)).to.be.revertedWith(
        "Target is not an Advising Bank"
      );

      await tradeFinanceLC.grantRole(EXPORTER_ROLE, importer.address);
      await expect(open(I, importer.address, A, LC_AMOUNT, deadline, encryptedTerms)).to.be.revertedWith(
        "Importer and Exporter must differ"
      );
    });

    it("should prevent wrong issuing bank from approving an L/C assigned to another bank", async function () {
      await tradeFinanceLC.grantRole(ISSUING_BANK_ROLE, unauthorizedUser.address);
      const { id } = await openLC();
      await expect(tradeFinanceLC.connect(unauthorizedUser).approveLC(id)).to.be.revertedWith(
        "Caller is not assigned Issuing Bank for this LC"
      );
    });

    it("should give clear errors when the Importer lacks allowance or balance", async function () {
      const { id } = await openLC();
      await stableToken.connect(importer).approve(lcAddress, 0);
      await expect(tradeFinanceLC.connect(issuingBank).approveLC(id)).to.be.revertedWith(
        "Importer allowance insufficient"
      );

      await stableToken.connect(importer).approve(lcAddress, ethers.MaxUint256);
      await stableToken.connect(importer).transfer(unauthorizedUser.address, INITIAL_IMPORTER_BALANCE);
      await expect(tradeFinanceLC.connect(issuingBank).approveLC(id)).to.be.revertedWith(
        "Importer balance insufficient"
      );
    });

    it("should not approve an L/C whose deadline has already passed", async function () {
      const { id, deadline: dl } = await openLC(DAY);
      await time.increaseTo(dl + 1);
      await expect(tradeFinanceLC.connect(issuingBank).approveLC(id)).to.be.revertedWith("LC deadline has expired");
    });

    it("should prevent non-exporter and wrong exporter from submitting documents", async function () {
      const { id } = await openAndIssue();
      await expect(
        tradeFinanceLC
          .connect(unauthorizedUser)
          .submitDocuments(id, sampleDocCIDs, sampleDocHashes, LC_AMOUNT, blTokenURI)
      ).to.be.revertedWithCustomError(tradeFinanceLC, "AccessControlUnauthorizedAccount");

      await tradeFinanceLC.grantRole(EXPORTER_ROLE, unauthorizedUser.address);
      await expect(
        tradeFinanceLC
          .connect(unauthorizedUser)
          .submitDocuments(id, sampleDocCIDs, sampleDocHashes, LC_AMOUNT, blTokenURI)
      ).to.be.revertedWith("Caller is not assigned Exporter for this LC");
    });

    it("should enforce all 3 CIDs, all 3 hashes and the eBL URI", async function () {
      const { id } = await openAndIssue();
      const submit = (cids, hashes, uri = blTokenURI) =>
        tradeFinanceLC.connect(exporter).submitDocuments(id, cids, hashes, LC_AMOUNT, uri);
      const [c0, c1, c2] = sampleDocCIDs;
      const [h0, h1, h2] = sampleDocHashes;
      const Z = ethers.ZeroHash;

      await expect(submit(["", c1, c2], sampleDocHashes)).to.be.revertedWith("Missing B/L CID");
      await expect(submit([c0, "", c2], sampleDocHashes)).to.be.revertedWith("Missing Invoice CID");
      await expect(submit([c0, c1, ""], sampleDocHashes)).to.be.revertedWith("Missing C/O CID");
      await expect(submit(sampleDocCIDs, [Z, h1, h2])).to.be.revertedWith("Missing B/L hash");
      await expect(submit(sampleDocCIDs, [h0, Z, h2])).to.be.revertedWith("Missing Invoice hash");
      await expect(submit(sampleDocCIDs, [h0, h1, Z])).to.be.revertedWith("Missing C/O hash");
      await expect(submit(sampleDocCIDs, sampleDocHashes, "")).to.be.revertedWith("Missing eBL metadata URI");
    });

    it("should prevent unauthorized callers from executing payment", async function () {
      const { id } = await openIssueAndShip();
      await expect(
        tradeFinanceLC.connect(unauthorizedUser).executePayment(id, sampleDocHashes)
      ).to.be.revertedWithCustomError(tradeFinanceLC, "AccessControlUnauthorizedAccount");
    });

    it("should prevent state skips (e.g. paying before shipment, cancelling a shipped L/C)", async function () {
      const { id, deadline: dl } = await openAndIssue();
      await expect(tradeFinanceLC.connect(advisingBank).executePayment(id, sampleDocHashes)).to.be.revertedWith(
        "Invalid LC state for this action"
      );
      await expect(tradeFinanceLC.connect(importer).closeLC(id)).to.be.revertedWith("Invalid LC state for this action");

      await tradeFinanceLC
        .connect(exporter)
        .submitDocuments(id, sampleDocCIDs, sampleDocHashes, LC_AMOUNT, blTokenURI);
      await time.increaseTo(dl + 1);
      await expect(tradeFinanceLC.connect(importer).cancelLC(id)).to.be.revertedWith("Invalid LC state for this action");
    });

    it("should revert view functions for non-existent L/Cs", async function () {
      await expect(tradeFinanceLC.getLC(99)).to.be.revertedWith("LC does not exist");
      await expect(tradeFinanceLC.getLCDocuments(99)).to.be.revertedWith("LC does not exist");
      await expect(tradeFinanceLC.isParty(99, importer.address)).to.be.revertedWith("LC does not exist");
      await expect(tradeFinanceLC.examinationDeadline(99)).to.be.revertedWith("LC does not exist");
      await expect(tradeFinanceLC.connect(issuingBank).approveLC(99)).to.be.revertedWith("LC does not exist");
    });
  });

  // ======================================================================
  describe("7. Token & NFT Safety", function () {
    it("should only accept eBL NFTs from the configured contract", async function () {
      const other = await (await ethers.getContractFactory("BillOfLadingNFT")).deploy();
      await expect(other.mintBL(lcAddress, "ipfs://x")).to.be.revertedWith("Unsupported NFT");
    });

    it("should not let a minter burn an eBL it does not hold", async function () {
      const { id } = await openIssueAndShip();
      await tradeFinanceLC.connect(advisingBank).executePayment(id, sampleDocHashes);
      // admin grants itself MINTER_ROLE again and tries to burn the Importer's eBL
      await blNFT.grantRole(MINTER_ROLE, admin.address);
      await expect(blNFT.burnBL(1)).to.be.revertedWith("Caller does not hold this eBL");
      expect(await blNFT.ownerOf(1)).to.equal(importer.address);
    });

    it("should restrict StableToken minting to MINTER_ROLE", async function () {
      await expect(
        stableToken.connect(unauthorizedUser).mint(unauthorizedUser.address, 1)
      ).to.be.revertedWithCustomError(stableToken, "AccessControlUnauthorizedAccount");
    });
  });
});
