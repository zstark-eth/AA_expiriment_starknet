
import { config as loadEnv } from "dotenv";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  Account,
  ec,
  RpcProvider,
} from "starknet";

import { MultiSigDeploySigner } from "./multisig-deploy-signer.js";

// ------------------------------------------------------------
// Paths and configuration
// ------------------------------------------------------------

const currentDir = dirname(fileURLToPath(import.meta.url));
const deploymentDir = dirname(currentDir);

const envResult = loadEnv({
  path: join(deploymentDir, ".env.sepolia"),
  override: true,
});

if (envResult.error) {
  throw new Error(
    `Cannot load .env.sepolia: ${envResult.error.message}`
  );
}

function required(name: string): string {
  const value = process.env[name];

  if (!value) {
    throw new Error(`Missing environment variable: ${name}`);
  }

  return value;
}

const mode = process.argv[2] ?? "preflight";

if (!["preflight", "execute"].includes(mode)) {
  throw new Error("Mode must be preflight or execute");
}

// ------------------------------------------------------------
// Constants and helpers
// ------------------------------------------------------------

const SEPOLIA_CHAIN_ID = "0x534e5f5345504f4c4941";

const OFFICIAL_SEPOLIA_STRK =
  "0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d";

const MAX_U256 = (1n << 256n) - 1n;

function formatStrk(value: bigint): string {
  const whole = value / 10n ** 18n;
  const fraction = (value % 10n ** 18n)
    .toString()
    .padStart(18, "0")
    .slice(0, 6);

  return `${whole}.${fraction} STRK`;
}

function getFeeBudget(
  estimate: { overall_fee: bigint; unit: string }
): bigint {
  if (estimate.unit !== "FRI") {
    throw new Error(
      `Expected FRI fee, received ${estimate.unit}`
    );
  }

  if (estimate.overall_fee <= 0n) {
    throw new Error("Invalid fee estimate");
  }

  // Additional 20% balance reserve.
  return (estimate.overall_fee * 120n + 99n) / 100n;
}

// ------------------------------------------------------------
// Read STRK balance
// ------------------------------------------------------------

async function getStrkBalance(
  provider: RpcProvider,
  token: string,
  address: string
): Promise<bigint> {
  const result = await provider.callContract({
    contractAddress: token,
    entrypoint: "balance_of",
    calldata: [address],
  });

  if (result.length !== 2) {
    throw new Error("Invalid STRK balance response");
  }

  const low = BigInt(result[0]);
  const high = BigInt(result[1]);

  const maxU128 = (1n << 128n) - 1n;

  if (
    low < 0n || low > maxU128 ||
    high < 0n || high > maxU128
  ) {
    throw new Error("Invalid STRK u256 balance");
  }

  return low + (high << 128n);
}

// ------------------------------------------------------------
// Load and verify Sepolia owner keys
// ------------------------------------------------------------

type OwnerFile = {
  owners?: Array<{
    privateKey?: unknown;
    publicKey?: unknown;
  }>;
  threshold?: unknown;
};

function loadSepoliaOwners(): {
  privateKeys: string[];
  publicKeys: string[];
  threshold: number;
} {
  const ownerFile = JSON.parse(
    readFileSync(
      join(deploymentDir, "sepolia-owner-keys.json"),
      "utf8"
    )
  ) as OwnerFile;

  if (
    !Array.isArray(ownerFile.owners) ||
    ownerFile.owners.length === 0 ||
    typeof ownerFile.threshold !== "number" ||
    !Number.isInteger(ownerFile.threshold)
  ) {
    throw new Error("Invalid Sepolia owner key file");
  }

  const privateKeys: string[] = [];
  const publicKeys: string[] = [];

  for (const owner of ownerFile.owners) {
    if (
      typeof owner.privateKey !== "string" ||
      typeof owner.publicKey !== "string"
    ) {
      throw new Error("Invalid owner entry");
    }

    const derivedPublicKey = ec.starkCurve.getStarkKey(
      owner.privateKey
    );

    if (
      BigInt(derivedPublicKey) !== BigInt(owner.publicKey)
    ) {
      throw new Error("Owner public/private key mismatch");
    }

    privateKeys.push(owner.privateKey);
    publicKeys.push(BigInt(derivedPublicKey).toString());
  }

  if (
    new Set(publicKeys).size !== publicKeys.length
  ) {
    throw new Error("Duplicate owner keys");
  }

  return {
    privateKeys,
    publicKeys,
    threshold: ownerFile.threshold,
  };
}

// ------------------------------------------------------------
// Wait for successful execution
// ------------------------------------------------------------

async function waitForSuccessfulTransaction(
  provider: RpcProvider,
  transactionHash: string
) {
  const receipt = await provider.waitForTransaction(
    transactionHash
  );

  const receiptInfo = receipt as unknown as {
    execution_status?: string;
    isSuccess?: () => boolean;
  };

  const succeeded =
    typeof receiptInfo.isSuccess === "function"
      ? receiptInfo.isSuccess()
      : receiptInfo.execution_status === "SUCCEEDED";

  if (!succeeded) {
    throw new Error(
      `Invoke transaction was not successful: ${JSON.stringify(receipt)}`
    );
  }

  return receipt;
}

// ------------------------------------------------------------
// Main
// ------------------------------------------------------------

async function main() {
  // ----------------------------------------------------------
  // Configuration
  // ----------------------------------------------------------

  if (required("NETWORK") !== "sepolia") {
    throw new Error("Expected NETWORK=sepolia");
  }

  const rpcUrl = required("RPC_URL");
  const feeToken = required("FEE_TOKEN_ADDRESS");

  const accountAddress = required("AA_ADDRESS");
  const expectedClassHash = required("EXPECTED_CLASS_HASH");
  const recipient = required("RECIPIENT_ADDRESS");

  const amount = BigInt(
    required("TRANSFER_AMOUNT_BASE_UNITS")
  );

  const expectedThreshold = Number(required("THRESHOLD"));

  if (
    BigInt(feeToken) !== BigInt(OFFICIAL_SEPOLIA_STRK)
  ) {
    throw new Error("Incorrect Sepolia STRK token address");
  }

  if (new URL(rpcUrl).protocol !== "https:") {
    throw new Error("Sepolia requires HTTPS RPC");
  }

  if (
    !Number.isSafeInteger(expectedThreshold) ||
    expectedThreshold < 1
  ) {
    throw new Error("Invalid threshold configuration");
  }

  if (amount <= 0n || amount > MAX_U256) {
    throw new Error("Invalid transfer amount");
  }

  if (
    BigInt(accountAddress) === BigInt(recipient) ||
    BigInt(recipient) === 0n
  ) {
    throw new Error("Invalid recipient address");
  }

  // ----------------------------------------------------------
  // Provider and network verification
  // ----------------------------------------------------------

  const provider = new RpcProvider({
    nodeUrl: rpcUrl,
  });

  const chainId = await provider.getChainId();

  if (BigInt(chainId) !== BigInt(SEPOLIA_CHAIN_ID)) {
    throw new Error("Wrong Starknet network");
  }

  console.log("Network: Sepolia");
  console.log("Chain ID:", chainId);
  console.log("Mode:", mode);

  // ----------------------------------------------------------
  // Verify deployed AA
  // ----------------------------------------------------------

  const deployedClassHash = await provider.getClassHashAt(
    accountAddress
  );

  if (
    BigInt(deployedClassHash) !== BigInt(expectedClassHash)
  ) {
    throw new Error("AA class hash mismatch");
  }

  const thresholdResult = await provider.callContract({
    contractAddress: accountAddress,
    entrypoint: "get_threshold",
    calldata: [],
  });

  if (thresholdResult.length !== 1) {
    throw new Error("Invalid threshold response");
  }

  const deployedThreshold = BigInt(thresholdResult[0]);

  if (deployedThreshold !== BigInt(expectedThreshold)) {
    throw new Error("AA threshold mismatch");
  }

  // ----------------------------------------------------------
  // Verify owners against deployed storage
  // ----------------------------------------------------------

  const owners = loadSepoliaOwners();

  if (owners.threshold !== expectedThreshold) {
    throw new Error("Owner file threshold mismatch");
  }

  const ownersResult = await provider.callContract({
    contractAddress: accountAddress,
    entrypoint: "get_public_keys_arr",
    calldata: [],
  });

  if (ownersResult.length === 0) {
    throw new Error("Empty owners response");
  }

  const ownerCount = Number(BigInt(ownersResult[0]));

  if (
    ownerCount !== owners.publicKeys.length ||
    ownersResult.length !== ownerCount + 1
  ) {
    throw new Error("Deployed owner count mismatch");
  }

  for (let i = 0; i < ownerCount; i++) {
    if (
      BigInt(ownersResult[i + 1]) !==
      BigInt(owners.publicKeys[i])
    ) {
      throw new Error(`Owner mismatch at index ${i}`);
    }
  }

  console.log("AA address:", accountAddress);
  console.log("Class hash:", deployedClassHash);
  console.log("Threshold:", deployedThreshold.toString());
  console.log("Owners verified:", ownerCount);

  // ----------------------------------------------------------
  // Construct multisig account
  // ----------------------------------------------------------

  const account = new Account({
    provider,
    address: accountAddress,
    signer: new MultiSigDeploySigner(owners.privateKeys),
  });

  // ----------------------------------------------------------
  // Prepare transfer
  // ----------------------------------------------------------

  const mask128 = (1n << 128n) - 1n;

  const low = amount & mask128;
  const high = amount >> 128n;

  const transferCall = {
    contractAddress: feeToken,
    entrypoint: "transfer",
    calldata: [
      recipient,
      low.toString(),
      high.toString(),
    ],
  };

  // ----------------------------------------------------------
  // Read balances
  // ----------------------------------------------------------

  const senderBefore = await getStrkBalance(
    provider,
    feeToken,
    accountAddress
  );

  const recipientBefore = await getStrkBalance(
    provider,
    feeToken,
    recipient
  );

  console.log("\n--- Balances before transfer ---");
  console.log("AA:", formatStrk(senderBefore));
  console.log("Recipient:", formatStrk(recipientBefore));
  console.log("Transfer amount:", formatStrk(amount));

  // ----------------------------------------------------------
  // Estimate Invoke V3 with validation enabled
  // ----------------------------------------------------------

  console.log("\n--- Invoke V3 fee estimation ---");

  const feeEstimate = await account.estimateInvokeFee(
    transferCall,
    {
      version: "0x3",
      skipValidate: false,
    }
  );

  const feeBudget = getFeeBudget(feeEstimate);

  console.log(
    "Estimated fee:",
    formatStrk(feeEstimate.overall_fee)
  );

  console.log(
    "Fee budget (+20%):",
    formatStrk(feeBudget)
  );

  console.log("Fee unit:", feeEstimate.unit);

  console.log("\n--- Resource bounds ---");

  console.dir(feeEstimate.resourceBounds, {
    depth: null,
  });

  // ----------------------------------------------------------
  // Check sufficient balance
  // ----------------------------------------------------------

  const requiredBalance = amount + feeBudget;

  console.log("\n--- Balance preflight ---");
  console.log("Available:", formatStrk(senderBefore));
  console.log("Required:", formatStrk(requiredBalance));

  if (senderBefore < requiredBalance) {
    throw new Error(
      "AA has insufficient STRK for transfer and fee reserve"
    );
  }

  if (mode === "preflight") {
    console.log("\nINVOKE PRE-FLIGHT PASSED");
    console.log("Both owners verified.");
    console.log("AA class hash verified.");
    console.log("Threshold verified.");
    console.log("Invoke V3 fee estimated with validation.");
    console.log("Sufficient STRK balance.");
    console.log("No transaction was submitted.");
    return;
  }

  // ----------------------------------------------------------
  // Execute real Invoke V3
  // ----------------------------------------------------------

  console.log("\n--- Sending Invoke V3 ---");

  const tx = await account.execute(
    transferCall,
    {
      version: "0x3",
      resourceBounds: feeEstimate.resourceBounds,
      skipValidate: false,
    }
  );

  console.log("Invoke transaction:", tx.transaction_hash);

  await waitForSuccessfulTransaction(
    provider,
    tx.transaction_hash
  );

  // ----------------------------------------------------------
  // Verify balances after execution
  // ----------------------------------------------------------

  const senderAfter = await getStrkBalance(
    provider,
    feeToken,
    accountAddress
  );

  const recipientAfter = await getStrkBalance(
    provider,
    feeToken,
    recipient
  );

  if (recipientAfter !== recipientBefore + amount) {
    throw new Error(
      "Recipient balance does not match expected transfer"
    );
  }

  if (senderAfter >= senderBefore) {
    throw new Error("AA balance did not decrease");
  }

  if (senderBefore - senderAfter < amount) {
    throw new Error("Unexpected AA balance change");
  }

  console.log("\n====================================");
  console.log("INVOKE SUCCESSFUL");
  console.log("====================================");

  console.log("AA balance after:", formatStrk(senderAfter));
  console.log("Recipient balance after:", formatStrk(recipientAfter));
  console.log(
    "AA total balance decrease:",
    formatStrk(senderBefore - senderAfter)
  );
  console.log("Transferred:", formatStrk(amount));
}

main().catch((error) => {
  console.error("\nInteraction failed:");
  console.error(error);
  process.exitCode = 1;
});
