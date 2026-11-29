
import { config as loadEnv } from "dotenv";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  Account,
  RpcError,
  RpcProvider,
  CallData,
  ec,
  hash,
} from "starknet";

import { MultiSigDeploySigner } from "./multisig-deploy-signer.js";

// ------------------------------------------------------------
// Paths and network selection
// ------------------------------------------------------------

const currentDir = dirname(fileURLToPath(import.meta.url));
const deploymentDir = dirname(currentDir);
const projectRoot = dirname(deploymentDir);

const selectedNetwork = process.argv[2] ?? "devnet";

const runMode = process.argv[3] ?? "preflight";

if (!["preflight", "declare-only", "execute"].includes(runMode)) {
  throw new Error(
    "Invalid mode. Use preflight, declare-only, or execute."
  );
}

if (!["devnet", "sepolia"].includes(selectedNetwork)) {
  throw new Error("Unsupported network. Use devnet or sepolia.");
}

const envFile =
  selectedNetwork === "devnet" ? ".env" : ".env.sepolia";

const envResult = loadEnv({
  path: join(deploymentDir, envFile),
  override: true,
});

if (envResult.error) {
  throw new Error(
    `Cannot load ${envFile}: ${envResult.error.message}`
  );
}

// ------------------------------------------------------------
// Helpers
// ------------------------------------------------------------

function required(name: string): string {
  const value = process.env[name];

  if (!value) {
    throw new Error(`Missing environment variable: ${name}`);
  }

  return value;
}

async function readStrkBalance(
  provider: RpcProvider,
  tokenAddress: string,
  accountAddress: string
): Promise<bigint> {
  const result = await provider.callContract({
    contractAddress: tokenAddress,
    entrypoint: "balance_of",
    calldata: [accountAddress],
  });

  if (result.length !== 2) {
    throw new Error("Unexpected STRK balance response");
  }

  const low = BigInt(result[0]);
  const high = BigInt(result[1]);
  const maxU128 = (1n << 128n) - 1n;

  if (
    low < 0n ||
    low > maxU128 ||
    high < 0n ||
    high > maxU128
  ) {
    throw new Error("Invalid STRK u256 balance response");
  }

  return low + (high << 128n);
}

function getFeeBudget(
  estimate: { overall_fee: bigint; unit: string },
  operation: string
): bigint {
  if (estimate.unit !== "FRI") {
    throw new Error(
      `${operation}: expected FRI fee, received ${estimate.unit}`
    );
  }

  if (estimate.overall_fee < 0n) {
    throw new Error(`${operation}: invalid negative fee estimate`);
  }

  // Additional 20% balance reserve.
  // Does not modify transaction resource bounds.
  return (estimate.overall_fee * 120n + 99n) / 100n;
}

async function isClassDeclared(
  provider: RpcProvider,
  classHash: string
): Promise<boolean> {
  try {
    await provider.getClassByHash(classHash);
    return true;
  } catch (error) {
    if (error instanceof RpcError && error.code === 28) {
      return false;
    }

    throw error;
  }
}

async function getDeployedClassHashOrNull(
  provider: RpcProvider,
  address: string
): Promise<string | null> {
  try {
    return await provider.getClassHashAt(address);
  } catch (error) {
    if (error instanceof RpcError && error.code === 20) {
      return null;
    }

    throw error;
  }
}

async function waitForSuccessfulTransaction(
  provider: RpcProvider,
  transactionHash: string,
  operation: string
): Promise<void> {
  const receipt = await provider.waitForTransaction(transactionHash);

  if (
    "execution_status" in receipt &&
    receipt.execution_status === "REVERTED"
  ) {
    throw new Error(
      `${operation} reverted: ${JSON.stringify(receipt)}`
    );
  }
}

// ------------------------------------------------------------
// Sncast Sepolia Funder
// ------------------------------------------------------------

type SncastAccount = {
  address?: unknown;
  private_key?: unknown;
  public_key?: unknown;
  deployed?: unknown;
  type?: unknown;
};

type SncastAccountStore = Record<
  string,
  Record<string, SncastAccount>
>;

function loadSepoliaFunder(): {
  address: string;
  privateKey: string;
} {
  const accountPath = join(
    homedir(),
    ".starknet_accounts",
    "starknet_open_zeppelin_accounts.json"
  );

  const accounts = JSON.parse(
    readFileSync(accountPath, "utf8")
  ) as SncastAccountStore;

  const funder = accounts["alpha-sepolia"]?.["sepolia_funder"];

  if (
    !funder ||
    typeof funder.address !== "string" ||
    typeof funder.private_key !== "string" ||
    typeof funder.public_key !== "string" ||
    funder.deployed !== true ||
    funder.type !== "open_zeppelin"
  ) {
    throw new Error(
      "Sepolia Funder is missing, undeployed, or has an unexpected account type"
    );
  }

  const derivedPublicKey = ec.starkCurve.getStarkKey(
    funder.private_key
  );

  if (BigInt(derivedPublicKey) !== BigInt(funder.public_key)) {
    throw new Error("Sepolia Funder public/private key mismatch");
  }

  return {
    address: funder.address,
    privateKey: funder.private_key,
  };
}

// ------------------------------------------------------------
// Sepolia multisig owners
// ------------------------------------------------------------

type SepoliaOwnerFile = {
  owners?: Array<{
    privateKey?: unknown;
    publicKey?: unknown;
  }>;
  threshold?: unknown;
};

function loadSepoliaOwners(): {
  privateKeys: string[];
  threshold: number;
} {
  const ownerFile = JSON.parse(
    readFileSync(
      join(deploymentDir, "sepolia-owner-keys.json"),
      "utf8"
    )
  ) as SepoliaOwnerFile;

  const fileThreshold = ownerFile.threshold;

  if (
    !Array.isArray(ownerFile.owners) ||
    ownerFile.owners.length === 0 ||
    typeof fileThreshold !== "number" ||
    !Number.isInteger(fileThreshold)
  ) {
    throw new Error("Invalid Sepolia owner key file");
  }

  const privateKeys = ownerFile.owners.map((owner) => {
    if (
      typeof owner.privateKey !== "string" ||
      typeof owner.publicKey !== "string"
    ) {
      throw new Error("Invalid owner entry in Sepolia key file");
    }

    const derivedPublicKey = ec.starkCurve.getStarkKey(
      owner.privateKey
    );

    if (BigInt(derivedPublicKey) !== BigInt(owner.publicKey)) {
      throw new Error("Sepolia owner public/private key mismatch");
    }

    return owner.privateKey;
  });

  return {
    privateKeys,
    threshold: fileThreshold,
  };
}

// ------------------------------------------------------------
// Main
// ------------------------------------------------------------

async function main() {
  const network = required("NETWORK");

  if (network !== selectedNetwork) {
    throw new Error(
      `Selected network (${selectedNetwork}) does not match .env configuration (${network})`
    );
  }

  const rpcUrl = required("RPC_URL");
  const feeTokenAddress = required("FEE_TOKEN_ADDRESS");
  const addressSalt = required("ACCOUNT_SALT");

  let funderAddress: string;
  let funderPrivateKey: string;
  let ownerPrivateKeys: string[];
  let ownerFileThreshold: number | undefined;

  if (network === "sepolia") {
    const funder = loadSepoliaFunder();

    funderAddress = funder.address;
    funderPrivateKey = funder.privateKey;

    const owners = loadSepoliaOwners();

    ownerPrivateKeys = owners.privateKeys;
    ownerFileThreshold = owners.threshold;
  } else {
    funderAddress = required("FUNDER_ADDRESS");
    funderPrivateKey = required("FUNDER_PRIVATE_KEY");

    ownerPrivateKeys = required("OWNER_PRIVATE_KEYS")
      .split(",")
      .map((key) => key.trim())
      .filter(Boolean);
  }

  const thresholdText = required("THRESHOLD");

  if (!/^\d+$/.test(thresholdText)) {
    throw new Error("THRESHOLD must be an integer");
  }

  const threshold = Number(thresholdText);

  if (
    !Number.isSafeInteger(threshold) ||
    threshold < 1 ||
    threshold > ownerPrivateKeys.length
  ) {
    throw new Error("Invalid multisig threshold");
  }

  if (
    ownerFileThreshold !== undefined &&
    threshold !== ownerFileThreshold
  ) {
    throw new Error(
      "THRESHOLD does not match the Sepolia owner key file"
    );
  }

  if (ownerPrivateKeys.length === 0) {
    throw new Error("No owner private keys supplied");
  }

  // ----------------------------------------------------------
  // Network guards
  // ----------------------------------------------------------

  if (
    network === "sepolia" &&
    BigInt(feeTokenAddress) !==
      BigInt("0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d")
  ) {
    throw new Error("Incorrect Sepolia STRK token address");
  }

  const parsedRpcUrl = new URL(rpcUrl);
  const rpcHost = parsedRpcUrl.hostname.replace(/^\[|\]$/g, "");

  const isLocal = [
    "127.0.0.1",
    "localhost",
    "::1",
  ].includes(rpcHost);

  if ((network === "devnet") !== isLocal) {
    throw new Error("RPC endpoint does not match selected network");
  }

  if (
    network === "sepolia" &&
    parsedRpcUrl.protocol !== "https:"
  ) {
    throw new Error("Remote networks require HTTPS RPC");
  }

  const provider = new RpcProvider({
    nodeUrl: rpcUrl,
  });

  const actualChainId = await provider.getChainId();

  const expectedChainIds: Record<string, string> = {
    devnet: "0x534e5f5345504f4c4941",
    sepolia: "0x534e5f5345504f4c4941",
  };

  const expectedChainId = expectedChainIds[network];

  if (!expectedChainId) {
    throw new Error("Unsupported network");
  }

  if (BigInt(actualChainId) !== BigInt(expectedChainId)) {
    throw new Error(`Wrong chain ID for ${network}`);
  }

  console.log(`Network: ${network}`);
  console.log(`Chain ID: ${actualChainId}`);
  console.log(`RPC: ${rpcUrl}`);

  // ----------------------------------------------------------
  // Accounts
  // ----------------------------------------------------------

  const funder = new Account({
    provider,
    address: funderAddress,
    signer: funderPrivateKey,
  });

  const multisigSigner = new MultiSigDeploySigner(
    ownerPrivateKeys
  );

  // ----------------------------------------------------------
  // Artifacts
  // ----------------------------------------------------------

  const contract = JSON.parse(
    readFileSync(
      join(
        projectRoot,
        "target",
        "dev",
        "aa_experiment_AA.contract_class.json"
      ),
      "utf8"
    )
  );

  const casm = JSON.parse(
    readFileSync(
      join(
        projectRoot,
        "target",
        "dev",
        "aa_experiment_AA.compiled_contract_class.json"
      ),
      "utf8"
    )
  );

  // ----------------------------------------------------------
  // Prepare owners and constructor calldata
  // ----------------------------------------------------------

  const ownerPublicKeys = ownerPrivateKeys.map((privateKey) =>
    ec.starkCurve.getStarkKey(privateKey)
  );

  const normalizedOwnerKeys = ownerPublicKeys.map(
    (key) => BigInt(key).toString()
  );

  if (
    new Set(normalizedOwnerKeys).size !== ownerPublicKeys.length
  ) {
    throw new Error("Duplicate owner keys are not allowed");
  }

  const constructorCalldata = CallData.compile([
    ownerPublicKeys.length.toString(),
    ...ownerPublicKeys,
    threshold.toString(),
  ]);

  const classHash = hash.computeContractClassHash(contract);



  const futureAddress = hash.calculateContractAddressFromHash(
    addressSalt,
    classHash,
    constructorCalldata,
    0
  );

  console.log("\n--- Account configuration ---");
  console.log("Class hash:", classHash);
  console.log("Future AA address:", futureAddress);
  console.log("Owners:", ownerPublicKeys);
  console.log("Threshold:", threshold);

  // ----------------------------------------------------------
  // Prevent deployment at an occupied address
  // ----------------------------------------------------------

  const existingClassHash = await getDeployedClassHashOrNull(
    provider,
    futureAddress
  );

  if (existingClassHash !== null) {
    if (BigInt(existingClassHash) === BigInt(classHash)) {
      throw new Error(
        `AA is already deployed at ${futureAddress}. Refusing duplicate deployment.`
      );
    }

    throw new Error(
      `Future AA address is occupied by unexpected class hash ${existingClassHash}`
    );
  }

  // ----------------------------------------------------------
  // Determine whether Declare is needed
  // ----------------------------------------------------------

  const classAlreadyDeclared = await isClassDeclared(
  provider,
  classHash
);

let declareFeeEstimate:
  Awaited<ReturnType<typeof funder.estimateDeclareFee>>
  | undefined;

if (!classAlreadyDeclared) {
  try {
    console.log("\n--- Testing Declare V3 fee estimation ---");

    declareFeeEstimate = await funder.estimateDeclareFee(
      {
        contract,
        casm,
        classHash,
      },
      {
        version: "0x3",
        skipValidate: true,
      }
    );

    console.log(
      "Declare fee estimate:",
      declareFeeEstimate.overall_fee.toString()
    );

    console.log(
      "Fee unit:",
      declareFeeEstimate.unit
    );

  } catch (error: unknown) {
    const rpcError = error as {
      name?: string;
      message?: string;
      code?: number;
      baseError?: {
        code?: number;
        message?: string;
      };
    };

    console.error("\nDECLARE FEE ESTIMATION FAILED");
    console.error("Name:", rpcError.name);
    console.error("Message:", rpcError.message);
    console.error("Code:", rpcError.code);
    console.error(
      "Base error:",
      rpcError.baseError?.code,
      rpcError.baseError?.message
    );

    process.exitCode = 1;
    return;
  }
}
  // ----------------------------------------------------------
  // Determine how much STRK the future AA needs
  // ----------------------------------------------------------

  // PREFUND_AMOUNT_BASE_UNITS is treated as the desired
  // total STRK balance of the future AA, not an amount
  // to transfer unconditionally on every run.

  const prefundTarget = BigInt(
    required("PREFUND_AMOUNT_BASE_UNITS")
  );

  const maxU256 = (1n << 256n) - 1n;

  if (prefundTarget <= 0n || prefundTarget > maxU256) {
    throw new Error("Invalid prefunding target");
  }

  const existingAaBalance = await readStrkBalance(
    provider,
    feeTokenAddress,
    futureAddress
  );

  const fundingAmount =
    prefundTarget > existingAaBalance
      ? prefundTarget - existingAaBalance
      : 0n;

  const mask128 = (1n << 128n) - 1n;
  const low = fundingAmount & mask128;
  const high = fundingAmount >> 128n;

  const fundingCall = {
    contractAddress: feeTokenAddress,
    entrypoint: "transfer",
    calldata: [
      futureAddress,
      low.toString(),
      high.toString(),
    ],
  };

  // ----------------------------------------------------------
  // Initial fee estimates
  // ----------------------------------------------------------

  const fundingFeeEstimateBeforeDeclare =
    fundingAmount > 0n
      ? await funder.estimateInvokeFee(
          fundingCall,
          {
            version: "0x3",
            skipValidate: false,
          }
        )
      : undefined;

  const declareFeeBudget = declareFeeEstimate
    ? getFeeBudget(declareFeeEstimate, "Declare")
    : 0n;

    console.log("\n--- Raw Declare resource bounds ---");

if (declareFeeEstimate) {
  console.dir(declareFeeEstimate.resourceBounds, {
    depth: null,
  });
}

console.log("\n--- Raw Funding resource bounds ---");

if (fundingFeeEstimateBeforeDeclare) {
  console.dir(fundingFeeEstimateBeforeDeclare.resourceBounds, {
    depth: null,
  });
}
    ///

  const fundingFeeBudgetBeforeDeclare =
    fundingFeeEstimateBeforeDeclare
      ? getFeeBudget(
          fundingFeeEstimateBeforeDeclare,
          "Funding Invoke"
        )
      : 0n;

  const funderBalanceBeforeDeclare = await readStrkBalance(
    provider,
    feeTokenAddress,
    funderAddress
  );

  const requiredBeforeDeclare =
    declareFeeBudget +
    fundingAmount +
    fundingFeeBudgetBeforeDeclare;

  console.log("\n--- Initial fee preflight ---");
  console.log(
    "Funder balance:",
    funderBalanceBeforeDeclare.toString()
  );
  console.log(
    "Declare fee budget:",
    declareFeeBudget.toString()
  );
  console.log(
    "Additional prefund:",
    fundingAmount.toString()
  );
  console.log(
    "Funding fee budget:",
    fundingFeeBudgetBeforeDeclare.toString()
  );
  console.log(
    "Total required before Declare:",
    requiredBeforeDeclare.toString()
  );

  if (funderBalanceBeforeDeclare < requiredBeforeDeclare) {
    throw new Error(
      `Insufficient Funder balance. Available: ${funderBalanceBeforeDeclare}, required: ${requiredBeforeDeclare}`
    );
  }

  if (runMode === "preflight" && !classAlreadyDeclared) {
    console.log("\nPRE-FLIGHT PASSED");
    console.log("Class is not declared yet.");
    console.log("No transaction was submitted.");
    console.log("Ready for the separate Declare step.");
    return;
  }
  // ----------------------------------------------------------
  // Declare
  // ----------------------------------------------------------

  console.log("\n--- Declare ---");

  const declareDetails = declareFeeEstimate
    ? {
        version: "0x3" as const,
        resourceBounds: declareFeeEstimate.resourceBounds,
      }
    : {
        version: "0x3" as const,
      };

  const declaration = await funder.declareIfNot(
    {
      contract,
      casm,
      classHash,
    },
    declareDetails
  );

  if (declaration.transaction_hash !== "") {
    console.log(
      "Declare transaction:",
      declaration.transaction_hash
    );

    await waitForSuccessfulTransaction(
      provider,
      declaration.transaction_hash,
      "Declare"
    );
  } else {
    console.log("Class is already declared.");
  }

  if (BigInt(declaration.class_hash) !== BigInt(classHash)) {
    throw new Error(
      "Declared class hash does not match local class hash"
    );
  }

  if (!(await isClassDeclared(provider, classHash))) {
    throw new Error("Class is still not declared after Declare");
  }

  if (runMode === "declare-only") {
    console.log("\nDECLARE STAGE COMPLETED");
    console.log("Stopped before Prefund and DeployAccount.");
    return;
  }

  // ----------------------------------------------------------
  // Prepare counterfactual account
  // ----------------------------------------------------------

  const counterfactualAccount = new Account({
    provider,
    address: futureAddress,
    signer: multisigSigner,
  });

  // ----------------------------------------------------------
  // DeployAccount V3 fee estimate
  // ----------------------------------------------------------

  console.log("\n--- DeployAccount fee estimation ---");

  const deploymentFeeEstimate =
    await counterfactualAccount.estimateAccountDeployFee(
      {
        classHash,
        addressSalt,
        constructorCalldata,
        contractAddress: futureAddress,
      },
      {
        version: "0x3",
        skipValidate: false,
      }
    );

  const deploymentFeeBudget = getFeeBudget(
    deploymentFeeEstimate,
    "DeployAccount"
  );

  console.log(
    "DeployAccount fee budget:",
    deploymentFeeBudget.toString()
  );

  if (
    existingAaBalance + fundingAmount < deploymentFeeBudget
  ) {
    throw new Error(
      `Prefund target is insufficient for DeployAccount. Available: ${existingAaBalance + fundingAmount}, required: ${deploymentFeeBudget}`
    );
  }

  // ----------------------------------------------------------
  // Re-estimate funding Invoke after Declare
  // ----------------------------------------------------------

  const fundingFeeEstimate =
    fundingAmount > 0n
      ? await funder.estimateInvokeFee(
          fundingCall,
          {
            version: "0x3",
            skipValidate: false,
          }
        )
      : undefined;

  const fundingFeeBudget = fundingFeeEstimate
    ? getFeeBudget(fundingFeeEstimate, "Funding Invoke")
    : 0n;

  const funderBalanceAfterDeclare = await readStrkBalance(
    provider,
    feeTokenAddress,
    funderAddress
  );

  const requiredForFunding =
    fundingAmount + fundingFeeBudget;

  console.log("\n--- Final funding preflight ---");
  console.log(
    "Funder balance after Declare:",
    funderBalanceAfterDeclare.toString()
  );
  console.log(
    "Additional prefund:",
    fundingAmount.toString()
  );
  console.log(
    "Funding fee budget:",
    fundingFeeBudget.toString()
  );

  if (funderBalanceAfterDeclare < requiredForFunding) {
    throw new Error(
      `Insufficient Funder balance after Declare. Available: ${funderBalanceAfterDeclare}, required: ${requiredForFunding}`
    );
  }

  if (runMode === "preflight") {
    console.log("\nFULL PRE-FLIGHT PASSED");
    console.log("Class is declared.");
    console.log("DeployAccount fee was estimated.");
    console.log("Funder and AA balances were checked.");
    console.log("No Prefund or DeployAccount transaction was submitted.");
    return;
  }

  // ----------------------------------------------------------
  // Prefund if needed
  // ----------------------------------------------------------

  if (fundingAmount > 0n) {
    if (!fundingFeeEstimate) {
      throw new Error("Missing funding fee estimate");
    }

    console.log("\n--- Prefund ---");

    const fundingTx = await funder.execute(
      fundingCall,
      {
        version: "0x3",
        resourceBounds: fundingFeeEstimate.resourceBounds,
      }
    );

    console.log(
      "Funding transaction:",
      fundingTx.transaction_hash
    );

    await waitForSuccessfulTransaction(
      provider,
      fundingTx.transaction_hash,
      "Prefund"
    );
  } else {
    console.log("\nAA already has the desired prefund balance. Skipping transfer.");
  }

  // Verify actual balance after prefund.
  const aaBalanceAfterFunding = await readStrkBalance(
    provider,
    feeTokenAddress,
    futureAddress
  );

  console.log(
    "AA STRK balance:",
    aaBalanceAfterFunding.toString()
  );

  if (aaBalanceAfterFunding < deploymentFeeBudget) {
    throw new Error(
      `AA balance is insufficient for DeployAccount. Available: ${aaBalanceAfterFunding}, required: ${deploymentFeeBudget}`
    );
  }

  // ----------------------------------------------------------
  // DeployAccount V3
  // ----------------------------------------------------------

  // Check again immediately before the real deployment.
  const classHashBeforeDeployment =
    await getDeployedClassHashOrNull(
      provider,
      futureAddress
    );

  if (classHashBeforeDeployment !== null) {
    throw new Error(
      `Account address became occupied before deployment: ${classHashBeforeDeployment}`
    );
  }

  console.log("\n--- DeployAccount V3 ---");

  const deployment = await counterfactualAccount.deployAccount(
    {
      classHash,
      addressSalt,
      constructorCalldata,
      contractAddress: futureAddress,
    },
    {
      version: "0x3",
      resourceBounds: deploymentFeeEstimate.resourceBounds,
    }
  );

  console.log(
    "DeployAccount transaction:",
    deployment.transaction_hash
  );

  if (
    BigInt(deployment.contract_address) !== BigInt(futureAddress)
  ) {
    throw new Error(
      `DeployAccount returned unexpected address: ${deployment.contract_address}`
    );
  }

  await waitForSuccessfulTransaction(
    provider,
    deployment.transaction_hash,
    "DeployAccount"
  );

  // ----------------------------------------------------------
  // Verify deployment
  // ----------------------------------------------------------

  console.log("\n--- Post-deployment verification ---");

  const deployedClassHash = await provider.getClassHashAt(
    futureAddress
  );

  if (BigInt(deployedClassHash) !== BigInt(classHash)) {
    throw new Error(
      "Unexpected class hash at deployed address"
    );
  }

  const thresholdResult = await provider.callContract({
    contractAddress: futureAddress,
    entrypoint: "get_threshold",
    calldata: [],
  });

  if (thresholdResult.length !== 1) {
    throw new Error("Unexpected threshold response");
  }

  const deployedThreshold = BigInt(thresholdResult[0]);

  if (deployedThreshold !== BigInt(threshold)) {
    throw new Error(
      `Threshold mismatch. Expected ${threshold}, got ${deployedThreshold}`
    );
  }

  const ownersResult = await provider.callContract({
    contractAddress: futureAddress,
    entrypoint: "get_public_keys_arr",
    calldata: [],
  });

  if (ownersResult.length === 0) {
    throw new Error("Empty owners response");
  }

  const ownerCountBigInt = BigInt(ownersResult[0]);

  if (
    ownerCountBigInt < 0n ||
    ownerCountBigInt > BigInt(Number.MAX_SAFE_INTEGER)
  ) {
    throw new Error("Invalid deployed owner count");
  }

  const ownerCount = Number(ownerCountBigInt);

  if (ownerCount !== ownerPublicKeys.length) {
    throw new Error(
      `Owner count mismatch. Expected ${ownerPublicKeys.length}, got ${ownerCount}`
    );
  }

  if (ownersResult.length !== ownerCount + 1) {
    throw new Error("Unexpected deployed owners response length");
  }

  const deployedOwners = ownersResult.slice(
    1,
    1 + ownerCount
  );

  for (let i = 0; i < ownerPublicKeys.length; i++) {
    if (
      BigInt(deployedOwners[i]) !==
      BigInt(ownerPublicKeys[i])
    ) {
      throw new Error(
        `Owner mismatch at index ${i}. Expected ${ownerPublicKeys[i]}, got ${deployedOwners[i]}`
      );
    }
  }

  // ----------------------------------------------------------
  // Success
  // ----------------------------------------------------------

  console.log("\n====================================");
  console.log("AA DEPLOYMENT SUCCESSFUL");
  console.log("====================================");

  console.log("Network:", network);
  console.log("Address:", futureAddress);
  console.log("Class hash:", deployedClassHash);
  console.log("Threshold:", deployedThreshold.toString());
  console.log("Owners:", deployedOwners);
}

main().catch((error) => {
  console.error("\nDeployment failed:");
  console.error(error);
  process.exitCode = 1;
});
