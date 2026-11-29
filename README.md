# Starknet AA Experiment

An experimental Account Abstraction (AA) wallet for Starknet, written in Cairo. The project combines multisignature authentication, restricted session keys, spending policies, and SNIP-9 Outside Execution V2. Starknet Foundry and test contracts are used for local testing, while separate TypeScript scripts support deployment and interaction on Devnet and Sepolia.

> **Project status:** The AA contract has been deployed to Starknet Sepolia, and its first real Invoke V3 transaction using two owner signatures was successfully executed. This is an experimental project and has not undergone an independent security audit. Do not use it to store significant funds or in production without further review.

## Features

### Multisignature account

- Multiple owner public keys with a configurable `threshold`.
- Signatures use the format `[public_key, r, s, ...]`, with one three-element tuple per signer.
- ECDSA signature verification using the Stark curve.
- An owner cannot increase the valid signature count by submitting the same owner's signature more than once in a single operation.
- Unknown owners and invalid signatures are not counted.
- Implements `__validate__`, `__execute__`, `is_valid_signature`, and `__validate_deploy__`.

### Guardian and owner management

- Owners can add and remove guardians through an account self-call.
- Only a registered guardian can call `replace_owner`.
- Owner replacement updates the owner list and mapping while preserving the replaced owner's position in the list.
- When a new owner is assigned, session-key data and spending policies previously stored under that key are cleared.

### Session keys

Each session key stores:

- `expires_at` — the expiration timestamp;
- `max_calls` — the maximum number of permitted account transactions;
- `calls_used` — the number of transactions already used;
- a whitelist of permitted `target_contract + selector` pairs.

Additional rules:

- A session key cannot be the same key as an owner key.
- Its expiration must be in the future and aligned to a whole-hour boundary.
- The allowed-entrypoint list cannot be empty.
- A session key cannot call the AA contract itself.
- On successful validation, `calls_used` is incremented once for the account transaction, not once per call in a batch.
- Revoking a session key clears its validity period, call limit, whitelist, and associated spending policies.

### Spending policies

A policy can be configured for each `session_key + token` pair:

- `max_per_call` — maximum amount for an individual transfer call;
- `max_per_transaction` — maximum combined amount transferred for that token within one account transaction;
- `max_per_window` — spending limit for a time window;
- `window_seconds` — duration of the window.

The implementation inspects direct `transfer` and `transfer_from` calls in the account's call array. When a policy is active, `transfer_from` is restricted so that `from` must be the AA's own address. Calls to `approve` and `increase_allowance` are blocked while a spending policy is configured for the relevant session key and token.

The time window resets when `window_seconds` have elapsed since `window_start`; this is a fixed window, not a rolling window. A separate token registry tracks configured policies so they can be listed and cleared when a session key is revoked or a policy is removed.

### SNIP-9 Outside Execution V2

The `execute_from_outside_v2` entrypoint supports:

- a specific `caller` or `ANY_CALLER`;
- a nonce that cannot be reused;
- `execute_after` and `execute_before` time bounds;
- one or more external calls;
- multisignature authorization;
- hashing of calls, the Outside Execution structure, and the Starknet domain, including the chain ID and account address.

The nonce is consumed before external calls are executed. This prevents the same Outside Execution payload from being executed again with the same nonce, including the same-nonce re-entry scenario covered by the tests.

### Supported interfaces

The contract reports support for SRC-5, SRC-6, and the Outside Execution V2 interface through `supports_interface`.

## Project structure

The current structure relevant to the contract and tooling is:

```text
.
├── src/
   │   lib.cairo
   ├── constants.cairo
   ├── interfaces.cairo
   ├── outside_execution_hash.cairo
   ├── spending_policy.cairo
   ├── types.cairo
   └── mock.cairo              # MockERC20 and ReentrancyProbe test contracts
├── tests/
│   ├── aa_test_session_keys.cairo
│   ├── aa_test_signature.cairo
│   └── aa_test_spending_policies.cairo
├── deployment/
│   ├── src/
│   │   ├── deploy-aa.ts
│   │   ├── generate-sepolia-keys.ts
│   │   ├── interact-aa.ts
│   │   ├── interact-aa-sepolia.ts
│   │   ├── multisig-deploy-signer.ts
│   │   └── test-insufficient-multisig.ts
│   ├── package.json
│   ├── package-lock.json
│   ├── .env                       # Local Devnet configuration; do not commit
│   ├── .env.sepolia               # Sepolia configuration; do not commit
│   └── sepolia-owner-keys.json    # Private keys; do not commit
├── Scarb.toml
├── Scarb.lock
└── README.md
```

`MockERC20` is a simplified test ERC-20 with `mint`, `approve`, `transfer`, and `transfer_from`. It does not have production-grade access control for `mint`, so it is intended for testing only. `ReentrancyProbe` attempts to call Outside Execution again and records whether the re-entry attempt was rejected.

### Main Cairo types

- `OutsideExecution` — caller, nonce, time bounds, and a list of calls.
- `SessionKey` — session-key configuration and usage counter.
- `SessionEntrypoint` — target contract address and permitted selector.
- `SpendingPolicy` — spending limits and time-window state.
- `Call` — the internal call representation used by the account logic.

## Build and test the Cairo project

### Requirements

Versions declared in `Scarb.toml`:

| Component | Version |
| --- | ---: |
| Scarb / Cairo | `2.22.0` |
| `starknet` | `2.22.0` |
| `openzeppelin_account` | `3.0.0` |
| Starknet Foundry (`snforge_std`) | `0.65.0` |
| `assert_macros` | `2.20.0` |

### Commands

Run these commands from the project root:

```bash
scarb build
scarb test
```

The `test` script in `Scarb.toml` runs `snforge test`. You can also invoke Foundry directly:

```bash
snforge test
```

The tests cover account deployment and configuration, multisig, owner replacement, session keys, spending policies, batched calls, invalid signatures, nonce replay, time restrictions, rollback after failed external calls, and re-entry attempts using the same nonce.

The three supplied Cairo test files contain approximately 70 test scenarios. Keys, addresses, and amounts used in Cairo tests are local test data, not the keys used for the Sepolia deployment.

## Starknet.js TypeScript tooling

The scripts are located in `deployment/src`. **This TypeScript tooling was written with the assistance of AI (ChatGPT), based on the project's requirements.** It is separate from the Cairo account contract and is organized to support both Devnet and Sepolia workflows.

| File | Purpose | Network / use |
| --- | --- | --- |
| `deploy-aa.ts` | Declare, address calculation, prefunding, and DeployAccount V3; supports `preflight`, `declare-only`, and `execute` modes | Devnet / Sepolia |
| `generate-sepolia-keys.ts` | Generates two owner keypairs and saves the key file locally | Local Sepolia preparation |
| `interact-aa.ts` | Invoke V3 interaction and balance checks | Devnet only |
| `interact-aa-sepolia.ts` | Verifies the deployed AA, estimates fees, sends Invoke V3, and checks the result | Sepolia only |
| `multisig-deploy-signer.ts` | Custom Starknet.js `Signer` for DeployAccount V3 and Invoke V3 multisignature signing | Shared |
| `test-insufficient-multisig.ts` | Negative test: one signature must be rejected when the threshold is two | Devnet |

`MultiSigDeploySigner` calculates the transaction hash using Starknet.js, signs it with each owner's private key, and returns the signature array expected by the Cairo contract: `[public_key, r, s]` for each owner.

### Install TypeScript dependencies

```bash
cd deployment
npm ci
```

Unless stated otherwise, run the TypeScript commands below from the `deployment/` directory.

## Environment configuration

The scripts load Devnet configuration from `deployment/.env` and Sepolia configuration from `deployment/.env.sepolia`. Files containing real values must remain local and must not be committed to Git.

### Devnet — `.env` example

```dotenv
NETWORK=devnet
RPC_URL=http://127.0.0.1:5050
FEE_TOKEN_ADDRESS=<DEVNET_FEE_TOKEN_ADDRESS>
ACCOUNT_SALT=<ACCOUNT_SALT>
THRESHOLD=2
PREFUND_AMOUNT_BASE_UNITS=<TARGET_AA_BALANCE_IN_BASE_UNITS>
FUNDER_ADDRESS=<FUNDER_ADDRESS>
FUNDER_PRIVATE_KEY=<FUNDER_PRIVATE_KEY>
OWNER_PRIVATE_KEYS=<OWNER_1_PRIVATE_KEY>,<OWNER_2_PRIVATE_KEY>

# Used by the interaction scripts after deployment:
AA_ADDRESS=<DEPLOYED_AA_ADDRESS>
RECIPIENT_ADDRESS=<RECIPIENT_ADDRESS>
TRANSFER_AMOUNT_BASE_UNITS=<TRANSFER_AMOUNT_IN_BASE_UNITS>
```

The Devnet scripts check that the RPC endpoint is local. In the current configuration, the local Devnet uses the `SN_SEPOLIA` chain ID.

### Sepolia — `.env.sepolia` example

```dotenv
NETWORK=sepolia
RPC_URL=https://<SEPOLIA_RPC_ENDPOINT>
FEE_TOKEN_ADDRESS=0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d
ACCOUNT_SALT=<ACCOUNT_SALT>
THRESHOLD=2
PREFUND_AMOUNT_BASE_UNITS=<TARGET_AA_BALANCE_IN_BASE_UNITS>

# Set these after deployment:
AA_ADDRESS=<DEPLOYED_AA_ADDRESS>
EXPECTED_CLASS_HASH=<EXPECTED_CLASS_HASH>
RECIPIENT_ADDRESS=<RECIPIENT_ADDRESS>
TRANSFER_AMOUNT_BASE_UNITS=<TRANSFER_AMOUNT_IN_BASE_UNITS>
```

For Sepolia, `deploy-aa.ts` loads the funder account from the local sncast account store, using network `alpha-sepolia` and account name `sepolia_funder`. The account must exist, be deployed, and have enough STRK to cover Declare, prefunding, and DeployAccount.

Sepolia owner keys are loaded from `deployment/sepolia-owner-keys.json`. This file is created by a separate script and contains private keys; never share it or commit it.

`PREFUND_AMOUNT_BASE_UNITS` is treated as the **target total balance of the future AA**, not as an unconditional transfer amount on every run. The deployment script transfers only the difference needed to reach the target.

### Generate Sepolia owner keys

From the `deployment/` directory:

```bash
npx tsx src/generate-sepolia-keys.ts
```

The script creates two Starknet keypairs with `threshold: 2`, refuses to overwrite an existing key file, and sets file permissions to `0600`. Run it from `deployment/` because the output path is relative to the current working directory.

## Deployment

Build the Cairo artifacts before deployment:

```bash
# From the project root
scarb build

# Then move into the deployment directory
cd deployment
npm ci
```

### Devnet

1. Fill in `deployment/.env`.
2. Run the initial preflight:

   ```bash
   npx tsx src/deploy-aa.ts devnet preflight
   ```

3. If the class has not been declared yet, run the separate Declare step:

   ```bash
   npx tsx src/deploy-aa.ts devnet declare-only
   ```

4. Run preflight again to check the full deployment path after Declare:

   ```bash
   npx tsx src/deploy-aa.ts devnet preflight
   ```

5. Execute prefunding if needed and DeployAccount V3:

   ```bash
   npx tsx src/deploy-aa.ts devnet execute
   ```

### Sepolia

1. Generate the owner keys and prepare the local sncast account named `sepolia_funder`.
2. Fill in `deployment/.env.sepolia`.
3. Run the initial preflight:

   ```bash
   npx tsx src/deploy-aa.ts sepolia preflight
   ```

   If the class has not yet been declared, this first preflight checks Declare preparation and exits without submitting a transaction. Then run:

   ```bash
   npx tsx src/deploy-aa.ts sepolia declare-only
   npx tsx src/deploy-aa.ts sepolia preflight
   npx tsx src/deploy-aa.ts sepolia execute
   ```

`deploy-aa.ts` checks the network, chain ID, future account address, uniqueness of owner keys, class declaration status, fee estimates, and balances. It refuses to deploy if the future account address is already occupied.

## Interacting with the account

### Devnet

`interact-aa.ts` is intended for local Devnet only. It creates an Invoke V3 transaction using the multisig signer, sends a fee-token transfer, and compares balances before and after:

```bash
npx tsx src/interact-aa.ts
```

It requires `NETWORK=devnet`, a local `RPC_URL`, `AA_ADDRESS`, `RECIPIENT_ADDRESS`, `FEE_TOKEN_ADDRESS`, `OWNER_PRIVATE_KEYS`, and `TRANSFER_AMOUNT_BASE_UNITS` in `.env`.

### Sepolia

`interact-aa-sepolia.ts` has two modes. Start with preflight:

```bash
npx tsx src/interact-aa-sepolia.ts preflight
```

After a successful preflight, submit the real transaction:

```bash
npx tsx src/interact-aa-sepolia.ts execute
```

The script checks the Sepolia chain ID, AA address and class hash, threshold, owner keys, and their correspondence with on-chain storage. It then estimates Invoke V3 with account validation enabled, checks that enough STRK is available, submits the transfer, and waits for successful execution. Finally, it compares the sender and recipient balances.

`execute` submits a real transaction and spends both the transfer amount and the network fee. Do not run it again if a transaction hash has already been returned but the script fails while waiting for the receipt. Check the status of the already-submitted transaction first.

### Insufficient multisig signature check

`test-insufficient-multisig.ts` deliberately uses only the first owner's key when `threshold = 2`. It expects the transaction to be rejected and also checks that the recipient's balance and the account nonce remain unchanged:

```bash
npx tsx src/test-insufficient-multisig.ts
```

This script is intended for Devnet and requires `NETWORK=devnet`, the account address, token address, recipient, transfer amount, and `OWNER_PRIVATE_KEYS` in `.env`.

## Current Sepolia deployment

The following public identifiers belong to the already-deployed test account. Owner private keys are not included in this README.

| Parameter | Value |
| --- | --- |
| Network | Starknet Sepolia |
| Chain ID | `0x534e5f5345504f4c4941` (`SN_SEPOLIA`) |
| AA address | `0x0467fc3e71f788a1f4aa66dc8775ebf940d17751a6ce20a4db0276ba408b6bc0` |
| Class hash | `0x785579bac74bda878d0344f1a4ee7a43cf14b5e4568243cc0e9356546dff2fe` |
| Compiled class hash | `0x6667a8a521cf9181352baa2d7af17ce02d815206af38baff8f4bc1f0e568b38` |
| Threshold | `2 of 2` |
| Funder / first transfer recipient | `0x071ac17dec098cd3e19c27a152ca43942b7cd14594b5929bbfad507a71b5669a` |
| Owner 1 public key | `0x16a643af95f3b765461b10a356312c31debf290c5febb0e44bfab484e5bca8e` |
| Owner 2 public key | `0x798b1544595f0e7a9af11da73eb7de75fc4051308c375a172e93b3fee75a75d` |
| STRK token | `0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d` |

Deployment transactions:

- Declare: `0x40c805c3c277647558c5b1700caa616b5ee925dbc84a4b724770eace4cf89b7`
- DeployAccount V3: `0x43519d830d296351bafc3689193c8889d020f45e1cb0483cff7bfbf507ecff5`
- Prefund: `0x97a71c70276a5a9088b5375e9fe0065675e8227a18864095857e39292adb1`

The first successful Invoke V3 transaction transferred `0.1 STRK` to the funder address:

`0x5807305495925f794d262f1565a7aa7f688d33a610502177b556849275a7b46`

The interaction script confirmed successful execution and an exact `0.1 STRK` increase in the recipient's balance.

## Limitations and security notes

This section describes important boundaries of the current implementation.

1. **No independent security audit has been performed.** Passing local tests and completing a successful Sepolia Invoke do not prove that the implementation is free of vulnerabilities.
2. **Spending policies inspect only direct account calls.** They do not track internal token movements performed inside a router, DEX, or another called contract.
3. **Existing allowances are not automatically revoked.** A configured policy blocks new `approve` and `increase_allowance` calls for the relevant session key and token, but it does not cancel an allowance that was granted earlier.
4. **The session whitelist checks the target address and selector pair.** It does not analyze calldata semantics or the internal behavior of the target contract. Spending policies provide a separate limit for the supported token calls.
5. **`transfer_from` is restricted by its `from` address when a policy is active.** In that case, `from` must be the AA's own address.
6. **Outside Execution nonce protection is not a universal reentrancy guard.** The tested scenario rejects a repeated Outside Execution using the same nonce; this does not prove protection against every possible re-entry scenario.
7. **Guardian is a privileged role.** A guardian can replace an owner, so guardian addresses and recovery procedures must be protected as carefully as owner keys.
8. **MockERC20 is not intended for mainnet.** In particular, its `mint` function is not protected by authorization because this is a test helper.

## Potential modularization of `lib.cairo`

Types, interfaces, storage, signature validation, account management, session keys, spending policies, and Outside Execution currently reside in a single `src/lib.cairo` file (approximately 780 lines). This is not unmanageably large, but the file already contains several components with distinct responsibilities.

A future refactor could organize the source approximately as follows:

```text
src/
├── lib.cairo                  # AA contract, storage, and public ABI implementations
├── types.cairo                # Shared structures and types
├── interfaces.cairo           # Account and extension interfaces
├── account/
│   ├── signatures.cairo       # Multisig and ECDSA helpers
│   ├── session_keys.cairo     # Session-key validation and storage helpers
│   ├── spending_policy.cairo  # Spending limits and accounting
│   ├── management.cairo       # Guardian and owner management
│   └── outside_execution.cairo # SNIP-9 V2 hashing and execution
└── mock.cairo                 # Test contracts
```

This is a maintainability recommendation, not a description of the current source tree. Perform such a refactor as a separate change: preserve the ABI and storage layout, then rerun the complete Foundry test suite and repeat deployment checks. A source change creates a new class version; the current contract does not expose a class-upgrade entrypoint, so a refactored version should be treated as a separate deployment rather than an in-place update of the existing account.

## License

No license was specified in the materials provided for this project. Before publishing the repository publicly, add a `LICENSE` file and choose a license that matches your intentions.
