
import { ec } from "starknet";
import {
  existsSync,
  writeFileSync,
  chmodSync,
} from "node:fs";

const file = "./sepolia-owner-keys.json";

if (existsSync(file)) {
  throw new Error("Key file already exists. Refusing to overwrite.");
}

const owners = Array.from({ length: 2 }, () => {
  const bytes = ec.starkCurve.utils.randomPrivateKey();
  const privateKey = `0x${Buffer.from(bytes).toString("hex")}`;
  const publicKey = ec.starkCurve.getStarkKey(privateKey);

  return { privateKey, publicKey };
});

writeFileSync(
  file,
  JSON.stringify({ owners, threshold: 2 }, null, 2),
  { flag: "wx", mode: 0o600 }
);

chmodSync(file, 0o600);

console.log("Two new Starknet owner keypairs generated.");
console.log("Public keys:");

owners.forEach((owner, index) => {
  console.log(`Owner ${index + 1}: ${owner.publicKey}`);
});

console.log(`Private keys saved locally to ${file}`);
console.log("Do not share this file.");
