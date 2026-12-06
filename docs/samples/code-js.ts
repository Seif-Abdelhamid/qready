import { createHash, generateKeyPairSync } from "node:crypto";

const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 4096 });
const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
const h = createHash("sha1").update("x").digest("hex");
const k = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-384" }, true, ["deriveKey"]);
