// Test fixture: deliberately weak / quantum-vulnerable crypto.
const crypto = require("crypto");

const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const ecdh = crypto.createECDH("prime256v1");
const hash = crypto.createHash("sha1").update("x").digest("hex");
const c = crypto.createCipheriv("des-ede3-cbc", key, iv);
const ok = crypto.createCipheriv("aes-256-gcm", key32, iv12);
