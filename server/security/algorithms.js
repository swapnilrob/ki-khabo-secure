import * as rsa from "../crypto/rsa.js";
import * as ecc from "../crypto/ecc.js";

// Every asymmetric algorithm the app can encrypt with. The key store, the
// field encryption and key rotation only use these functions. A model chooses
// the algorithm of each group of fields by name: "rsa" or "ecc".
//
//   generatePrivateKey()                      → private key as bytes
//   importPrivateKey(bytes)                   → key object for decrypt()
//   publicKeyOf(keyObject)                    → public key as text
//   encrypt(bytes, publicKeyText, label)      → bytes
//   decrypt(bytes, keyObject, label)          → bytes (throws if changed)
export const algorithms = {
  rsa: {
    generatePrivateKey: () => rsa.exportPrivateKey(rsa.generateKeyPair()),
    importPrivateKey: rsa.importPrivateKey,
    publicKeyOf: (key) => rsa.exportPublicKey(key.publicKey),
    encrypt: (bytes, publicKey, label) => rsa.encrypt(bytes, rsa.importPublicKey(publicKey), label),
    decrypt: rsa.decrypt,
  },
  ecc: {
    generatePrivateKey: () => ecc.exportPrivateKey(ecc.generateKeyPair()),
    importPrivateKey: ecc.importPrivateKey,
    publicKeyOf: (key) => ecc.exportPublicKey(key.publicKey),
    encrypt: (bytes, publicKey, label) => ecc.encrypt(bytes, ecc.importPublicKey(publicKey), label),
    decrypt: ecc.decrypt,
  },
};

export const getAlgorithm = (name) => {
  const algorithm = algorithms[name];
  if (!algorithm) throw new Error(`Unknown encryption algorithm "${name}"`);
  return algorithm;
};
