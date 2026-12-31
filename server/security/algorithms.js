import * as rsa from "../crypto/rsa.js";

// Every asymmetric algorithm the app can encrypt with. The key store, the
// field encryption and key rotation only use these functions, so adding ECC
// means adding one entry here and naming "ecc" in a model's settings.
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
};

export const getAlgorithm = (name) => {
  const algorithm = algorithms[name];
  if (!algorithm) throw new Error(`Unknown encryption algorithm "${name}"`);
  return algorithm;
};
