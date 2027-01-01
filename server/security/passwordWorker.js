import { parentPort, workerData } from "node:worker_threads";
import { pbkdf2 } from "../crypto/pbkdf2.js";

// Password hashing is slow on purpose. In a worker thread it doesn't stop the
// server from answering other requests meanwhile.
const { password, salt, iterations } = workerData;
parentPort.postMessage(pbkdf2(new TextEncoder().encode(password), salt, iterations));
