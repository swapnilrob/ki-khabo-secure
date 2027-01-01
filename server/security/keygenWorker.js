import { parentPort, workerData } from "node:worker_threads";
import { getAlgorithm } from "./algorithms.js";

// For RSA, finding two 1024-bit primes keeps the CPU busy for a while. Doing it in a
// worker thread keeps the server answering other requests meanwhile.
parentPort.postMessage(getAlgorithm(workerData.algorithm).generatePrivateKey());
