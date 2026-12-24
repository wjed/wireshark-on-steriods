// Runs the splitter beside the service, so the page stays responsive.
// SPDX-License-Identifier: GPL-2.0-or-later
import { parentPort, workerData } from "node:worker_threads";
import { split } from "./splitter.ts";

const result = split(workerData, (packets, fraction) => parentPort!.postMessage({ packets, fraction }));
parentPort!.postMessage({ result });
