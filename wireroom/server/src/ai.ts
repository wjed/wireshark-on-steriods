// The optional local model. The app is complete without it.
// SPDX-License-Identifier: GPL-2.0-or-later
import type { Case } from "./case.ts";
import { CaseError } from "./case.ts";

export async function status() { return { state: "absent" as "absent" | "stopped" | "starting" | "ready", model: "", maker: "" }; }
export async function start() { throw new CaseError("No local model is set up."); }
export function stop() { return { ok: true }; }
export async function ask(_c: Case, _question: string): Promise<unknown> { throw new CaseError("No local model is set up."); }
export async function draft(_c: Case, _ref: string): Promise<unknown> { throw new CaseError("No local model is set up."); }
