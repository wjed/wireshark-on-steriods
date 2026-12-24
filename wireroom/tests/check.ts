// SPDX-License-Identifier: GPL-2.0-or-later
export const tally = { ok: 0, bad: 0 };
export async function check(name: string, run: () => unknown) {
  try { await run(); tally.ok++; if (!name.startsWith("same packets")) console.log("  ok   ", name); }
  catch (e) { tally.bad++; console.log("  FAIL ", name, "\n        ", String((e as Error).message).split("\n").slice(0, 6).join("\n         ")); }
}
