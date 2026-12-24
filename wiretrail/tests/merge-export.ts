// SPDX-License-Identifier: GPL-2.0-or-later
import type { Case } from "../server/src/case.ts";
import { refsFor, writeMixed } from "../server/src/slices.ts";
/** What File, Export Specified Packets writes. */
export async function exportFilter(c: Case, filter: string, file: string) { const { sql } = await c.where(filter); writeMixed(c, await refsFor(c, sql, 600_000), file, true, "test"); }
