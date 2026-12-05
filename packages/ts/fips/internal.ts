// FIPS-mode state shared by the SDK's modules. Not exported from the package entry point
// (package.json "exports" exposes only "."), so applications reach it only through pql.fips.
//
// FIPS mode is process-wide and one-way: once on it stays on. It turns on by fips.enable(), by a
// policy with `fips: true`, or by itself the first time any module asks while node:crypto already
// runs a FIPS provider (crypto.getFips() === 1).
import crypto from 'node:crypto';
import { PQLError, PQLOpenError } from '../errors.ts';
import type { SuiteName } from '../internal/suite.ts';

let on = false;
// TEST-ONLY engine-state override (see setEngineFipsForTest). undefined = ask node:crypto.
let engineOverride: boolean | undefined;

/** True when node:crypto runs a FIPS provider. */
export function engineFips(): boolean {
  return engineOverride ?? crypto.getFips() === 1;
}

/** Turn FIPS mode on; fails unless the engine's FIPS provider is active. */
export function turnOn(): void {
  if (!engineFips()) {
    throw new PQLError('pql: FIPS mode needs node:crypto to run a FIPS provider (crypto.getFips() is not 1); start node with --enable-fips and an OpenSSL FIPS provider');
  }
  on = true;
}

/** Whether FIPS mode is on. Turns it on (for good) if the engine is already in FIPS mode. */
export function isOn(): boolean {
  if (!on && engineFips()) on = true;
  return on;
}

/** The only seal suite FIPS mode allows: ML-KEM-1024 + AES-256-GCM + HKDF-SHA384. */
export const FIPS_SEAL_SUITE: SuiteName = 'PQL-CNSA';

/** Message for a refused seal key; contains "FIPS mode". */
export const sealRefusal = (suite: string): string =>
  `pql: FIPS mode allows only ${FIPS_SEAL_SUITE} seal keys; ${suite} is not FIPS-approved`;

// FIPS refusals, so the open paths (which turn every failure into one generic PQLOpenError) can
// let them through with their message.
const REFUSALS = new WeakSet<Error>();
const mark = <E extends Error>(e: E): E => (REFUSALS.add(e), e);

/** Throws PQLError when FIPS mode is on and `suite` is not allowed for sealing. */
export function requireSealSuite(suite: SuiteName): void {
  if (!isOn()) return;
  // PQL refuses to run outside the FIPS provider, also if the app turned it off (crypto.setFips(false)) after enable().
  if (!engineFips()) throw mark(new PQLError('pql: FIPS mode is on but node:crypto no longer runs a FIPS provider'));
  if (suite !== FIPS_SEAL_SUITE) throw mark(new PQLError(sealRefusal(suite)));
}

/** For open paths: a FIPS refusal as a PQLOpenError with its message, or undefined for any other error. */
export function openRefusal(e: unknown): PQLOpenError | undefined {
  if (!(e instanceof Error) || !REFUSALS.has(e)) return undefined;
  return e instanceof PQLOpenError ? e : mark(new PQLOpenError(e.message));
}

/**
 * TEST-ONLY HOOK: pretend node:crypto is (true) or is not (false) in FIPS mode, or ask it again
 * (undefined). Resets FIPS mode to off unless `keepMode` (used to show that the mode outlives the
 * engine state). CI engines have no FIPS provider, so this is how the restriction logic is
 * tested. Never called by the SDK itself, and not reachable from the package entry point.
 */
export function setEngineFipsForTest(state: boolean | undefined, keepMode = false): void {
  // This file ships in dist/ (deep imports bypass "exports"), so the hook also needs an explicit
  // opt-in, as Python's pqlock.fips._testing does.
  if (process.env.PQL_TEST_HOOKS !== '1') throw new PQLError('pql: setEngineFipsForTest is a test-only hook (set PQL_TEST_HOOKS=1)');
  engineOverride = state;
  if (!keepMode) on = false;
}
