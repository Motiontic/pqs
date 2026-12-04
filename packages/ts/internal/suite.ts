// Suite, purpose and size constants (spec/suites.md, spec/keyset.md, spec/envelope.md).
// Not exported from the package entry point.

export const SUITE_DEFAULT = 0x0001;
export const SUITE_LEGACY = 0x00ff;
export const SUITE_NAME_DEFAULT = 'PQL-DEFAULT';

export type Purpose = 'seal' | 'sign' | 'token';
export const PURPOSE_CODE: Readonly<Record<Purpose, number>> = Object.freeze({ seal: 0x01, sign: 0x02, token: 0x03 });
export const isPurpose = (p: unknown): p is Purpose => p === 'seal' || p === 'sign' || p === 'token';

export const KID_LEN = 8;

// X-Wing (ML-KEM-768 + X25519)
export const XWING_SEED_LEN = 32;
export const XWING_PK_LEN = 1216;
export const XWING_CT_LEN = 1120;
export const MLKEM768_PK_LEN = 1184;
export const MLKEM768_CT_LEN = 1088;
export const X25519_LEN = 32;

// Composite ML-DSA-65 + Ed25519
export const COMPOSITE_SEED_LEN = 64;
export const COMPOSITE_PK_LEN = 1984;
export const MLDSA65_SEED_LEN = 32;
export const MLDSA65_PK_LEN = 1952;
export const MLDSA65_SIG_LEN = 3309;
export const ED25519_SIG_LEN = 64;

// Token (ML-DSA-65)
export const TOKEN_SEED_LEN = 32;
export const TOKEN_PK_LEN = MLDSA65_PK_LEN;

export const SECRET_LEN: Readonly<Record<Purpose, number>> = Object.freeze({
  seal: XWING_SEED_LEN,
  sign: COMPOSITE_SEED_LEN,
  token: TOKEN_SEED_LEN,
});
export const PUBLIC_LEN: Readonly<Record<Purpose, number>> = Object.freeze({
  seal: XWING_PK_LEN,
  sign: COMPOSITE_PK_LEN,
  token: TOKEN_PK_LEN,
});

// PQL1 sealed envelope
export const MAGIC_SEAL = Buffer.from('PQL1', 'ascii');
export const VERSION = 0x00;
export const NONCE_LEN = 12;
export const TAG_LEN = 16;
export const COMMIT_LEN = 32;
export const SEAL_HEADER_LEN = 4 + 1 + 2 + KID_LEN + XWING_CT_LEN + NONCE_LEN; // 1147
export const SEAL_MIN_LEN = SEAL_HEADER_LEN + TAG_LEN + COMMIT_LEN; // 1195
export const SEAL_TEXT_PREFIX = 'pql1.';

// PQLG detached signature
export const MAGIC_SIG = Buffer.from('PQLG', 'ascii');
export const SIG_HEADER_LEN = 4 + 1 + 2 + KID_LEN; // 15
export const SIG_LEN = SIG_HEADER_LEN + MLDSA65_SIG_LEN + ED25519_SIG_LEN; // 3388
export const SIG_TEXT_PREFIX = 'pqlg.';

// ---------------------------------------------------------------------------------------------
// v0.1: PQL-HIGH and PQL-CNSA (spec/suites.md §6-§8)
export const SUITE_HIGH = 0x0002;
export const SUITE_CNSA = 0x0003;
export type SuiteName = 'PQL-DEFAULT' | 'PQL-HIGH' | 'PQL-CNSA';
export const SUITE_IDS: Readonly<Record<SuiteName, number>> = Object.freeze({ 'PQL-DEFAULT': SUITE_DEFAULT, 'PQL-HIGH': SUITE_HIGH, 'PQL-CNSA': SUITE_CNSA });
export const SUITE_BY_ID: ReadonlyMap<number, SuiteName> = new Map([[SUITE_DEFAULT, 'PQL-DEFAULT'], [SUITE_HIGH, 'PQL-HIGH'], [SUITE_CNSA, 'PQL-CNSA']]);
export const isSuiteName = (s: unknown): s is SuiteName => s === 'PQL-DEFAULT' || s === 'PQL-HIGH' || s === 'PQL-CNSA';

export const P384_SK_LEN = 48;
export const P384_PK_LEN = 97;
export const P384_SIG_LEN = 96;
export const MLKEM1024_PK_LEN = 1568;
export const MLKEM1024_CT_LEN = 1568;
export const MLKEM_SEED_LEN = 64;
export const MLDSA87_PK_LEN = 2592;
export const MLDSA87_SIG_LEN = 4627;

export interface SuiteSizes {
  secret: Readonly<Partial<Record<Purpose, number>>>;
  public: Readonly<Partial<Record<Purpose, number>>>;
  kemCt: number;
  sigBody: number;
}
export const SIZES: Readonly<Record<SuiteName, SuiteSizes>> = Object.freeze({
  'PQL-DEFAULT': { secret: SECRET_LEN, public: PUBLIC_LEN, kemCt: XWING_CT_LEN, sigBody: MLDSA65_SIG_LEN + ED25519_SIG_LEN },
  'PQL-HIGH': {
    secret: { seal: MLKEM_SEED_LEN + P384_SK_LEN, sign: 32 + P384_SK_LEN },
    public: { seal: MLKEM1024_PK_LEN + P384_PK_LEN, sign: MLDSA87_PK_LEN + P384_PK_LEN },
    kemCt: MLKEM1024_CT_LEN + P384_PK_LEN,
    sigBody: MLDSA87_SIG_LEN + P384_SIG_LEN,
  },
  'PQL-CNSA': {
    secret: { seal: MLKEM_SEED_LEN, sign: 32 },
    public: { seal: MLKEM1024_PK_LEN, sign: MLDSA87_PK_LEN },
    kemCt: MLKEM1024_CT_LEN,
    sigBody: MLDSA87_SIG_LEN,
  },
});
export const sealHeaderLen = (s: SuiteName): number => 4 + 1 + 2 + KID_LEN + SIZES[s].kemCt + NONCE_LEN;
export const sealMinLen = (s: SuiteName): number => sealHeaderLen(s) + TAG_LEN + COMMIT_LEN;
export const sigLen = (s: SuiteName): number => SIG_HEADER_LEN + SIZES[s].sigBody;
