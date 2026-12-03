// Shared PQS errors. Owned by L01 (packages/ts/).
export class PQSError extends Error {
  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}

/** Thrown by every stub until its loop implements it. */
export class NotImplementedError extends PQSError {
  constructor(what: string) {
    super(`pqs: ${what} is not implemented yet`);
  }
}

/** The single error open() raises, whatever failed (spec/envelope.md §3). */
export class PQSOpenError extends PQSError {}

/** The single error verify()/check() raise (spec/envelope.md §5, spec/tokens.md §2). */
export class PQSVerifyError extends PQSError {}
