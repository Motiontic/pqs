// Shared PQL errors. Owned by L01 (packages/ts/).
export class PQLError extends Error {
  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}

/** Thrown by every stub until its loop implements it. */
export class NotImplementedError extends PQLError {
  constructor(what: string) {
    super(`pql: ${what} is not implemented yet`);
  }
}

/** The single error open() raises, whatever failed (spec/envelope.md §3). */
export class PQLOpenError extends PQLError {}

/** The single error verify()/check() raise (spec/envelope.md §5, spec/tokens.md §2). */
export class PQLVerifyError extends PQLError {}
