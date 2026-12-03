// pqs.tokens — stub. Implemented by the loop that owns packages/*/tokens (see loops/).
import { NotImplementedError } from '../errors.ts';

export function issue(..._args: unknown[]): never {
  throw new NotImplementedError('tokens.issue');
}

export function check(..._args: unknown[]): never {
  throw new NotImplementedError('tokens.check');
}
