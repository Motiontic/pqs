// pqs.sign — stub. Implemented by the loop that owns packages/*/sign (see loops/).
import { NotImplementedError } from '../errors.ts';

export function sign(..._args: unknown[]): never {
  throw new NotImplementedError('sign.sign');
}

export function verify(..._args: unknown[]): never {
  throw new NotImplementedError('sign.verify');
}
