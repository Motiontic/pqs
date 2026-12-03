// pqs.audit — stub. Implemented by the loop that owns packages/*/audit (see loops/).
import { NotImplementedError } from '../errors.ts';

export function append(..._args: unknown[]): never {
  throw new NotImplementedError('audit.append');
}

export function verify(..._args: unknown[]): never {
  throw new NotImplementedError('audit.verify');
}
