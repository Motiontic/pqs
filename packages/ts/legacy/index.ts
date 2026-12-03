// pqs.legacy — stub. Implemented by the loop that owns packages/*/legacy (see loops/).
import { NotImplementedError } from '../errors.ts';

export function verifyJwt(..._args: unknown[]): never {
  throw new NotImplementedError('legacy.verifyJwt');
}
