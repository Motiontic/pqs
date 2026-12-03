// pqs.policy — stub. Implemented by the loop that owns packages/*/policy (see loops/).
import { NotImplementedError } from '../errors.ts';

export function load(..._args: unknown[]): never {
  throw new NotImplementedError('policy.load');
}
