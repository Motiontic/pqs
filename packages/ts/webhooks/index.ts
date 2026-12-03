// pqs.webhooks — stub. Implemented by the loop that owns packages/*/webhooks (see loops/).
import { NotImplementedError } from '../errors.ts';

export function sign(..._args: unknown[]): never {
  throw new NotImplementedError('webhooks.sign');
}

export function verify(..._args: unknown[]): never {
  throw new NotImplementedError('webhooks.verify');
}
