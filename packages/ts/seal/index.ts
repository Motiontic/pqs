// pqs.seal — stub. Implemented by the loop that owns packages/*/seal (see loops/).
import { NotImplementedError } from '../errors.ts';

export function seal(..._args: unknown[]): never {
  throw new NotImplementedError('seal.seal');
}

export function open(..._args: unknown[]): never {
  throw new NotImplementedError('seal.open');
}
