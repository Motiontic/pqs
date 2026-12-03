// pqs.stream — stub. Implemented by the loop that owns packages/*/stream (see loops/).
import { NotImplementedError } from '../errors.ts';

export function sealStream(..._args: unknown[]): never {
  throw new NotImplementedError('stream.sealStream');
}

export function openStream(..._args: unknown[]): never {
  throw new NotImplementedError('stream.openStream');
}
