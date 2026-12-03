// pqs.tls — stub. Implemented by the loop that owns packages/*/tls (see loops/).
import { NotImplementedError } from '../errors.ts';

export function serverOptions(..._args: unknown[]): never {
  throw new NotImplementedError('tls.serverOptions');
}

export function clientConfig(..._args: unknown[]): never {
  throw new NotImplementedError('tls.clientConfig');
}
