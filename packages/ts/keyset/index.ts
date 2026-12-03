// pqs.keyset — stub. Implemented by the loop that owns packages/*/keyset (see loops/).
import { NotImplementedError } from '../errors.ts';

export function create(..._args: unknown[]): never {
  throw new NotImplementedError('keyset.create');
}

export function load(..._args: unknown[]): never {
  throw new NotImplementedError('keyset.load');
}

export function add(..._args: unknown[]): never {
  throw new NotImplementedError('keyset.add');
}

export function promote(..._args: unknown[]): never {
  throw new NotImplementedError('keyset.promote');
}

export function retire(..._args: unknown[]): never {
  throw new NotImplementedError('keyset.retire');
}
