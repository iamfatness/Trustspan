import { spawnSync } from 'node:child_process';

export function command(program, args, { allowFailure = false } = {}) {
  const result = spawnSync(program, args, { encoding: 'utf8', timeout: 30_000, windowsHide: true });
  if (result.error) throw result.error;
  if (!allowFailure && result.status !== 0) {
    throw new Error(`${program} ${args[0]} failed (${result.status}): ${result.stderr.trim()}`);
  }
  return result;
}
