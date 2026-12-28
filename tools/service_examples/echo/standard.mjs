// The only inputs from the standard checkout are its public schemas and registries.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
export function standard(file) {
  const directory = process.env.WWAP_STANDARD;
  if (!directory) throw Error('Set WWAP_STANDARD to the draft standard directory');
  return JSON.parse(readFileSync(join(directory, file), 'utf8'));
}
