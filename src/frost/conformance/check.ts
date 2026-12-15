import { kem20Records, toHex, type Kem20Build, type Kem20Params, type Kem20Record } from './kem20';

export interface ReferenceRecord { seed: string; pk: string; sk: string; ct: string; ss: string }
export interface ReferenceSet { fileSha256: string; records: ReferenceRecord[] }
export interface Kem20Reference { schema: 1; note: string; builds: Record<Kem20Build, Record<string, ReferenceSet>> }
export interface RecordVerdict { count: number; matched: boolean; mismatched: string[] }

const sha256Hex = async (bytes: Uint8Array): Promise<string> =>
  Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes as Uint8Array<ArrayBuffer>)), b => b.toString(16).padStart(2, '0')).join('');

/** Compares one computed record with its reference: seed and ss in full, pk/sk/ct by SHA-256. */
export async function compareRecord(computed: Kem20Record, reference: ReferenceRecord): Promise<RecordVerdict> {
  const mismatched: string[] = [];
  if (toHex(computed.seed) !== reference.seed) mismatched.push('seed');
  for (const field of ['pk', 'sk', 'ct'] as const) if (await sha256Hex(computed[field]) !== reference[field]) mismatched.push(field);
  if (toHex(computed.ss) !== reference.ss) mismatched.push('ss');
  if (toHex(computed.ssDecaps) !== reference.ss) mismatched.push('decaps');
  return { count: computed.count, matched: mismatched.length === 0, mismatched };
}

/** Runs all ten records of one instance in one build, reporting each verdict as it is produced. */
export async function checkInstance(P: Kem20Params, build: Kem20Build, reference: Kem20Reference, onRecord?: (v: RecordVerdict) => void): Promise<RecordVerdict[]> {
  const set = reference.builds[build][P.name];
  if (!set || set.records.length !== 10) throw new Error(`No reference records for ${P.name} (${build})`);
  const verdicts: RecordVerdict[] = [];
  for (const computed of kem20Records(P, build)) {
    const verdict = await compareRecord(computed, set.records[computed.count]);
    verdicts.push(verdict);
    onRecord?.(verdict);
  }
  return verdicts;
}
