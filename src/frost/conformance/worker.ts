/// <reference lib="webworker" />
import { KEM20_INSTANCES, type Kem20Build } from './kem20';
import { checkInstance, type Kem20Reference } from './check';

export interface ConformanceRequest { instance: string; build: Kem20Build }
export type ConformanceMessage =
  | { type: 'record'; count: number; matched: boolean; mismatched: string[]; elapsedMs: number }
  | { type: 'done'; matched: number; elapsedMs: number; referenceSha256: string }
  | { type: 'error'; message: string };

const scope = self as unknown as DedicatedWorkerGlobalScope;
scope.onmessage = async (event: MessageEvent<ConformanceRequest>) => {
  const post = (message: ConformanceMessage) => scope.postMessage(message);
  try {
    const P = KEM20_INSTANCES.find(p => p.name === event.data.instance);
    if (!P) throw new Error('Unknown instance');
    const reference = (await import('./kem20-reference.json')).default as unknown as Kem20Reference;
    const start = performance.now();
    const verdicts = await checkInstance(P, event.data.build, reference, v => post({ type: 'record', ...v, elapsedMs: performance.now() - start }));
    post({ type: 'done', matched: verdicts.filter(v => v.matched).length, elapsedMs: performance.now() - start, referenceSha256: reference.builds[event.data.build][P.name].fileSha256 });
  } catch (error) {
    post({ type: 'error', message: error instanceof Error ? error.message : 'Conformance check failed' });
  }
};
