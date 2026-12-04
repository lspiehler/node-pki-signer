// The reference parse: node-openssl-cert2's x509.parse and csr.parse (one `openssl` process each), and a comparison
// with the native parseCertificate / parseCSR.
import NodeOpenSSL from 'node-openssl-cert2';
import { isDeepStrictEqual } from 'node:util';
import { parseCertificate, parseCSR, type ParseResult } from '../../src/parse.ts';

const openssl2 = new NodeOpenSSL();

export type ParseKind = 'certificate' | 'csr';

/** node-openssl-cert2's `data`, or its error. */
export function referenceParse(kind: ParseKind, pem: string): Promise<{ data: unknown } | { error: string }> {
  return new Promise((resolve) => {
    const done = (err: false | string | Error, result: { data: unknown } | undefined) => {
      resolve(err || !result ? { error: String(err instanceof Error ? err.message : err) } : { data: result.data });
    };
    if (kind === 'csr') openssl2.csr.parse({ csr: pem, verify: false }, done);
    else openssl2.x509.parse({ cert: pem }, done);
  });
}

export function nativeParse(kind: ParseKind, pem: string): { data: ParseResult } | { error: string } {
  try {
    return { data: kind === 'csr' ? parseCSR(pem) : parseCertificate(pem) };
  } catch (err) {
    return { error: (err as Error).message };
  }
}

/** The native result without what node-openssl-cert2 never returns (`unrecognized.extensions`). */
export function comparable(result: ParseResult): unknown {
  const { unrecognized, ...rest } = result;
  return unrecognized?.SANs ? { ...rest, unrecognized: { SANs: unrecognized.SANs } } : rest;
}

/** The top-level keys (and extension keys) where the two parses differ; [] when they match. */
export function parseDifferences(
  reference: { data: unknown } | { error: string },
  native: { data: ParseResult } | { error: string },
): string[] {
  if ('error' in reference || 'error' in native) {
    return 'error' in reference && 'error' in native ? [] : ['error' in reference ? 'reference error' : 'native error'];
  }
  const a = reference.data as Record<string, unknown>;
  const b = comparable(native.data) as Record<string, unknown>;
  const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
  return [...keys].flatMap((key) => {
    if (isDeepStrictEqual(a[key], b[key])) return [];
    const x = a[key];
    const y = b[key];
    if ((key === 'extensions' || key === 'attributes') && x && y && typeof x === 'object' && typeof y === 'object') {
      const inner = new Set([...Object.keys(x), ...Object.keys(y)]);
      return [...inner]
        .filter((k) => !isDeepStrictEqual((x as Record<string, unknown>)[k], (y as Record<string, unknown>)[k]))
        .map((k) => `${key}.${k}`);
    }
    return [key];
  });
}
