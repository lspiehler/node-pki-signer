// The PEM and BER reading (src/pem.ts, src/ber.ts) case by case: each input is read by the native reader and by the
// openssl binary as node-openssl-cert2 runs it (on standard input), which must both read it or both refuse it, as the
// case expects, and write the same DER. pem-fuzz.test.ts covers what these cases don't, at random.
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { derToPEM } from '../../src/ca-sign-csr.ts';
import { certificateOpenSSLEncoding, csrOpenSSLEncoding } from '../../src/parse.ts';
import { openssl, opensslRun } from './openssl.ts';

let dir: string;
let env: NodeJS.ProcessEnv;
let csr: string;
let certificate: string;
let key: string;
let encryptedKey: string;

const lines = (pem: string) => pem.trimEnd().split('\n');
const body = (pem: string) => lines(pem).slice(1, -1);
const wrap = (pem: string, width: number) => {
  const all = lines(pem);
  const data = body(pem).join('');
  return [all[0], ...(data.match(new RegExp(`.{1,${width}}`, 'g')) ?? []), all.at(-1), ''].join('\n');
};
const withData = (pem: string, change: (data: string[]) => string[]) => {
  const all = lines(pem);
  return [all[0], ...change(body(pem)), all.at(-1), ''].join('\n');
};
const der = (pem: string) => new Uint8Array(Buffer.from(body(pem).join(''), 'base64'));

/** `der` with each constructed value given an indefinite length, as BER allows. */
function indefinite(bytes: Uint8Array, start = 0, end = bytes.length): Buffer {
  const parts: Buffer[] = [];
  for (let at = start; at < end;) {
    const tag = bytes[at] ?? 0;
    let length = bytes[at + 1] ?? 0;
    let content = at + 2;
    if (length & 0x80) {
      const count = length & 0x7f;
      length = 0;
      for (let i = 0; i < count; i++) length = length * 256 + (bytes[content + i] ?? 0);
      content += count;
    }
    parts.push(
      tag & 0x20
        ? Buffer.concat([Buffer.from([tag, 0x80]), indefinite(bytes, content, content + length), Buffer.from([0, 0])])
        : Buffer.from(bytes.subarray(at, content + length)),
    );
    at = content + length;
  }
  return Buffer.concat(parts);
}

/** The DER with the first UTF8String it holds sent as a constructed string in two pieces. */
function constructedString(bytes: Uint8Array): Buffer {
  const at = bytes.indexOf(0x0c);
  const length = bytes[at + 1] ?? 0;
  const content = bytes.subarray(at + 2, at + 2 + length);
  const pieces = Buffer.concat([
    Buffer.from([0x0c, 1]),
    content.subarray(0, 1),
    Buffer.from([0x0c, length - 1]),
    content.subarray(1),
  ]);
  return replace(bytes, at, at + 2 + length, Buffer.concat([Buffer.from([0x2c, pieces.length]), pieces]));
}

/** `bytes` with the value at `from` up to `to` replaced, and the lengths of the values around it fixed. */
function replace(bytes: Uint8Array, from: number, to: number, replacement: Buffer): Buffer {
  const encodeLength = (n: number) => {
    if (n < 0x80) return [n];
    const out: number[] = [];
    for (let rest = n; rest > 0; rest = Math.floor(rest / 256)) out.unshift(rest % 256);
    return [0x80 | out.length, ...out];
  };
  const walk = (start: number, end: number): Buffer => {
    const out: Buffer[] = [];
    for (let at = start; at < end;) {
      if (at === from) {
        out.push(replacement);
        at = to;
        continue;
      }
      const tag = bytes[at] ?? 0;
      let length = bytes[at + 1] ?? 0;
      let content = at + 2;
      if (length & 0x80) {
        const count = length & 0x7f;
        length = 0;
        for (let i = 0; i < count; i++) length = length * 256 + (bytes[content + i] ?? 0);
        content += count;
      }
      const valueEnd = content + length;
      if (tag & 0x20 && from >= content && to <= valueEnd) {
        const inner = walk(content, valueEnd);
        out.push(Buffer.concat([Buffer.from([tag, ...encodeLength(inner.length)]), inner]));
      } else {
        out.push(Buffer.from(bytes.subarray(at, valueEnd)));
      }
      at = valueEnd;
    }
    return Buffer.concat(out);
  };
  return walk(0, bytes.length);
}

type Kind = 'csr' | 'certificate';

/** The native reader's DER, or undefined when it refuses the input. */
function nativeRead(kind: Kind, input: string): Buffer | undefined {
  try {
    return Buffer.from(kind === 'csr' ? csrOpenSSLEncoding(input) : certificateOpenSSLEncoding(input));
  } catch {
    return undefined;
  }
}

async function opensslRead(kind: Kind, input: string): Promise<Buffer | undefined> {
  const out = await opensslRun([kind === 'csr' ? 'req' : 'x509', '-outform', 'DER'], input, env);
  return out.code === 0 ? out.stdout : undefined;
}

/** Both read `input`, or both refuse it, as `expected` says, and read the same DER. */
async function assertRead(kind: Kind, input: string, expected: 'read' | 'refused') {
  const [native, reference] = [nativeRead(kind, input), await opensslRead(kind, input)];
  assert.equal(reference ? 'read' : 'refused', expected, 'openssl');
  assert.equal(native ? 'read' : 'refused', expected, 'native');
  if (native && reference) assert.ok(native.equals(reference), 'the DER differs from what openssl writes');
}

before(async () => {
  dir = await mkdtemp(join(tmpdir(), 'pem-cases-'));
  const config = join(dir, 'openssl.cnf');
  await writeFile(config, '');
  env = { ...process.env, OPENSSL_CONF: config };
  key = await openssl(['genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256']);
  const keyFile = join(dir, 'key.pem');
  await writeFile(keyFile, key);
  csr = await openssl([
    'req',
    '-new',
    '-key',
    keyFile,
    '-subj',
    '/CN=reading test/O=Example',
    '-addext',
    'subjectAltName=DNS:a.example',
  ]);
  certificate = await openssl(['req', '-x509', '-key', keyFile, '-subj', '/CN=reading test CA', '-days', '1']);
  // Proc-Type: 4,ENCRYPTED and DEK-Info headers
  encryptedKey = await openssl(['pkey', '-in', keyFile, '-traditional', '-aes128', '-passout', 'pass:secret']);
});
after(() => rm(dir, { recursive: true, force: true }));

describe('PEM as `openssl req` reads it (CSRs)', () => {
  const cases: [string, () => string, 'read' | 'refused'][] = [
    ['as written', () => csr, 'read'],
    ['CRLF line endings', () => csr.replace(/\n/g, '\r\n'), 'read'],
    ['a UTF-8 byte order mark first', () => `\uFEFF${csr}`, 'read'],
    ['text before the BEGIN line', () => `Certificate Request:\n${csr}`, 'read'],
    ['lines of 76 characters', () => wrap(csr, 76), 'read'],
    ['lines longer than the 254 bytes a read takes', () => wrap(csr, 300), 'read'],
    ['the label NEW CERTIFICATE REQUEST', () => csr.replace(/CERTIFICATE REQUEST/g, 'NEW CERTIFICATE REQUEST'), 'read'],
    [
      'spaces and tabs inside the data',
      () => withData(csr, (data) => data.map((l) => `${l.slice(0, 9)} \t${l.slice(9)}`)),
      'read',
    ],
    ['a blank line after BEGIN', () => withData(csr, (data) => ['', ...data]), 'read'],
    ['a certificate before it', () => certificate + csr, 'read'],
    [
      'a blank line between data lines (the lines before it are a header)',
      () => withData(csr, (data) => [data[0] ?? '', '', ...data.slice(1)]),
      'refused',
    ],
    ['a Proc-Type header', () => withData(csr, (data) => ['Proc-Type: 4,ENCRYPTED', '', ...data]), 'refused'],
    ['a character outside base64', () => withData(csr, (data) => [`#${data[0] ?? ''}`, ...data.slice(1)]), 'refused'],
    [
      'a - inside the data, where decoding stops',
      () => withData(csr, (data) => [`${data[0] ?? ''}-`, ...data.slice(1)]),
      'refused',
    ],
    [
      'the last character of the data removed',
      () => withData(csr, (data) => [...data.slice(0, -1), (data.at(-1) ?? '').slice(0, -1)]),
      'refused',
    ],
    ['an END line with another label', () => csr.replace('END CERTIFICATE REQUEST', 'END CERTIFICATE'), 'refused'],
    [
      'a NUL inside a data line (fgets ends the line there)',
      () => withData(csr, (data) => [`${(data[0] ?? '').slice(0, 8)}\0${(data[0] ?? '').slice(8)}`, ...data.slice(1)]),
      'refused',
    ],
    [
      'a damaged block of another type before it',
      () => `-----BEGIN CERTIFICATE-----\n#\n-----END CERTIFICATE-----\n${csr}`,
      'refused',
    ],
    ['a header shorter than 11 characters', () => withData(csr, (data) => ['A: b', '', ...data]), 'refused'],
  ];
  for (const [name, input, expected] of cases) test(name, () => assertRead('csr', input(), expected));
});

describe('PEM as `openssl x509` reads it (certificates, through OSSL_STORE)', () => {
  const cases: [string, () => string, 'read' | 'refused'][] = [
    ['as written', () => certificate, 'read'],
    [
      'a damaged certificate block before a good one',
      () => `-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n${certificate}`,
      'read',
    ],
    ['a CSR and a key before it', () => csr + key + certificate, 'read'],
    ['the label TRUSTED CERTIFICATE', () => certificate.replace(/CERTIFICATE/g, 'TRUSTED CERTIFICATE'), 'read'],
    ['the label X509 CERTIFICATE', () => certificate.replace(/CERTIFICATE/g, 'X509 CERTIFICATE'), 'read'],
    [
      'a header shorter than 11 characters, which is ignored',
      () => withData(certificate, (data) => ['A: b', '', ...data]),
      'read',
    ],
    ['a Proc-Type header', () => withData(certificate, (data) => ['Proc-Type: 4,ENCRYPTED', '', ...data]), 'refused'],
    [
      'a character outside base64',
      () => withData(certificate, (data) => [`#${data[0] ?? ''}`, ...data.slice(1)]),
      'refused',
    ],
    ['only a CSR', () => csr, 'refused'],
    // without a terminal, OpenSSL reads the pass phrase of an encrypted block from the line after it
    [
      'an encrypted key, a blank line (its pass phrase), the certificate',
      () => `${encryptedKey}\n${certificate}`,
      'read',
    ],
    [
      'an encrypted key, a line of text (its pass phrase), the certificate',
      () => `${encryptedKey}x\n${certificate}`,
      'read',
    ],
    [
      'an encrypted key right before the certificate, whose BEGIN line is the pass phrase',
      () => encryptedKey + certificate,
      'refused',
    ],
    // read_string_inner looks for the newline with strchr, which stops at a NUL: it reads on, 3 bytes at a time
    [
      'an encrypted key, a pass phrase line with a NUL, the certificate, whose BEGIN line is read too',
      () => `${encryptedKey}a\0b\n${certificate}`,
      'refused',
    ],
    [
      'a key with an encryption header OpenSSL cannot read, right before the certificate (no pass phrase is read)',
      () => encryptedKey.replace(/DEK-Info: [^,]*/, 'DEK-Info: NO-SUCH-CIPHER') + certificate,
      'read',
    ],
    [
      'a NUL inside a data line (counted, but the line is copied up to it)',
      () =>
        withData(certificate, (data) => [
          `${(data[0] ?? '').slice(0, 8)}\0${(data[0] ?? '').slice(8)}`,
          ...data.slice(1),
        ]),
      'refused',
    ],
  ];
  for (const [name, input, expected] of cases) test(name, () => assertRead('certificate', input(), expected));
});

// ADR 0007: OpenSSL would decrypt an encrypted certificate block with the line after it as the pass phrase; the
// native reader refuses the input instead
test('an encrypted certificate block: OpenSSL reads on after its pass phrase line, the native reader refuses', async () => {
  const headers = /Proc-Type:[^\n]*\nDEK-Info:[^\n]*\n/.exec(encryptedKey)?.[0] ?? '';
  const encrypted = certificate.replace('-----\n', `-----\n${headers}\n`);
  const input = `${encrypted}x\n${certificate}`;
  assert.ok(await opensslRead('certificate', input), 'openssl');
  assert.throws(() => certificateOpenSSLEncoding(input), /an encrypted PEM block needs a pass phrase/);
});

// ADR 0007: OpenSSL reads a Microsoft key blob header and skips the blob's length; the native reader refuses the input
test('a Microsoft key blob header: OpenSSL skips the blob, the native reader refuses', async () => {
  const other = '\n-----BEGIN FOO-----\nAAAA\n-----END FOO-----\n';
  // a public RSA blob (RSA1) whose key covers the FOO block and the first certificate, with a length in ASCII bytes
  const headerFor = (covered: number) => {
    const header = Buffer.concat([Buffer.from('0602000000240000', 'hex'), Buffer.from('RSA1'), Buffer.alloc(4)]);
    header.writeUInt32LE(8 * (covered - 4), 12);
    return header;
  };
  let padding = '';
  while (!headerFor(Buffer.byteLength(`${padding}${other}${certificate}`)).every((byte) => byte < 0x80))
    padding += '\n';
  const header = headerFor(Buffer.byteLength(`${padding}${other}${certificate}`));
  const input = `${header.toString('latin1')}${padding}${other}${certificate}${certificate}`;
  assert.ok(await opensslRead('certificate', input), 'openssl');
  assert.throws(() => certificateOpenSSLEncoding(input), /Microsoft key blob or PVK header/);
});

describe('BER, which OpenSSL reads', () => {
  test('a CSR with indefinite lengths: read, with the request info as it was sent', () =>
    assertRead('csr', derToPEM(indefinite(der(csr)), 'CERTIFICATE REQUEST'), 'read'));
  test('a certificate with indefinite lengths: read, with the fingerprint over the signed part as sent', () =>
    assertRead('certificate', derToPEM(indefinite(der(certificate)), 'CERTIFICATE'), 'read'));
  test('a subject name sent as a constructed string', () =>
    assertRead('csr', derToPEM(constructedString(der(csr)), 'CERTIFICATE REQUEST'), 'read'));
  test('version-2 CSRs (ADR 0005)', async () => {
    for (const file of ['csr-version-2-meraki.pem', 'csr-version-2-scep-ca.pem']) {
      await assertRead('csr', await readFile(new URL(`../corpus/${file}`, import.meta.url), 'utf8'), 'read');
    }
  });
});
