// Differential fuzz test of how the native parser finds and decodes its input (src/pem.ts, src/ber.ts), against the
// openssl binary given the input on standard input, as node-openssl-cert2 gives it. Fixed CSRs and certificates
// (test/corpus/) are damaged at random, in the PEM text (line endings and lengths, NULs, a BOM, headers, encryption,
// labels, padding, other blocks) and in the DER (BER lengths and strings, flipped and cut bytes, values OpenSSL reads
// only at an ANY). For each input:
// - reading: the native reader and `openssl req|x509 -outform DER` accept or refuse it alike, and for one they read,
//   the DER OpenSSL writes is the native reader's;
// - after reading: the native parse refuses what node-openssl-cert2's parse refuses.
// The listed differences (ADR 0007) are counted, not failed: node-openssl-cert2 reads subject alternative names with
// its own PEM and DER reader, which refuses some inputs OpenSSL reads; and OpenSSL decrypts an encrypted certificate
// block with the line after it as the pass phrase, where the native reader refuses the input.
// PEMFUZZ_CASES sets the number of inputs per kind (default 1500), PEMFUZZ_SEED the seed (default 1): the same pair
// makes the same inputs. A failure prints both and the first inputs as JSON. PEMFUZZ_OUT=<file> appends every
// disagreement there, one JSON line each.
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { availableParallelism, tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { derToPEM } from '../../src/ca-sign-csr.ts';
import { certificateOpenSSLEncoding, csrOpenSSLEncoding, parseCertificate, parseCSR } from '../../src/parse.ts';
import { opensslRun } from './openssl.ts';
import { referenceParse, type ParseKind } from './parse-reference.ts';

const CASES = Number(process.env.PEMFUZZ_CASES ?? 1500);
const SEED = Number(process.env.PEMFUZZ_SEED ?? 1);

let dir: string;
let env: NodeJS.ProcessEnv;

const run = (args: string[], input: string) => opensslRun(args, input, env);

// --- seeded random choices (mulberry32) ---

function random(seed: number) {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
  };
  const int = (n: number) => Math.floor(next() * n);
  const pick = <T>(items: readonly T[]): T => items[int(items.length)] as T;
  return { next, int, pick };
}
type Random = ReturnType<typeof random>;

// --- damage to the PEM text ---

const CHARACTERS = [
  '\0',
  '\r',
  '\t',
  ' ',
  '\v',
  '\f',
  '-',
  '=',
  ':',
  '\n',
  '\uFEFF',
  'é',
  '\u0085',
  'A',
  '/',
  '+',
  '#',
];
const LABELS = [
  'CERTIFICATE REQUEST',
  'NEW CERTIFICATE REQUEST',
  'CERTIFICATE',
  'X509 CERTIFICATE',
  'TRUSTED CERTIFICATE',
  'X509 CRL',
  'PRIVATE KEY',
  'FOO',
  'certificate request',
  'CERTIFICATE  REQUEST',
  '',
];
const HEADERS = [
  'Proc-Type: 4,ENCRYPTED',
  'Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF',
  'Proc-Type: 4,MIC-ONLY',
  'Foo: bar',
  ':',
  'Comment: x',
];
const WIDTHS = [1, 3, 4, 5, 63, 64, 65, 76, 200, 253, 254, 255, 256, 300, 509, 100000];

const splitLines = (text: string) => text.split('\n');

function rewrap(pem: string, width: number): string {
  const lines = splitLines(pem);
  const begin = lines.findIndex((line) => line.startsWith('-----BEGIN'));
  const end = lines.findIndex((line, i) => i > begin && line.startsWith('-----END'));
  if (begin < 0 || end < 0) return pem;
  const body = lines.slice(begin + 1, end).join('');
  const wrapped = body.match(new RegExp(`.{1,${width}}`, 'gs')) ?? [];
  return [...lines.slice(0, begin + 1), ...wrapped, ...lines.slice(end)].join('\n');
}

/** One damage to the text, chosen at random. */
function damageText(r: Random, pem: string, others: string[]): string {
  const at = r.int(pem.length + 1);
  const lines = splitLines(pem);
  const line = r.int(lines.length);
  switch (r.int(17)) {
    case 0:
      return pem.slice(0, at) + r.pick(CHARACTERS) + pem.slice(at);
    case 1:
      return pem.slice(0, at) + pem.slice(at + 1);
    case 2:
      return pem.slice(0, at) + r.pick(CHARACTERS) + pem.slice(at + 1);
    case 3:
      lines.splice(line, 0, lines[line] ?? '');
      return lines.join('\n');
    case 4:
      lines.splice(line, 1);
      return lines.join('\n');
    case 5:
      lines.splice(line, 2, (lines[line] ?? '') + (lines[line + 1] ?? ''));
      return lines.join('\n');
    case 6:
      return rewrap(pem, r.pick(WIDTHS));
    case 7: {
      const begin = lines.findIndex((l) => l.startsWith('-----BEGIN'));
      lines.splice(begin + 1, 0, ...(r.int(2) ? [r.pick(HEADERS)] : []), ...(r.int(3) ? [''] : []));
      return lines.join('\n');
    }
    case 8: {
      const label = r.pick(LABELS);
      const which = r.int(3);
      return pem
        .replace(/-----BEGIN [^-]*-----/, (m) => (which !== 1 ? `-----BEGIN ${label}-----` : m))
        .replace(/-----END [^-]*-----/, (m) => (which !== 0 ? `-----END ${label}-----` : m));
    }
    case 9:
      return r.pick(['junk\n', 'Certificate:\n    Data:\n', '\n\n', '-----BEGIN', 'x~\n', '\0\n', '\uFEFF']) + pem;
    case 10:
      return pem + r.pick(['junk\n', '\n', '\0', '-----END CERTIFICATE-----\n', ...others]);
    case 11:
      return r.pick(others) + pem;
    case 12:
      return pem.replace(/\n/g, '\r\n');
    case 13:
      return pem.replace(/=/g, '') + (r.int(2) ? '' : '=');
    case 14:
      lines.splice(line, 0, '');
      return lines.join('\n');
    case 15:
      return pem.replace(/\n/g, () => r.pick([' \n', '\t\n', '\n', '\n', ' \n']));
    default:
      // the same object twice, the first one damaged
      return damageText(r, pem, []) + pem;
  }
}

// --- damage to the DER ---

interface Node {
  start: number;
  headerEnd: number;
  end: number;
  constructed: boolean;
}

/** Every DER value inside `der`, outermost first. */
function nodes(der: Uint8Array, start = 0, end = der.length, out: Node[] = []): Node[] {
  for (let at = start; at < end;) {
    const tag = der[at] ?? 0;
    let length = der[at + 1] ?? 0;
    let headerEnd = at + 2;
    if (length & 0x80) {
      const count = length & 0x7f;
      length = 0;
      for (let i = 0; i < count; i++) length = length * 256 + (der[headerEnd + i] ?? 0);
      headerEnd += count;
    }
    const node = { start: at, headerEnd, end: headerEnd + length, constructed: (tag & 0x20) !== 0 };
    if (node.end > end || (tag & 0x1f) === 0x1f) return out;
    out.push(node);
    if (node.constructed) nodes(der, headerEnd, node.end, out);
    at = node.end;
  }
  return out;
}

// high tag numbers, universal tags past BMPString, SEQUENCEs sent as BER or holding what isn't BER
const AT_ANY = [
  '1f1f0141',
  '9f1f0141',
  '9f80050141',
  '000141',
  '1f280141',
  '3f10020500',
  '30800201010000',
  '3003010200',
];

const lengthOctets = (n: number) => {
  if (n < 0x80) return [n];
  const bytes: number[] = [];
  for (let rest = n; rest > 0; rest = Math.floor(rest / 256)) bytes.unshift(rest % 256);
  return [0x80 | bytes.length, ...bytes];
};

/** `der` with the value `node` re-encoded by `encode(tag, content)`, and every enclosing length fixed. */
function replaceNode(der: Uint8Array, node: Node, replacement: Uint8Array): Uint8Array {
  const out = Buffer.concat([der.subarray(0, node.start), replacement, der.subarray(node.end)]);
  // fix the definite lengths of the values that contain it, innermost first
  const delta = replacement.length - (node.end - node.start);
  if (delta === 0) return out;
  const parents = nodes(der).filter((p) => p.start < node.start && p.end >= node.end && p.constructed);
  let bytes: Buffer = out;
  for (const parent of parents.sort((a, b) => b.start - a.start)) {
    const tag = bytes[parent.start] ?? 0;
    const oldLength = parent.end - parent.headerEnd;
    const header = Buffer.from([tag, ...lengthOctets(oldLength + delta)]);
    const shift = header.length - (parent.headerEnd - parent.start);
    bytes = Buffer.concat([bytes.subarray(0, parent.start), header, bytes.subarray(parent.headerEnd)]);
    if (shift !== 0) return damageFallback(bytes);
  }
  return bytes;
}

// a parent's length grew a byte: the result is damaged in a way the other cases cover; keep it as it is
const damageFallback = (bytes: Buffer) => bytes;

/** One damage to the DER, chosen at random. */
function damageDER(r: Random, der: Uint8Array): Uint8Array {
  const all = nodes(der);
  if (!all.length) return der;
  const node = r.pick(all);
  const tag = der[node.start] ?? 0;
  const content = der.subarray(node.headerEnd, node.end);
  switch (r.int(9)) {
    case 7:
      // a value OpenSSL reads at an ANY (a name's value, an algorithm's parameters) and keeps or writes back as DER
      return replaceNode(der, node, Buffer.from(r.pick(AT_ANY), 'hex'));
    case 0:
      // an indefinite length
      if (!node.constructed) return der;
      return replaceNode(der, node, Buffer.concat([Buffer.from([tag, 0x80]), content, Buffer.from([0, 0])]));
    case 1: {
      // a longer length than needed
      const extra = r.int(3);
      const octets = [
        ...Array<number>(extra).fill(0),
        ...lengthOctets(content.length).filter((_, i, a) => a.length === 1 || i),
      ];
      return replaceNode(der, node, Buffer.concat([Buffer.from([tag, 0x80 | octets.length, ...octets]), content]));
    }
    case 2: {
      // a string in two pieces
      if (node.constructed || content.length < 2) return der;
      const cut = 1 + r.int(content.length - 1);
      const piece = (bytes: Uint8Array) => Buffer.concat([Buffer.from([tag, ...lengthOctets(bytes.length)]), bytes]);
      const pieces = Buffer.concat([piece(content.subarray(0, cut)), piece(content.subarray(cut))]);
      return replaceNode(der, node, Buffer.concat([Buffer.from([tag | 0x20, ...lengthOctets(pieces.length)]), pieces]));
    }
    case 3: {
      const copy = Buffer.from(der);
      const at = r.int(copy.length);
      copy[at] = (copy[at] ?? 0) ^ (1 << r.int(8));
      return copy;
    }
    case 4:
      return der.subarray(0, r.int(der.length));
    case 5:
      return Buffer.concat([der, Buffer.from(r.pick(['00', '0000', '3000', 'ff', '300380']), 'hex')]);
    case 6: {
      const copy = Buffer.from(der);
      const at = node.start + 1;
      copy[at] = ((copy[at] ?? 0) + r.pick([1, -1, 0x80])) & 0xff;
      return copy;
    }
    default:
      // an end-of-contents where a value should be
      return replaceNode(der, node, Buffer.concat([Buffer.from([0, 0]), der.subarray(node.start, node.end)]));
  }
}

// --- the inputs ---

type Outcome = { der: Buffer } | { error: string };

interface Kind {
  name: ParseKind;
  label: string;
  /** native reading: the DER OpenSSL would write for what it read, or the refusal */
  read: (input: string) => Outcome;
  /** the native parse after reading, which also refuses what node-openssl-cert2 refuses after reading */
  parse: (input: string) => unknown;
  /** openssl's reading: `-outform DER` */
  load: (input: string) => Promise<Outcome>;
}

const outcome = (encode: () => Uint8Array): Outcome => {
  try {
    return { der: Buffer.from(encode()) };
  } catch (err) {
    return { error: (err as Error).message };
  }
};

const load = async (command: string, input: string): Promise<Outcome> => {
  const out = await run([command, '-outform', 'DER'], input);
  return out.code === 0 ? { der: out.stdout } : { error: out.stderr.split('\n').slice(0, 2).join(' ') };
};

const CSR: Kind = {
  name: 'csr',
  label: 'CERTIFICATE REQUEST',
  read: (input) => outcome(() => csrOpenSSLEncoding(input)),
  parse: parseCSR,
  load: (input) => load('req', input),
};

const CERTIFICATE: Kind = {
  name: 'certificate',
  label: 'CERTIFICATE',
  read: (input) => outcome(() => certificateOpenSSLEncoding(input)),
  parse: parseCertificate,
  load: (input) => load('x509', input),
};

// the listed differences (ADR 0007): node-openssl-cert2's own subject alternative name reader refusing what OpenSSL
// read, and an encrypted certificate block, which OpenSSL decrypts with the line after it and the native reader refuses
const CERT2_SAN_READER = 'Unable to read the subject alternative names: ';
const CERT2_SAN_DIFFERENCE = 'listed: node-openssl-cert2 subject alternative name reader';
const ENCRYPTED_REFUSAL = 'an encrypted PEM block needs a pass phrase';
const ENCRYPTED_DIFFERENCE = 'listed: encrypted certificate block';
const LISTED = [CERT2_SAN_DIFFERENCE, ENCRYPTED_DIFFERENCE];

/** Where the native side and the reference disagree on `input`, or undefined. */
async function disagreement(kind: Kind, input: string): Promise<string | undefined> {
  const [loaded, read] = [await kind.load(input), kind.read(input)];
  if ('der' in loaded && 'error' in read && read.error.includes(ENCRYPTED_REFUSAL)) return ENCRYPTED_DIFFERENCE;
  if ('der' in loaded !== 'der' in read) return 'der' in read ? 'read: native only' : 'read: openssl only';
  if ('der' in loaded && 'der' in read && !loaded.der.equals(read.der)) return 'read: different DER';
  if (!('der' in read)) return undefined;
  // after reading: the native parse refuses what node-openssl-cert2 refuses, and nothing else
  let parsed = true;
  try {
    kind.parse(input);
  } catch {
    parsed = false;
  }
  const reference = await referenceParse(kind.name, input);
  if (parsed === 'data' in reference) return undefined;
  if (parsed && 'error' in reference && reference.error.startsWith(CERT2_SAN_READER)) return CERT2_SAN_DIFFERENCE;
  return parsed ? 'parse: native only' : 'parse: node-openssl-cert2 only';
}

/** One input: a seed object damaged 1 to 3 times, in its text or its DER. */
function input(r: Random, seeds: string[], kind: Kind, others: string[]): string {
  let pem = r.pick(seeds);
  for (let i = 1 + r.int(3); i > 0; i--) {
    if (r.int(3) === 0) {
      const body = /-----BEGIN [^-]*-----\n([\s\S]*?)-----END/.exec(pem)?.[1];
      if (!body) continue;
      const der = damageDER(r, new Uint8Array(Buffer.from(body, 'base64')));
      pem = derToPEM(der, kind.label);
    } else {
      pem = damageText(r, pem, others);
    }
  }
  return pem;
}

// Fixed objects, so a seed always makes the same inputs: test/corpus/pem-fuzz/ (made once with `openssl req`, for P-256,
// RSA-2048 and Ed25519 keys) and the version-2 CSRs.
const corpusFile = (file: string) => readFile(new URL(`../corpus/${file}`, import.meta.url), 'utf8');

// an encrypted block OpenSSL asks a pass phrase for, the line after it; the data is no key, so it never decrypts
const ENCRYPTED_BLOCK = [
  '-----BEGIN EC PRIVATE KEY-----',
  'Proc-Type: 4,ENCRYPTED',
  'DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF',
  '',
  Buffer.alloc(48, 0x5a).toString('base64'),
  '-----END EC PRIVATE KEY-----',
  '',
].join('\n');

async function seedObjects() {
  const keyTypes = ['ec', 'rsa', 'ed25519'];
  const csrs = await Promise.all(
    [
      ...keyTypes.map((type) => `pem-fuzz/csr-${type}.pem`),
      'csr-version-2-meraki.pem',
      'csr-version-2-scep-ca.pem',
    ].map(corpusFile),
  );
  const certificates = await Promise.all(keyTypes.map((type) => corpusFile(`pem-fuzz/certificate-${type}.pem`)));
  const crl = '-----BEGIN X509 CRL-----\nMAA=\n-----END X509 CRL-----\n';
  return { csrs, certificates, others: [await corpusFile('pem-fuzz/public-key-ec.pem'), ENCRYPTED_BLOCK, crl] };
}

/** Runs `count` inputs of `kind` through both, a few at a time; the disagreements, and how many openssl read. */
async function fuzz(kind: Kind, seeds: string[], others: string[], seed: number, count: number) {
  const r = random(seed);
  const inputs = Array.from({ length: count }, () => input(r, seeds, kind, [...others, ...seeds]));
  const disagreements: { kind: string; input: string; native: unknown; openssl: unknown }[] = [];
  let next = 0;
  let accepted = 0;
  const listed = new Map(LISTED.map((difference) => [difference, 0]));
  const worker = async () => {
    while (next < inputs.length) {
      const text = inputs[next++] ?? '';
      const found = await disagreement(kind, text);
      if (!found?.startsWith('read:') && 'der' in kind.read(text)) accepted++;
      const count = found === undefined ? undefined : listed.get(found);
      if (count !== undefined) {
        listed.set(found ?? '', count + 1);
      } else if (found) {
        disagreements.push({ kind: found, input: text, native: kind.read(text), openssl: await kind.load(text) });
      }
    }
  };
  await Promise.all(Array.from({ length: availableParallelism() }, worker));
  return { disagreements, accepted, listed };
}

describe(`PEM and BER reading against the openssl binary (seed ${SEED}, ${CASES} inputs per kind)`, () => {
  let seeds: Awaited<ReturnType<typeof seedObjects>>;

  before(async () => {
    dir = await mkdtemp(join(tmpdir(), 'pem-fuzz-'));
    const config = join(dir, 'openssl.cnf');
    await writeFile(config, '');
    env = { ...process.env, OPENSSL_CONF: config };
    seeds = await seedObjects();
  });
  after(() => rm(dir, { recursive: true, force: true }));

  for (const kind of [CSR, CERTIFICATE]) {
    test(`${kind.name}: same accept or refuse, same DER`, async (t) => {
      const objects = kind === CSR ? seeds.csrs : seeds.certificates;
      // the undamaged objects first: both read them
      for (const pem of objects) assert.ok('der' in kind.read(pem), `native refuses an undamaged ${kind.name}`);
      const seed = SEED + (kind === CSR ? 0 : 1);
      const { disagreements, accepted, listed } = await fuzz(kind, objects, seeds.others, seed, CASES);
      const listedText = [...listed].map(([difference, count]) => `${count} ${difference}`).join(', ');
      t.diagnostic(`${accepted} of ${CASES} read by both; ${listedText}`);
      if (process.env.PEMFUZZ_OUT) {
        await writeFile(process.env.PEMFUZZ_OUT, disagreements.map((d) => `${JSON.stringify(d)}\n`).join(''), {
          flag: 'a',
        });
      }
      assert.ok(
        accepted > CASES / 10,
        `only ${accepted} inputs were accepted: the damage is too heavy to test reading`,
      );
      assert.deepEqual(
        disagreements.slice(0, 5).map((d) => JSON.stringify(d)),
        [],
        `${disagreements.length} of ${CASES} inputs disagree (PEMFUZZ_SEED=${SEED} PEMFUZZ_CASES=${CASES})`,
      );
    });
  }
});
