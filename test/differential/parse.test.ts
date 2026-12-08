// The native parser (parseCertificate, parseCSR) against node-openssl-cert2 0.7.45's x509.parse and csr.parse: every
// CSR, CA and issued certificate of the signing corpus, and certificates and CSRs built byte by byte for encodings the
// openssl command line can't make. The results must be identical, apart from what node-openssl-cert2 never returns
// (unrecognized.extensions) and the deliberate differences tested in src/parse.test.ts.
import assert from 'node:assert/strict';
import { availableParallelism } from 'node:os';
import { describe, test } from 'node:test';
import { corpus } from './corpus.ts';
import {
  BMP,
  IA5,
  PRINTABLE,
  T61,
  UNIVERSAL,
  UTF8,
  attribute,
  bool,
  certificate,
  cn,
  csr,
  extension,
  extensionRequest,
  integer,
  name,
  oid,
  seq,
  set,
  tagged,
  text,
} from './der-builder.ts';
import { derToPEM } from '../../src/ca-sign-csr.ts';
import { readChildren, readTlv, type Tlv } from '../../src/der.ts';
import { openssl } from './openssl.ts';
import { nativeParse, parseDifferences, referenceParse, type ParseKind } from './parse-reference.ts';
import { referenceSigner } from './reference.ts';

process.env.TZ = 'UTC';

async function assertSameParse(kind: ParseKind, pem: string, label: string) {
  const reference = await referenceParse(kind, pem);
  const native = nativeParse(kind, pem);
  assert.ok(
    !('error' in reference),
    `${label}: node-openssl-cert2 failed: ${'error' in reference ? reference.error : ''}`,
  );
  assert.deepEqual(parseDifferences(reference, native), [], `${label} parses differently`);
}

describe('parse: the signing corpus', { concurrency: availableParallelism() }, () => {
  for (const c of corpus) {
    test(c.name, async () => {
      const params = await c.build();
      await assertSameParse('csr', params.csr, 'CSR');
      await assertSameParse('certificate', params.ca, 'CA certificate');
      // the certificate the reference issues, where it issues one
      const issued = await referenceSigner(params).catch(() => undefined);
      if (issued) await assertSameParse('certificate', issued, 'issued certificate');
    });
  }
});

// --- built cases ---

const bmp = (value: string) => Buffer.from(value, 'utf16le').swap16();
const ucs4 = (value: string) => {
  const codes = Array.from(value, (character) => character.codePointAt(0) ?? 0);
  const bytes = Buffer.alloc(codes.length * 4);
  codes.forEach((code, i) => bytes.writeUInt32BE(code, i * 4));
  return bytes;
};

// general names
const dns = (value: string | Uint8Array) => text(0x82, value);
const email = (value: string) => text(0x81, value);
const uri = (value: string | Uint8Array) => text(0x86, value);
const ip = (hex: string) => tagged(0x87, Buffer.from(hex, 'hex'));
const rid = (dotted: string) => tagged(0x88, oid(dotted).subarray(2));
const dirName = (value: Uint8Array) => tagged(0xa4, value);
const otherName = (type: string, value: Uint8Array) => tagged(0xa0, oid(type), tagged(0xa0, value));
const san = (...names: Uint8Array[]) => extension('2.5.29.17', seq(...names));

const OCSP = '1.3.6.1.5.5.7.48.1';
const CA_ISSUERS = '1.3.6.1.5.5.7.48.2';
const CA_REPOSITORY = '1.3.6.1.5.5.7.48.5';
const keyUsage = (bits: number[], critical = false) =>
  extension('2.5.29.15', tagged(0x03, Buffer.from(bits)), critical);

// a name with one common name whose value is these bytes (a SEQUENCE: OpenSSL keeps it as sent and prints those bytes)
const commonNameValue = (hex: string) => seq(set(seq(oid('2.5.4.3'), Buffer.from(hex, 'hex'))));
// ecdsa-with-SHA256 with parameters OpenSSL reads as ANY: written back as sent, or as DER (the thumbprint is over them)
const ecdsaWith = (hex: string) => seq(oid('1.2.840.10045.4.3.2'), Buffer.from(hex, 'hex'));

const certificateCases: Record<string, Parameters<typeof certificate>[0]> = {
  'subject string types': {
    subject: name(
      [['2.5.4.6', PRINTABLE, 'US']],
      [['2.5.4.8', T61, Buffer.from([0x63, 0x61, 0x66, 0xe9])]],
      [['2.5.4.10', BMP, bmp('Ünïcode Org')]],
      [['2.5.4.11', UNIVERSAL, ucs4('Unit 🚀')]],
      [['1.2.840.113549.1.9.1', IA5, Buffer.from('é@example.com')]],
      [['2.5.4.3', UTF8, 'naïve 日本 🚀']],
    ),
  },
  'subject escapes': {
    subject: name(
      [['2.5.4.3', UTF8, '#lead']],
      [['2.5.4.10', UTF8, ' spaced  out ']],
      [['2.5.4.11', UTF8, 'a,b+c"d<e>f;g\\h\\41']],
      [['2.5.4.7', UTF8, 'ctl\x01\x7f\x1fend']],
      [['2.5.4.8', UTF8, 'a=b/c']],
    ),
  },
  // node-openssl-cert2 cuts Issuer and Subject String at the first ':'
  'subject and issuer with colons': {
    subject: name([['2.5.4.3', UTF8, 'host:443']], [['2.5.4.10', UTF8, 'x']]),
    issuer: name([['2.5.4.10', UTF8, 'a ']], [['2.5.4.3', UTF8, 'urn:ca']]),
  },
  // the escaped trailing space loses its space to trim and keeps the backslash
  'subject ending in a space': { subject: name([['2.5.4.10', UTF8, 'org']], [['2.5.4.3', UTF8, 'end ']]) },
  'subject multi-valued with an unknown and a repeated type': {
    subject: name(
      [
        ['2.5.4.3', UTF8, 'one'],
        ['2.5.4.10', UTF8, 'two'],
      ],
      [['1.2.3.4.5', UTF8, 'unknown']],
      [['2.5.4.11', UTF8, 'u1']],
      [['2.5.4.11', UTF8, 'u2']],
      [['0.9.2342.19200300.100.1.25', IA5, 'example']],
      [['2.5.4.72', UTF8, 'role']],
    ),
  },
  'empty subject': { subject: seq() },
  // OpenSSL shows a BIT STRING without its unused-bits count and a SEQUENCE as its whole encoding
  'subject value as a BIT STRING': {
    subject: seq(set(seq(oid('2.5.4.3'), tagged(0x03, Buffer.from([0, 0x61, 0x62]))))),
  },
  'subject value with a universal tag OpenSSL has no type for': {
    subject: seq(set(seq(oid('2.5.4.3'), tagged(0x1d, Buffer.from('ab'))))),
  },
  'subject value as a SEQUENCE': { subject: seq(set(seq(oid('2.5.4.3'), seq(text(UTF8, 'ab'))))) },
  'signature algorithm with a dotted OID past 79 characters': {
    signatureAlgorithm: seq(oid(`1.2.${'987654321.'.repeat(8)}1`)),
  },
  // serials OpenSSL prints on the same line: node-openssl-cert2 reads the next one
  'serial 1': { serial: '01' },
  'serial 0': { serial: '00' },
  'serial 2^63-1': { serial: '7fffffffffffffff' },
  'serial 2^63': { serial: '008000000000000000' },
  'serial -5': { serial: 'fb' },
  'serial -1': { serial: 'ff' },
  'serial -2^63': { serial: '8000000000000000' },
  'serial negative, long': { serial: '80000000000000000001' },
  'key usage without bits': { extensions: [keyUsage([0])] },
  'key usage, every bit, critical': { extensions: [keyUsage([7, 0xff, 0x80], true)] },
  'key usage with an unused bit set': { extensions: [keyUsage([7, 0x81])] },
  'key usage past the named bits': { extensions: [keyUsage([6, 0x00, 0x40])] },
  'extended key usage': {
    extensions: [
      extension(
        '2.5.29.37',
        seq(
          ...[
            '1.3.6.1.5.5.7.3.1',
            '1.3.6.1.5.5.7.3.2',
            '1.3.6.1.4.1.311.10.3.3',
            '1.3.6.1.4.1.311.20.2.2',
            '1.3.6.1.4.1.311.10.3.4',
            '1.2.3.4.5',
            '2.23.133.8.1',
          ].map(oid),
        ),
        true,
      ),
    ],
  },
  'extended key usage, empty': { extensions: [extension('2.5.29.37', seq())] },
  'basic constraints, empty': { extensions: [extension('2.5.29.19', seq())] },
  'basic constraints, CA with path length': {
    extensions: [extension('2.5.29.19', seq(bool(true), integer('03')), true)],
  },
  'TLS feature': { extensions: [extension('1.3.6.1.5.5.7.1.24', seq(integer('05'), integer('11'), integer('63')))] },
  'TLS feature, empty': { extensions: [extension('1.3.6.1.5.5.7.1.24', seq())] },
  'authority information access': {
    extensions: [
      extension(
        '1.3.6.1.5.5.7.1.1',
        seq(
          seq(oid(OCSP), uri('http://ocsp.example/a - b')),
          seq(oid(OCSP), dns('ocsp.example')),
          seq(oid(CA_ISSUERS), uri('http://ca.example/ca.crt')),
          seq(oid(CA_ISSUERS), ip('0a000001')),
          seq(oid(CA_REPOSITORY), uri('http://repo.example/')),
        ),
      ),
    ],
  },
  'authority information access without OCSP or CA issuers': {
    extensions: [extension('1.3.6.1.5.5.7.1.1', seq(seq(oid(CA_REPOSITORY), uri('http://repo.example/'))))],
  },
  'CRL distribution points': {
    extensions: [
      extension(
        '2.5.29.31',
        seq(
          seq(
            tagged(0xa0, tagged(0xa0, uri('http://crl.example/a.crl'), dns('URI:dns.example'), email('a@b.example'))),
            tagged(0x81, Buffer.from([0x05, 0x60])),
            tagged(0xa2, uri('http://issuer.example/'), dirName(cn('URI: in a name'))),
          ),
          seq(tagged(0xa0, tagged(0xa1, seq(oid('2.5.4.3'), text(UTF8, 'relative'))))),
          seq(tagged(0xa0, tagged(0xa0, uri(Buffer.from('http://crl.example/caf\xe9', 'latin1'))))),
        ),
      ),
    ],
  },
  'CRL distribution points without URIs': {
    extensions: [extension('2.5.29.31', seq(seq(tagged(0xa0, tagged(0xa0, dns('crl.example'))))))],
  },
  'repeated extensions keep their first place and last value': {
    extensions: [keyUsage([7, 0x80]), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.1'))), keyUsage([1, 0x04], true)],
  },
  'extensions without a decoder': {
    extensions: [
      extension('2.5.29.14', octetsOf('0102')),
      extension('2.5.29.32', seq(seq(oid('2.5.29.32.0')))),
      extension('1.3.6.1.4.1.311.21.7', seq(oid('1.2.3'), integer('64'))),
      extension('1.2.3.4.5.6', text(UTF8, 'custom'), true),
    ],
  },
  'subject alternative names, every type': {
    extensions: [
      san(
        dns('a.example'),
        dns('ü.example'),
        email('user@example.com'),
        uri('https://u.example/a, DNS:b'),
        ip('c0000201'),
        ip('20010db8000000000000000000000001'),
        ip('0102030405'),
        rid('1.2.3.4'),
        dirName(name([['2.5.4.10', UTF8, 'Acme, Inc.']], [['2.5.4.3', UTF8, 'dév/x+y']])),
        dirName(
          name([
            ['2.5.4.1', UTF8, 'alias'],
            ['1.2.3.4', PRINTABLE, 'x'],
          ]),
        ),
        otherName('1.3.6.1.4.1.311.20.2.3', text(UTF8, 'e, DNS:evil.example, DNS:u@corp.example')),
        otherName('1.2.3.4', text(IA5, 'ia5')),
        otherName('1.2.3.5', text(0x12, '12345')),
        otherName('1.2.3.6', text(0x17, '260101000000Z')),
        otherName('1.3.6.1.4.1.311.25.1', tagged(0x04, Buffer.from('guid'))),
        otherName('1.3.6.1.5.5.7.8.3', seq(text(UTF8, 'SN-12345'))),
        otherName('1.3.6.1.5.5.7.8.3', seq(text(UTF8, 'SN-1'), oid('1.2.3'))),
        tagged(0xa3, seq()),
        tagged(0xa5, tagged(0xa1, text(UTF8, 'party'))),
      ),
    ],
  },
  'two subject alternative name extensions: the last counts': {
    extensions: [san(dns('first.example')), san(dns('second.example'), otherName('1.2.9', seq()))],
  },
  'a subject value sent as a SEQUENCE whose inside is not BER': { subject: commonNameValue('3003010200') },
  'an issuer value sent as a SEQUENCE with an indefinite length': { issuer: commonNameValue('30800201010000') },
  ...Object.fromEntries(
    Object.entries({
      'a context-specific value with a long length': '80810100',
      'a context-specific value with a high tag number in more bytes than needed': '9f80050141',
      'a SEQUENCE with a high tag number': '3f10020500',
      'a SEQUENCE with an indefinite length': '30800500 0000',
      'a SEQUENCE whose inside is not BER': '3003010200',
      'universal tag 0': '000141',
      'universal tag 31': '1f1f0141',
      'universal tag 40': '1f280141',
    }).map(([what, hex]) => [
      `signature algorithm parameters: ${what}`,
      { signatureAlgorithm: ecdsaWith(hex.replace(/\s/g, '')) },
    ]),
  ),
};

function octetsOf(hex: string) {
  return tagged(0x04, Buffer.from(hex, 'hex'));
}

const challenge = (tag: number, value: string | Uint8Array) => attribute('1.2.840.113549.1.9.7', text(tag, value));

const csrCases: Record<string, Parameters<typeof csr>[0]> = {
  'no attributes': {},
  'challenge password with a colon': { attributes: [challenge(PRINTABLE, 'pass:word')] },
  'challenge password over two lines': { attributes: [challenge(UTF8, 'line1\r\nline2')] },
  'challenge password as BMPString': { attributes: [challenge(BMP, bmp('secret'))] },
  'two challenge passwords: the last counts': {
    attributes: [challenge(PRINTABLE, 'first'), challenge(IA5, 'second')],
  },
  'challenge password with two values: the first counts': {
    attributes: [attribute('1.2.840.113549.1.9.7', text(UTF8, 'one'), text(UTF8, 'two'))],
  },
  'other attributes': {
    attributes: [
      attribute('1.3.6.1.4.1.311.13.2.3', text(IA5, '10.0.19045.2')),
      attribute('1.2.840.113549.1.9.2', text(UTF8, 'unstructured')),
    ],
  },
  'extension request': {
    attributes: [
      extensionRequest([
        san(dns('csr.example'), otherName('1.3.6.1.4.1.311.20.2.3', text(UTF8, 'u@corp.example'))),
        keyUsage([5, 0xa0], true),
        extension('1.3.6.1.5.5.7.1.24', seq(integer('05'))),
        extension('1.3.6.1.4.1.311.20.2', text(BMP, bmp('Machine'))),
      ]),
    ],
  },
  // OpenSSL reads no extensions from an extension request it can't decode
  'extension request that is not a SEQUENCE': { attributes: [attribute('1.2.840.113549.1.9.14', integer('01'))] },
  'extension request with an INTEGER for a value': {
    attributes: [extensionRequest([seq(oid('2.5.29.15'), integer('01'))])],
  },
  'a subject value sent as a SEQUENCE whose inside is not BER': { subject: commonNameValue('3003010200') },
  'a subject value sent as a SEQUENCE with an indefinite length': { subject: commonNameValue('30800201010000') },
  // high tag numbers, which OpenSSL reads at an ANY
  'attribute values with high tag numbers': {
    attributes: [
      attribute('1.2.3.4', Buffer.from('9f1f0141', 'hex')),
      attribute('1.2.3.5', Buffer.from('1f1f0141', 'hex')),
      attribute('1.2.840.113549.1.9.7', Buffer.from('bf1f020500', 'hex')),
    ],
  },
  // OpenSSL takes PKCS #9's extension request before Microsoft's
  'both extension requests': {
    attributes: [
      extensionRequest([san(dns('ms.example'))], '1.3.6.1.4.1.311.2.1.14'),
      extensionRequest([san(dns('pkcs9.example'))]),
    ],
  },
};

// public keys of every kind the parser sizes, made with the openssl command line
async function publicKey(args: string[]): Promise<Uint8Array> {
  const key = await openssl(['genpkey', ...args]);
  const pem = await openssl(['pkey', '-pubout'], key);
  return new Uint8Array(Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ''), 'base64'));
}

const keyCases: Record<string, string[]> = {
  'EC brainpoolP512t1': ['-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:brainpoolP512t1'],
  'EC sect571k1': ['-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:sect571k1'],
  'EC P-384, explicit parameters': [
    '-algorithm',
    'EC',
    '-pkeyopt',
    'ec_paramgen_curve:P-384',
    '-pkeyopt',
    'ec_param_enc:explicit',
  ],
  'RSA-PSS': ['-algorithm', 'RSA-PSS', '-pkeyopt', 'rsa_keygen_bits:2048'],
  ED448: ['-algorithm', 'ED448'],
  X25519: ['-algorithm', 'X25519'],
  DH: ['-algorithm', 'DH', '-pkeyopt', 'group:ffdhe2048'],
  'ML-KEM-768': ['-algorithm', 'ML-KEM-768'],
};

describe('parse: built certificates', { concurrency: availableParallelism() }, () => {
  for (const [label, spec] of Object.entries(certificateCases)) {
    test(label, () => assertSameParse('certificate', certificate(spec), label));
  }
});

describe('parse: built CSRs', { concurrency: availableParallelism() }, () => {
  for (const [label, spec] of Object.entries(csrCases)) {
    test(label, () => assertSameParse('csr', csr(spec), label));
  }
});

describe('parse: public keys', { concurrency: availableParallelism() }, () => {
  for (const [label, args] of Object.entries(keyCases)) {
    test(label, async () => {
      const spki = await publicKey(args);
      await assertSameParse('certificate', certificate({ spki }), `${label} certificate`);
      await assertSameParse('csr', csr({ spki }), `${label} CSR`);
    });
  }
});

// EC keys OpenSSL can't load: it prints no Public-Key line
const point = tagged(0x03, Buffer.concat([Buffer.from([0, 4]), Buffer.alloc(64, 1)]));
const ecKeys: Record<string, Uint8Array> = {
  'EC key on an unknown curve': seq(seq(oid('1.2.840.10045.2.1'), oid('1.2.3.4')), point),
  'EC key without parameters': seq(seq(oid('1.2.840.10045.2.1'), tagged(0x05, Buffer.alloc(0))), point),
  'EC key with a point off its curve': seq(seq(oid('1.2.840.10045.2.1'), oid('1.2.840.10045.3.1.7')), point),
};

describe('parse: keys OpenSSL cannot load', () => {
  for (const [label, spki] of Object.entries(ecKeys)) {
    test(label, async () => {
      await assertSameParse('certificate', certificate({ spki }), `${label} certificate`);
      await assertSameParse('csr', csr({ spki }), `${label} CSR`);
    });
  }
});

// names OpenSSL refuses to load; node-openssl-cert2 then answers an error, and so must the native parser
const refusedValues: Record<string, Uint8Array> = {
  INTEGER: integer('41'),
  VisibleString: text(0x1a, 'ab'),
  'UTF8String with an invalid byte': tagged(UTF8, Buffer.from([0x61, 0xff])),
  'UTF8String with a surrogate': tagged(UTF8, Buffer.from([0xed, 0xa0, 0x80])),
  'BMPString with a surrogate pair': tagged(BMP, Buffer.from([0xd8, 0x3d, 0xde, 0x80])),
  'UniversalString past U+10FFFF': tagged(UNIVERSAL, Buffer.from([0, 0x11, 0, 0])),
  'empty BIT STRING': tagged(0x03, Buffer.alloc(0)),
};

describe('parse: names both refuse', () => {
  for (const [label, value] of Object.entries(refusedValues)) {
    test(label, async () => {
      const pem = certificate({ subject: seq(set(seq(oid('2.5.4.3'), value))) });
      assert.ok('error' in (await referenceParse('certificate', pem)), 'node-openssl-cert2 reads it');
      assert.ok('error' in nativeParse('certificate', pem), 'the native parser reads it');
    });
  }
});

// x509_name_ex_d2i decodes a name from at most 1 MiB
test('parse: a name longer than 1 MiB, which both refuse', async () => {
  const subject = seq(set(seq(oid('2.5.4.3'), text(UTF8, 'a'.repeat(1024 * 1024)))));
  for (const [kind, pem] of [
    ['certificate', certificate({ subject })],
    ['csr', csr({ subject })],
  ] as const) {
    assert.ok('error' in (await referenceParse(kind, pem)), `node-openssl-cert2 reads the ${kind}`);
    assert.ok('error' in nativeParse(kind, pem), `the native parser reads the ${kind}`);
  }
});

// OpenSSL can't print a CSR attribute without a value and stops; node-openssl-cert2 (since 0.7.42) refuses the CSR
test('parse: a CSR attribute with no value, which both refuse', async () => {
  for (const type of ['1.2.840.113549.1.9.7', '1.2.840.113549.1.9.2']) {
    const pem = csr({ attributes: [attribute(type)] });
    assert.ok(
      'error' in (await referenceParse('csr', pem)),
      `node-openssl-cert2 reads attribute ${type} with no value`,
    );
    assert.ok('error' in nativeParse('csr', pem), `the native parser reads attribute ${type} with no value`);
  }
});

test('parse: serials that are not DER, which both refuse', async () => {
  for (const serial of ['', '0001', 'ff80']) {
    const pem = certificate({ serial });
    assert.ok('error' in (await referenceParse('certificate', pem)), `node-openssl-cert2 reads serial '${serial}'`);
    assert.ok('error' in nativeParse('certificate', pem), `the native parser reads serial '${serial}'`);
  }
});

// a TLV with its length in the long form, four bytes
const longForm = (der: Uint8Array, tlv: Tlv) => {
  const header = Buffer.from([tlv.tag, 0x84, 0, 0, 0, 0]);
  header.writeUInt32BE(tlv.end - tlv.contentStart, 2);
  return Buffer.concat([header, der.subarray(tlv.contentStart, tlv.end)]);
};

test('parse: a certificate whose lengths are not in their shortest form outside its to-be-signed part', async () => {
  const der = Buffer.from(certificate().replace(/-----[^-]+-----|\s/g, ''), 'base64');
  const outer = readTlv(der, 0, der.length, 'test');
  const [tbs, algorithm, signature] = readChildren(der, outer, 'test');
  assert.ok(tbs && algorithm && signature);
  const body = Buffer.concat([der.subarray(tbs.start, tbs.end), longForm(der, algorithm), longForm(der, signature)]);
  const long = longForm(body, { tag: 0x30, start: 0, contentStart: 0, end: body.length });
  await assertSameParse('certificate', derToPEM(long, 'CERTIFICATE'), 'certificate');
});

test('parse: a PEM with other blocks before the certificate and the CSR', async () => {
  const noise = '-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n';
  await assertSameParse('certificate', noise + certificate() + certificate({ serial: '02' }), 'certificate');
  await assertSameParse('csr', noise + csr().replace(/CERTIFICATE REQUEST/g, 'NEW CERTIFICATE REQUEST'), 'CSR');
});
