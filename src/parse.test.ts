// parseCertificate and parseCSR beyond what node-openssl-cert2 returns: unrecognized extensions, the deliberate
// differences from it, and refusals. test/differential/parse.test.ts checks everything else against it.
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  UTF8,
  certificate,
  csr,
  extension,
  extensionRequest,
  integer,
  oid,
  seq,
  set,
  tagged,
  text,
} from '../test/differential/der-builder.ts';
import { referenceParse } from '../test/differential/parse-reference.ts';
import { SignerError } from './errors.ts';
import { parseCertificate, parseCSR } from './parse.ts';

const dns = (value: string) => text(0x82, value);
const uri = (value: string) => text(0x86, value);
const san = (...names: Uint8Array[]) => extension('2.5.29.17', seq(...names));
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex');

describe('unrecognized', () => {
  test('extensions without a decoder come back with OID, criticality and value', () => {
    const policies = seq(seq(oid('2.5.29.32.0')));
    const custom = text(UTF8, 'custom');
    const parsed = parseCertificate(
      certificate({
        extensions: [
          extension('2.5.29.32', policies),
          extension('2.5.29.19', seq()),
          extension('1.2.3.4.5.6', custom, true),
        ],
      }),
    );
    assert.deepEqual(parsed.extensions, { basicConstraints: { CA: false } });
    assert.deepEqual(parsed.unrecognized, {
      extensions: [
        { oid: '2.5.29.32', critical: false, der: hex(policies) },
        { oid: '1.2.3.4.5.6', critical: true, der: hex(custom) },
      ],
    });
  });

  test('an extension with a decoder whose value cannot be read comes back unrecognized', () => {
    const broken = tagged(0x02, Buffer.from([1]));
    const parsed = parseCertificate(certificate({ extensions: [extension('2.5.29.15', broken, true)] }));
    assert.equal(parsed.extensions, null);
    assert.deepEqual(parsed.unrecognized, { extensions: [{ oid: '2.5.29.15', critical: true, der: hex(broken) }] });
  });

  test('basic constraints in a shape OpenSSL refuses come back unrecognized', () => {
    const shapes = {
      'INTEGER before BOOLEAN': seq(integer('03'), tagged(0x01, Buffer.from([0xff]))),
      'two INTEGERs': seq(integer('01'), integer('02')),
      'INTEGER not in its shortest form': seq(tagged(0x01, Buffer.from([0xff])), integer('0003')),
    };
    for (const [label, value] of Object.entries(shapes)) {
      const parsed = parseCertificate(certificate({ extensions: [extension('2.5.29.19', value)] }));
      assert.equal(parsed.extensions, null, label);
      assert.deepEqual(
        parsed.unrecognized,
        { extensions: [{ oid: '2.5.29.19', critical: false, der: hex(value) }] },
        label,
      );
    }
  });

  test('names that cannot be text sit beside the extensions, with their DER', () => {
    const structured = seq(text(UTF8, 'SN-1'), oid('1.2.3'));
    const parsed = parseCSR(
      csr({
        attributes: [
          extensionRequest([san(dns('a.example'), tagged(0xa0, oid('1.3.6.1.5.5.7.8.3'), tagged(0xa0, structured)))]),
        ],
      }),
    );
    assert.deepEqual(parsed.extensions, { SANs: { DNS: ['a.example'] } });
    assert.deepEqual(parsed.unrecognized, {
      SANs: [{ type: 'otherName', typeId: '1.3.6.1.5.5.7.8.3', der: hex(structured) }],
    });
  });

  test('absent when there is nothing to set aside', () => {
    assert.equal('unrecognized' in parseCSR(csr()), false);
    assert.equal('unrecognized' in parseCertificate(certificate()), false);
  });
});

describe('deliberate differences from node-openssl-cert2 0.7.41', () => {
  test("names in Microsoft's extension request are read, as OpenSSL reads them", async () => {
    const pem = csr({
      attributes: [extensionRequest([san(dns('ms.example'))], '1.3.6.1.4.1.311.2.1.14')],
    });
    assert.deepEqual(parseCSR(pem).extensions, { SANs: { DNS: ['ms.example'] } });
    // node-openssl-cert2 reads only PKCS #9's
    const reference = await referenceParse('csr', pem);
    assert.ok('data' in reference);
    assert.deepEqual((reference.data as { extensions: unknown }).extensions, { SANs: {} });
  });

  test("an extension printed after the CRL distribution points doesn't add to them", async () => {
    const pem = certificate({
      extensions: [
        extension('2.5.29.31', seq(seq(tagged(0xa0, tagged(0xa0, uri('http://crl.example/a.crl')))))),
        // subject information access: OpenSSL prints no X509v3 header line for it
        extension('1.3.6.1.5.5.7.1.11', seq(seq(oid('1.3.6.1.5.5.7.48.5'), uri('http://repo.example/')))),
      ],
    });
    assert.deepEqual(parseCertificate(pem).extensions, { crlDistributionPoints: ['http://crl.example/a.crl'] });
    // node-openssl-cert2 read the next extension's text lines as the CRL distribution points' own
    const reference = await referenceParse('certificate', pem);
    assert.ok('data' in reference);
    assert.deepEqual((reference.data as { extensions: unknown }).extensions, {
      crlDistributionPoints: ['http://crl.example/a.crl', 'CA Repository - http://repo.example/'],
    });
  });
});

describe('refusals', () => {
  const refused = (parse: () => unknown, message: string) => {
    assert.throws(parse, (err) => err instanceof SignerError && err.message === message);
  };

  test('no PEM of the kind asked for', () => {
    refused(
      () => parseCertificate(csr()),
      'parse certificate: no certificate found: pass the certificate in PEM form (-----BEGIN CERTIFICATE-----)',
    );
    refused(
      () => parseCSR('not a PEM'),
      'parse CSR: no CSR found: pass the CSR in PEM form (-----BEGIN CERTIFICATE REQUEST-----)',
    );
  });

  test('DER that cannot be read', () => {
    refused(
      () => parseCertificate('-----BEGIN CERTIFICATE-----\nMAM=\n-----END CERTIFICATE-----\n'),
      "parse certificate: the certificate can't be read (read DER: truncated DER): it is damaged or not a " +
        'certificate; get a fresh copy from its issuer',
    );
    assert.throws(
      () => parseCSR('-----BEGIN CERTIFICATE REQUEST-----\nMAA=\n-----END CERTIFICATE REQUEST-----\n'),
      /^SignerError: parse CSR: the CSR can't be read \(.+\): it is damaged or not a CSR; create a new one$/,
    );
  });

  test('an encrypted certificate block, which OpenSSL would decrypt with the line after it (ADR 0007)', () => {
    const encrypted = certificate().replace(
      '-----\n',
      '-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n',
    );
    refused(
      () => parseCertificate(`${encrypted}x\n${certificate()}`),
      "parse certificate: the certificate can't be read (an encrypted PEM block needs a pass phrase, which OpenSSL " +
        'would read from the input): send the certificate on its own, in PEM form',
    );
  });

  test('a CSR attribute without a value, which OpenSSL cannot print', () => {
    refused(
      () => parseCSR(csr({ attributes: [seq(oid('1.2.840.113549.1.9.7'), set())] })),
      "parse CSR: the CSR can't be read (read DER: attribute 1.2.840.113549.1.9.7 has no value): it is damaged or " +
        'not a CSR; create a new one',
    );
  });

  // ADR 0007: asn1js's limits (10,000 values) are no reason to leave part of the input out: OpenSSL reads this CSR
  // and prints its subject alternative name
  test("a CSR over asn1js's limits is refused whole, never read in part", async () => {
    const others = Array.from({ length: 4000 }, (_, i) => extension(`1.2.3.${i}`, seq()));
    const pem = csr({ attributes: [extensionRequest([san(dns('limit.example')), ...others])] });
    refused(
      () => parseCSR(pem),
      "parse CSR: the CSR can't be read (Maximum ASN.1 node count exceeded): it is damaged or not a CSR; create a " +
        'new one',
    );
    const reference = await referenceParse('csr', pem);
    assert.ok('data' in reference);
  });

  test('subject alternative names that cannot be read, as node-openssl-cert2 refuses them', async () => {
    const pem = certificate({ extensions: [san(tagged(0xa0, oid('1.2.3'), integer('01')))] });
    refused(
      () => parseCertificate(pem),
      "parse certificate: the certificate can't be read (read subject alternative names: invalid otherName): it " +
        'is damaged or not a certificate; get a fresh copy from its issuer',
    );
    assert.ok('error' in (await referenceParse('certificate', pem)));
  });
});

test('a trusted certificate is read up to its trust settings', () => {
  const pem = certificate();
  const der = Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ''), 'base64');
  const trusted = Buffer.concat([der, seq(seq(oid('1.3.6.1.5.5.7.3.1')))]).toString('base64');
  const parsed = parseCertificate(
    `-----BEGIN TRUSTED CERTIFICATE-----\n${trusted}\n-----END TRUSTED CERTIFICATE-----\n`,
  );
  assert.deepEqual(parsed, parseCertificate(pem));
});

test('a long OID is read in linear time', () => {
  // one 200 KB arc: growing a BigInt byte by byte took seconds
  const arc = Buffer.concat([Buffer.from([0x2a]), Buffer.alloc(200_000, 0xff), Buffer.from([0x7f])]);
  const started = performance.now();
  const parsed = parseCertificate(certificate({ subject: seq(set(seq(tagged(0x06, arc), text(UTF8, 'x')))) }));
  assert.ok(performance.now() - started < 1000, 'took a second or more');
  assert.equal(parsed.subjectList?.[0]?.type.length, 79);
});
