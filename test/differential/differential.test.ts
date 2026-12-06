// The differential harness (ADR 0001): the native signer against node-openssl-cert2's CASignCSR.
// Every case must come out identical apart from the serial number and signature value, except the
// intended differences of ADR 0002.
import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { availableParallelism } from 'node:os';
import { describe, test } from 'node:test';
import { CertificationRequest } from '@peculiar/asn1-csr';
import { AsnConvert } from '@peculiar/asn1-schema';
import { Certificate, Extension, id_ce_subjectAltName } from '@peculiar/asn1-x509';
import { shadowCASignCSR } from '../../src/index.ts';
import { opensslVerify } from './compare.ts';
import { corpus } from './corpus.ts';
import { differential } from './harness.ts';
import { nativeSigner } from './native.ts';
import { referenceSigner, type Signer, type SignParams } from './reference.ts';

// production containers run in UTC, and node-openssl-cert2 formats -startdate/-enddate in local time
process.env.TZ = 'UTC';

// cases where the reference path itself refuses to sign; a candidate must refuse them too
const referenceRejects = new Set<string>([
  // past the year 9999, or past what a JavaScript date holds
  'template with days 9999999',
  'template with days 999999999',
  'template with unknown EKU name',
  // X.660: OpenSSL refuses a second number above 39 under 0 and 1
  'template with EKU OID 1.40',
  'template policy OID 1.40',
  // node-openssl-cert2 0.7.37 refuses hashes with other characters and control characters anywhere
  'template with hash with a trailing space',
  'template with custom AIA URLs with a tab and spaces',
  // OpenSSL refuses these; the native signer refuses them or leaves them to OpenSSL
  'SANs IPv6 with a zone',
  'pathlen 1.5',
  'pathlen 1e21',
  'days 0',
  'days -5',
  // SANs.critical must be a boolean (0.7.43 refuses every SANs.critical as an unknown name type)
  'SANs critical a string',
  'SANs critical a number',
  'SANs critical null',
]);

// cases the native signer leaves to OpenSSL (UnsupportedError): createSigner falls back and issues the
// reference's certificate, and shadow mode reports them as unsupported
const fallsBack = new Set<string>([
  'template with hash SHA256',
  // values asn1js or @peculiar/asn1-x509 can't encode
  'pathlen 2^53',
  'startdate 1940',
  'subject with a lone surrogate',
  // SANs.critical with a hash the native signer leaves to OpenSSL (also in referenceCantExpress until the pin moves)
  'SANs critical true, falls back (hash SHA256)',
]);

// ADR 0005: CSRs with a version other than v1, which the reference refuses and the candidate signs
const csrVersions = new Set<string>(['CSR version 2 (Meraki MDM)', 'CSR version 2 (SCEP CA request)']);

// ADR 0002: where the reference empties the subject, the candidate issues the full subject. Each case
// lists that subject as node:crypto prints it (RFC 2253 escapes). Since node-openssl-cert2 0.7.38 the
// reference escapes `/`, `+` and `\` in -subj and csr.parse reads subjects correctly, so only nested
// arrays are left.
// Where the reference's subject is empty (the nested-array templates, or a non-string array element first), node-openssl-cert2 (since 0.7.43) marks
// subjectAltName critical, as RFC 5280 4.2.1.6 requires, while the candidate issues the full subject with it
// non-critical. That flag is the only other difference allowed: the SAN's names must be the same bytes.
const fullSubjects = new Map<string, string>([
  // templates saved with nested arrays ([["US"]]): the reference issues the attributes before the
  // first nested one, here none
  ['template dev template 3', 'C=US\nST=Louisiana\nL=New Orleans\nO=Example Org\nCN=www.example.com'],
  ['template dev template 4', 'C=US\nO=Example Org\nCN=www.example.com'],
  ['template dev template 5', 'C=US\nST=Louisiana\nL=New Orleans\nO=Example Org\nCN=www.example.com'],
  ['template dev template 8', 'C=US\nST=Louisiana\nL=New Orleans\nO=Example Org\nCN=www.example.com'],
  ['template dev template 9', 'C=US\nL=New Orleans\nO=Example Org\nCN=www.example.com\nserialNumber=1234567890123456'],
  ['template dev template 12', 'C=US\nST=Louisiana\nO=Example Org\nCN=www.example.com'],
  ['template dev template 21', 'C=US\nST=Louisiana\nO=Example Org\nCN=www.example.com'],
  ['template dev template 68', 'C=US\nO=Example Org\nCN=www.example.com'],
  ['template dev template 72', 'C=US\nO=Example Org\nCN=www.example.com'],
  ['template dev template 81', 'C=BR\nST=Louisiana\nL=New Orleans\nO=Example Org\nOU=Example Unit\nCN=www.example.com'],
  // numbers are issued as text, where the reference leaves the attribute out
  ['subject number', 'postalCode=70112\nCN=n.example.com'],
  ['subject number in an array', 'postalCode=70112\nCN=n.example.com'],
  // a non-string array element before the other attributes: the reference issues an empty subject
  ['subject number in an array first', 'postalCode=70112\nCN=n.example.com'],
]);

// TEMPORARY, until the pin is node-openssl-cert2 0.7.44: SANs.critical, which the pinned 0.7.43 can't express (it
// refuses it as an unknown name type). For these the reference signs the same options without `critical` instead,
// and the candidate's certificate may differ from it only in the subjectAltName's critical flag, which must be the
// one asked for. A case also in `fallsBack` must be refused by both until then (the candidate leaves it to OpenSSL).
// Then this list goes, and these cases must be identical like the rest, or fall back.
const referenceCantExpress = new Set<string>([
  'SANs critical true, falls back (hash SHA256)',
  'SANs critical true, subject null',
  'SANs critical true, subject with a value',
  'SANs critical false, subject null',
  'SANs critical false, subject with a value',
  'SANs only critical',
  'SANs critical true, without a subject',
  'SANs critical true, without a subject, CSR empty subject',
  'SANs critical false, without a subject',
  'SANs critical false, without a subject, CSR empty subject',
]);

/** The options without SANs.critical, as node-openssl-cert2 0.7.43 can sign them. */
function withoutSANsCritical(params: SignParams): SignParams {
  const options = structuredClone(params.options);
  const sans = options.extensions?.SANs as Record<string, unknown>;
  delete sans.critical;
  return { ...params, options };
}

/** A certificate's subject RDN count and subjectAltName extension, read from the DER. */
function subjectAndSAN(pem: string): { rdns: number; san: Extension | undefined } {
  // not X509Certificate.subject: it is undefined for an empty subject in Node 24.18 and '' in 24.22
  const { tbsCertificate } = AsnConvert.parse(new X509Certificate(pem).raw, Certificate);
  const san = tbsCertificate.extensions?.find((e) => e.extnID === id_ce_subjectAltName);
  return { rdns: tbsCertificate.subject.length, san };
}

const candidate: Signer = nativeSigner;

describe('differential: reference against candidate', { concurrency: availableParallelism() }, () => {
  for (const c of corpus) {
    test(c.name, async () => {
      const params = await c.build();
      const outcome = await differential(params, candidate);
      if (referenceRejects.has(c.name)) {
        assert.equal(outcome.kind, 'both rejected', JSON.stringify(outcome));
        return;
      }
      if (referenceCantExpress.has(c.name)) {
        if (fallsBack.has(c.name)) {
          assert.equal(outcome.kind, 'both rejected', JSON.stringify(outcome));
          assert.match(outcome.reference, /Invalid SANs type : "critical"/);
          return;
        }
        assert.ok(outcome.kind === 'one rejected' && outcome.candidatePEM, JSON.stringify(outcome));
        assert.match(outcome.reference, /Invalid SANs type : "critical"/);
        const critical = (params.options.extensions?.SANs as { critical: boolean }).critical;
        const automatic = await differential(withoutSANsCritical(params), () => nativeSigner(params));
        assert.equal(automatic.kind, 'both signed', JSON.stringify(automatic));
        const reference = subjectAndSAN(automatic.referencePEM).san;
        const candidate = subjectAndSAN(automatic.candidatePEM).san;
        // SANs with only critical: no subjectAltName in either
        const flagDiffers = reference !== undefined && candidate !== undefined && reference.critical !== critical;
        if (!reference || !candidate) {
          assert.equal(candidate, reference, 'no subjectAltName in either');
        } else {
          assert.equal(candidate.critical, critical, 'candidate subjectAltName critical as asked');
          assert.deepEqual(
            Buffer.from(candidate.extnValue.buffer),
            Buffer.from(reference.extnValue.buffer),
            'subjectAltName names',
          );
        }
        assert.deepEqual(
          automatic.differences.map((d) => d.field),
          flagDiffers ? ['extension 2.5.29.17'] : [],
          `TBS fields differ: ${JSON.stringify(automatic.differences)}`,
        );
        const sanLine = (sign: string, isCritical: boolean) =>
          `${sign} X509v3 Subject Alternative Name: ${isCritical ? 'critical' : ''}`;
        assert.deepEqual(
          automatic.text.map((l) => l.replace(/\s+/g, ' ')),
          flagDiffers ? [sanLine('-', !critical), sanLine('+', critical)] : [],
          'openssl x509 -text differs',
        );
        assert.deepEqual(automatic.verify, { reference: undefined, candidate: undefined }, 'openssl verify');
        return;
      }
      if (fallsBack.has(c.name)) {
        assert.ok(outcome.kind === 'one rejected' && outcome.reference === 'signed', JSON.stringify(outcome));
        const referencePEM = await referenceSigner(params);
        const shadow = await shadowCASignCSR(params, referencePEM);
        assert.equal(shadow.outcome, 'unsupported', JSON.stringify(shadow));
        assert.equal(shadow.signature, 'valid', 'shadow signature');
        return;
      }
      if (csrVersions.has(c.name)) {
        // node-openssl-cert2 reports "Could not find certificate from <stdin>", not openssl's reason
        assert.ok(outcome.kind === 'one rejected' && outcome.candidatePEM, JSON.stringify(outcome));
        const cert = new X509Certificate(outcome.candidatePEM);
        // the certificate carries the CSR's key, and OpenSSL verifies it
        const csr = AsnConvert.parse(
          Buffer.from(params.csr.replace(/-----[^-]+-----|\s/g, ''), 'base64'),
          CertificationRequest,
        );
        assert.deepEqual(
          cert.publicKey.export({ type: 'spki', format: 'der' }),
          Buffer.from(AsnConvert.serialize(csr.certificationRequestInfo.subjectPKInfo)),
        );
        assert.equal(await opensslVerify(outcome.candidatePEM, params.ca), undefined, 'openssl verify');
        const shadow = await shadowCASignCSR(params, outcome.candidatePEM);
        assert.equal(shadow.outcome, 'match', JSON.stringify(shadow));
        assert.equal(shadow.signature, 'valid', 'shadow signature');
        return;
      }
      const fullSubject = fullSubjects.get(c.name);
      if (fullSubject !== undefined) {
        assert.ok(outcome.kind !== 'both rejected' && outcome.candidatePEM, JSON.stringify(outcome));
        assert.equal(new X509Certificate(outcome.candidatePEM).subject, fullSubject, 'full subject');
        if (outcome.kind !== 'both signed') return;
      }
      assert.equal(outcome.kind, 'both signed', JSON.stringify(outcome));
      // ADR 0002 + RFC 5280 4.2.1.6: the reference's empty subject makes its SAN critical; the candidate's full
      // subject keeps it non-critical
      const reference = subjectAndSAN(outcome.referencePEM);
      const referenceSAN = fullSubject !== undefined && reference.rdns === 0 ? reference.san : undefined;
      const sanFlag = referenceSAN !== undefined;
      if (referenceSAN) {
        const candidateSAN = subjectAndSAN(outcome.candidatePEM).san;
        assert.equal(referenceSAN.critical, true, 'reference subjectAltName critical');
        assert.equal(candidateSAN?.critical, false, 'candidate subjectAltName non-critical');
        assert.deepEqual(
          Buffer.from(candidateSAN.extnValue.buffer),
          Buffer.from(referenceSAN.extnValue.buffer),
          'subjectAltName names',
        );
      }
      const allowed = fullSubject === undefined ? [] : sanFlag ? ['subject', 'extension 2.5.29.17'] : ['subject'];
      assert.deepEqual(
        outcome.differences.map((d) => d.field),
        allowed,
        `TBS fields differ: ${JSON.stringify(outcome.differences)}`,
      );
      const sanText = ['- X509v3 Subject Alternative Name: critical', '+ X509v3 Subject Alternative Name: '];
      assert.deepEqual(
        outcome.text
          .filter((l) => !(fullSubject !== undefined && /^[-+]\s+Subject:/.test(l)))
          .map((l) => l.replace(/\s+/g, ' ')),
        sanFlag ? sanText : [],
        'openssl x509 -text differs',
      );
      assert.deepEqual(outcome.verify, { reference: undefined, candidate: undefined }, 'openssl verify');
      // shadow mode rebuilds the reference's TBS exactly, apart from the same intended differences
      const shadow = await shadowCASignCSR(params, outcome.referencePEM);
      // and every reference certificate's signature verifies with its CA, every key type included
      assert.equal(shadow.signature, 'valid', 'shadow signature');
      if (fullSubject !== undefined) {
        assert.ok(shadow.outcome === 'differ', JSON.stringify(shadow));
        assert.deepEqual([...shadow.fields].sort(), [...allowed].sort(), 'shadow');
      } else {
        assert.equal(shadow.outcome, 'match', JSON.stringify(shadow));
        // the native TBS is the reference certificate's TBS, byte for byte
        assert.ok(
          Buffer.from(new X509Certificate(outcome.referencePEM).raw).includes(Buffer.from(shadow.tbs)),
          'TBS bytes',
        );
      }
    });
  }
});

describe('differential harness', () => {
  const [first] = corpus;

  test('reports a changed extension', async () => {
    // drops the CRL distribution point, as a broken candidate might
    const broken: Signer = (params) => {
      const extensions = { ...params.options.extensions };
      delete extensions.crlDistributionPoints;
      return referenceSigner({ ...params, options: { ...params.options, extensions } });
    };
    const outcome = await differential(await first!.build(), broken);
    assert.equal(outcome.kind, 'both signed');
    const fields = outcome.differences.map((d) => d.field);
    assert.ok(fields.includes('extension 2.5.29.31'), fields.join(', '));
    assert.ok(fields.includes('extension order'), fields.join(', '));
    assert.ok(
      outcome.text.some((l) => l.includes('CRL Distribution Points')),
      outcome.text.join('\n'),
    );
  });

  test('reports a changed validity', async () => {
    const broken: Signer = (params) =>
      referenceSigner({ ...params, options: { ...params.options, enddate: new Date(Date.UTC(2030, 0, 1)) } });
    const outcome = await differential(await first!.build(), broken);
    assert.equal(outcome.kind, 'both signed');
    assert.deepEqual(
      outcome.differences.map((d) => d.field),
      ['validity'],
    );
  });

  test('reports a refusal', async () => {
    const refusing: Signer = () => Promise.reject(new Error('refused'));
    const outcome = await differential(await first!.build(), refusing);
    assert.deepEqual(outcome, { kind: 'one rejected', reference: 'signed', candidate: 'refused' });
  });
});
