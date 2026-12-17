// The native signer on its own: what the differential harness can't show, because it pins TZ=UTC and
// only compares certificates both paths issue.
import assert from 'node:assert/strict';
import { X509Certificate, generateKeyPair, sign } from 'node:crypto';
import { promisify } from 'node:util';
import { encodeTlv, readChildren, readTlv } from './der.ts';
import { before, describe, test } from 'node:test';
import { caKeySpecs, createCA, createCSR, type IssuingCA } from '../test/differential/fixtures.ts';
import { CertificationRequest } from '@peculiar/asn1-csr';
import { AsnConvert } from '@peculiar/asn1-schema';
import { AlgorithmIdentifier, Certificate, id_ce_subjectAltName } from '@peculiar/asn1-x509';
import { readFile } from 'node:fs/promises';
import { csr as builtCSR, oid, rsaKeyCSR, seq, set } from '../test/differential/der-builder.ts';
import { openssl } from '../test/differential/openssl.ts';
import {
  caSignCSR,
  csrPublicKeyInfo,
  opensslKey,
  SignerError,
  UnsupportedError,
  verifyCSR,
  type SignParams,
} from './index.ts';

// ADR 0002: validity dates must not depend on the host's time zone
process.env.TZ = 'Asia/Tokyo';

const rsa = caKeySpecs[0]!;

// an RSA 2048 CSR whose signature BIT STRING (03 82 01 01, then the unused-bits byte, in the last 261 bytes) says 1 bit
// is unused: its signature bytes still verify, but OpenSSL refuses it ("invalid bit string bits left")
function withBitsLeft(csr: string): string {
  const der = Buffer.from(csr.replace(/-----[^-]+-----|\s/g, ''), 'base64');
  const unusedBits = der.length - 257;
  assert.deepEqual([...der.subarray(unusedBits - 4, unusedBits + 1)], [0x03, 0x82, 0x01, 0x01, 0x00]);
  der[unusedBits] = 1;
  const lines = der.toString('base64').match(/.{1,64}/g) ?? [];
  return `-----BEGIN CERTIFICATE REQUEST-----\n${lines.join('\n')}\n-----END CERTIFICATE REQUEST-----\n`;
}

// a certificate's subject and subjectAltName extension
function parseCertificate(pem: string) {
  const { tbsCertificate } = AsnConvert.parse(
    Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ''), 'base64'),
    Certificate,
  );
  return {
    subject: tbsCertificate.subject,
    san: tbsCertificate.extensions?.find((e) => e.extnID === id_ce_subjectAltName),
  };
}

// the subjectAltName extension's value (the GeneralNames DER) of a certificate, in upper-case hex
function sanHex(pem: string): string | undefined {
  const { san } = parseCertificate(pem);
  return san && Buffer.from(san.extnValue.buffer).toString('hex').toUpperCase();
}

describe('caSignCSR', () => {
  let ca: IssuingCA;
  let other: IssuingCA;
  let csr: string;
  const params = (options: SignParams['options'] = {}): SignParams => ({
    csr,
    options: { subject: { commonName: 'unit.example.com' }, ...options },
    ca: ca.cert,
    key: ca.key,
    password: ca.password,
  });
  const failsAt =
    (step: string, type: typeof SignerError = SignerError) =>
    (err: unknown) => {
      assert.ok(err instanceof type, String(err));
      assert.equal(err.step, step);
      return true;
    };

  let emptySubjectCSR: string;

  before(async () => {
    [ca, other, csr, emptySubjectCSR] = await Promise.all([
      createCA(rsa),
      createCA(rsa),
      createCSR(rsa, '/CN=unit.example.com'),
      createCSR(rsa, '/'),
    ]);
  });

  test('issues startdate and enddate as UTC in any time zone', async () => {
    const startdate = new Date(Date.UTC(2026, 0, 1, 0, 0, 0));
    const enddate = new Date(Date.UTC(2027, 0, 1, 12, 30, 45));
    const cert = new X509Certificate((await caSignCSR(params({ startdate, enddate }))).data);
    assert.equal(cert.validFromDate.toISOString(), startdate.toISOString());
    assert.equal(cert.validToDate.toISOString(), enddate.toISOString());
  });

  test('issues days from now without a startdate', async () => {
    const before = Math.floor(Date.now() / 1000) * 1000;
    const cert = new X509Certificate((await caSignCSR(params({ days: 30 }))).data);
    const from = cert.validFromDate.getTime();
    assert.ok(from >= before && from <= Date.now(), cert.validFrom);
    assert.equal(cert.validToDate.getTime() - from, 30 * 24 * 60 * 60 * 1000);
  });

  test('refuses dates after the year 9999', async () => {
    const startdate = new Date(Date.UTC(2026, 0, 1));
    const enddate = new Date(Date.UTC(10000, 0, 1));
    await assert.rejects(caSignCSR(params({ startdate, enddate })), failsAt('build TBS'));
    await assert.rejects(caSignCSR(params({ days: 9999999 })), failsAt('build TBS'));
  });

  test('refuses a startdate without an enddate after it, as node-openssl-cert2 does', async () => {
    const startdate = new Date(Date.UTC(2026, 0, 1));
    const refused = async (options: Parameters<typeof params>[0], reason: string) => {
      await assert.rejects(caSignCSR(params(options)), (err: unknown) => {
        assert.ok(failsAt('build TBS')(err));
        assert.ok(!(err instanceof UnsupportedError), 'a refusal, not a fallback');
        assert.match(String(err), new RegExp(reason));
        return true;
      });
    };
    await refused({ startdate }, 'startdate needs an enddate');
    await refused({ startdate, enddate: startdate }, 'enddate must be after startdate');
    // whole seconds, as the certificate gets them
    await refused({ startdate, enddate: new Date(startdate.getTime() + 999) }, 'enddate must be after startdate');
    await refused({ startdate, enddate: new Date(startdate.getTime() - 1000) }, 'enddate must be after startdate');
  });

  test('returns the serial number as upper-case hex', async () => {
    const result = await caSignCSR(params());
    assert.equal(result.serial, new X509Certificate(result.data).serialNumber);
    assert.match(result.serial, /^[0-9A-F]+$/);
  });

  test('refuses a key that does not match the CA certificate', async () => {
    await assert.rejects(caSignCSR({ ...params(), key: other.key, password: other.password }), failsAt('load CA key'));
  });

  test('refuses a wrong passphrase without repeating it', async () => {
    await assert.rejects(caSignCSR({ ...params(), password: 'wrong-passphrase' }), (err: unknown) => {
      failsAt('load CA key')(err);
      assert.ok(!String(err).includes('wrong-passphrase'));
      return true;
    });
  });

  test('refuses a CSR whose signature does not verify', async () => {
    const der = Buffer.from(csr.replace(/-----[^-]+-----|\s/g, ''), 'base64');
    der[der.length - 1] = (der[der.length - 1] ?? 0) ^ 0xff;
    const lines = der.toString('base64').match(/.{1,64}/g) ?? [];
    const tampered = `-----BEGIN CERTIFICATE REQUEST-----\n${lines.join('\n')}\n-----END CERTIFICATE REQUEST-----\n`;
    await assert.rejects(caSignCSR({ ...params(), csr: tampered }), failsAt('verify CSR signature'));
  });

  test('refuses a CSR whose signature has unused bits, as openssl req -verify does', async () => {
    await assert.rejects(caSignCSR({ ...params(), csr: withBitsLeft(csr) }), failsAt('verify CSR signature'));
  });

  test('refuses a CSR whose signature algorithm is not for its key, as openssl req -verify does', async () => {
    // a real ECDSA signature, labelled sha256WithRSAEncryption
    const ec = await createCSR(
      caKeySpecs.find((k) => k.name === 'EC-P256')!,
      '/CN=unit.example.com',
    );
    const request = AsnConvert.parse(
      Buffer.from(ec.replace(/-----[^-]+-----|\s/g, ''), 'base64'),
      CertificationRequest,
    );
    request.signatureAlgorithm = new AlgorithmIdentifier({ algorithm: '1.2.840.113549.1.1.11', parameters: null });
    const lines =
      Buffer.from(AsnConvert.serialize(request))
        .toString('base64')
        .match(/.{1,64}/g) ?? [];
    const relabelled = `-----BEGIN CERTIFICATE REQUEST-----\n${lines.join('\n')}\n-----END CERTIFICATE REQUEST-----\n`;
    await assert.rejects(caSignCSR({ ...params(), csr: relabelled }), failsAt('verify CSR signature'));
  });

  test('refuses subject attributes node-openssl-cert2 does not know', async () => {
    await assert.rejects(caSignCSR(params({ subject: { undefined: 'b' } })), failsAt('build subject'));
  });

  test('refuses subject values OpenSSL would refuse', async () => {
    await assert.rejects(caSignCSR(params({ subject: { countryName: 'USA' } })), failsAt('build subject'));
    await assert.rejects(caSignCSR(params({ subject: { commonName: 'a'.repeat(65) } })), failsAt('build subject'));
  });

  // `openssl ca` copies such a value byte for byte, where ber.ts may have re-encoded it for the DER readers
  test("leaves a CSR subject value sent as a SEQUENCE to OpenSSL, when the CSR's subject is issued", async () => {
    const withoutSubject = { ...params().options };
    delete withoutSubject.subject;
    for (const value of ['3003010200', '30800201010000', '3003020101']) {
      const sequenceCSR = builtCSR({ subject: seq(set(seq(oid('2.5.4.3'), Buffer.from(value, 'hex')))) });
      for (const preserveDN of [false, true]) {
        await assert.rejects(
          caSignCSR({ ...params(), csr: sequenceCSR, options: { ...withoutSubject, preserveDN } }),
          failsAt('build subject', UnsupportedError),
        );
      }
    }
  });

  // `openssl ca -preserveDN` issues the CSR's subject as it was sent; the native signer writes DER
  test('leaves a CSR subject that is not DER to OpenSSL, with preserveDN', async () => {
    const withoutSubject = { ...params().options };
    delete withoutSubject.subject;
    // a common name with a length in more bytes than needed
    const berCSR = builtCSR({ subject: Buffer.from('300e310c300a06035504030c81026162', 'hex') });
    await assert.rejects(
      caSignCSR({ ...params(), csr: berCSR, options: { ...withoutSubject, preserveDN: true } }),
      failsAt('build subject', UnsupportedError),
    );
    // without preserveDN, `openssl ca` writes the subject anew, as the native signer does
    const cert = new X509Certificate((await caSignCSR({ ...params(), csr: berCSR, options: withoutSubject })).data);
    assert.equal(cert.subject, 'CN=ab');
  });

  test('refuses control characters like node-openssl-cert2, without repeating the value', async () => {
    for (const options of [
      { subject: { commonName: 'a\nb' } },
      { extensions: { SANs: { DNS: ['a.example.com\r'] } } },
      { extensions: { authorityInfoAccess: { caIssuers: { customURL: '\thttp://aia.example.net/ca.crt' } } } },
    ]) {
      await assert.rejects(caSignCSR(params(options)), (err: unknown) => {
        assert.ok(failsAt('build TBS')(err));
        assert.match(String(err), /control character in options\.(subject|extensions)\./);
        assert.doesNotMatch(String(err), /example/);
        return true;
      });
    }
  });

  test('leaves unknown extensions to OpenSSL', async () => {
    await assert.rejects(
      caSignCSR(params({ extensions: { nameConstraints: {} } })),
      failsAt('build extensions', UnsupportedError),
    );
  });

  test('refuses an openssl-pkcs11 key whose URI is not a pkcs11: URI', () => {
    for (const uri of ['/etc/ssl/private/ca.key', '-engine', '']) {
      assert.throws(
        () =>
          opensslKey(
            { pkcs11: { uri, modulePath: '/usr/lib/softhsm/libsofthsm2.so' } },
            'sha256WithRSAEncryption',
            new Uint8Array(),
          ),
        failsAt('parse PKCS#11 URI'),
        uri,
      );
    }
  });

  test('leaves PKCS#11 keys to OpenSSL without PKCS#11 sessions', async () => {
    await assert.rejects(
      caSignCSR({ ...params(), pkcs11: { uri: 'pkcs11:', modulePath: '/nonexistent.so' } }, { backends: ['pkcs11'] }),
      failsAt('load CA key', UnsupportedError),
    );
  });

  test('leaves libkmsp11 keys without a key version to OpenSSL', async () => {
    await assert.rejects(
      caSignCSR({ ...params(), pkcs11: { uri: 'pkcs11:object=k', modulePath: '/usr/lib/kms/libkmsp11.so' } }),
      failsAt('load CA key', UnsupportedError),
    );
  });

  // the bytes OpenSSL 3.5 signs from node-openssl-cert2's SANs.permanentIdentifier: dNSName example.com, then otherName
  // 1.3.6.1.5.5.7.8.3 [0] SEQUENCE { UTF8String } (RFC 4043, no assigner) for C02XK0ABJG5J and for "josé" (trimmed,
  // UTF-8 once), then msUPN
  test('signs permanent identifier SANs as RFC 4043 otherNames, as OpenSSL does', async () => {
    const SANs = {
      DNS: ['example.com'],
      permanentIdentifier: ['C02XK0ABJG5J', '  josé  '],
      otherName: ['msUPN;UTF8:u@example.com'],
    };
    const { data } = await caSignCSR(params({ extensions: { SANs } }));
    assert.equal(
      sanHex(data),
      '3061820B6578616D706C652E636F6D' +
        'A01C06082B06010505070803A010300E0C0C433032584B3041424A47354A' +
        'A01506082B06010505070803A00930070C056A6F73C3A9' +
        'A01D060A2B060104018237140203A00F0C0D75406578616D706C652E636F6D',
    );
    const text = await openssl(['x509', '-noout', '-text'], data);
    assert.match(text, /othername: Permanent Identifier:<unsupported>, othername: Permanent Identifier:<unsupported>/);
  });

  // RFC 5280 4.2.1.6: a certificate with an empty subject MUST mark subjectAltName critical. node-openssl-cert2
  // issues `-subj /` for a null or false subject; AD CS issues templates without a subject name this way.
  const SANs = { otherName: ['msUPN;UTF8:user@example.com'] };
  const emptySubjects: [string, Partial<SignParams>][] = [
    ['null', { options: { subject: null, extensions: { SANs } } }],
    ['false', { options: { subject: false, extensions: { SANs } } }],
    ['{}', { options: { subject: {}, extensions: { SANs } } }],
    ['[]', { options: { subject: [], extensions: { SANs } } }],
    ['only empty values', { options: { subject: { commonName: '' }, extensions: { SANs } } }],
    ["the CSR's, which is empty", { options: { extensions: { SANs } } }],
  ];
  for (const [what, change] of emptySubjects) {
    test(`marks subjectAltName critical with an empty subject: ${what}`, async () => {
      const csr = what.startsWith("the CSR's") ? emptySubjectCSR : undefined;
      const { data } = await caSignCSR({ ...params(), ...(csr ? { csr } : {}), ...change });
      const { subject, san } = parseCertificate(data);
      assert.equal(subject.length, 0, 'empty subject');
      assert.equal(san?.critical, true, 'subjectAltName critical');
      const text = await openssl(['x509', '-noout', '-text'], data);
      assert.match(text, /X509v3 Subject Alternative Name: critical\n\s+othername: UPN:user@example\.com/);
    });
  }

  test('keeps subjectAltName non-critical with a subject, given or from the CSR', async () => {
    for (const signParams of [params({ extensions: { SANs } }), { ...params(), options: { extensions: { SANs } } }]) {
      const { san } = parseCertificate((await caSignCSR(signParams)).data);
      assert.equal(san?.critical, false);
    }
  });

  // SANs.critical sets the flag whatever the subject; false on an empty subject breaks RFC 5280 4.2.1.6, as asked
  test('marks subjectAltName as SANs.critical says, with an empty subject or one with a value', async () => {
    for (const critical of [true, false]) {
      for (const subject of [null, { commonName: 'unit.example.com' }]) {
        const { data } = await caSignCSR(params({ subject, extensions: { SANs: { ...SANs, critical } } }));
        const { san } = parseCertificate(data);
        assert.equal(san?.critical, critical, `critical ${critical}, subject ${JSON.stringify(subject)}`);
      }
      for (const csr of [emptySubjectCSR, undefined]) {
        const { data } = await caSignCSR({
          ...params(),
          ...(csr && { csr }),
          options: { extensions: { SANs: { critical, ...SANs } } },
        });
        assert.equal(parseCertificate(data).san?.critical, critical, `critical ${critical}, the CSR's subject`);
      }
    }
  });

  test('adds no subjectAltName for SANs with only critical', async () => {
    for (const critical of [true, false, undefined]) {
      const { data } = await caSignCSR(params({ subject: null, extensions: { SANs: { critical } } }));
      assert.equal(parseCertificate(data).san, undefined);
    }
  });

  test('refuses a SANs.critical that is not a boolean', async () => {
    for (const critical of ['true', 1, null]) {
      for (const sans of [{ ...SANs, critical }, { critical }]) {
        await assert.rejects(caSignCSR(params({ extensions: { SANs: sans } })), (err: unknown) => {
          assert.ok(failsAt('build extensions')(err));
          assert.match(String(err), /SANs critical must be a boolean/);
          return true;
        });
      }
    }
  });

  test('leaves a permanent identifier with a lone surrogate to OpenSSL', async () => {
    await assert.rejects(
      caSignCSR(params({ extensions: { SANs: { permanentIdentifier: ['\ud800abc'] } } })),
      failsAt('build extensions', UnsupportedError),
    );
  });

  test('refuses customOIDs node-openssl-cert2 refuses, naming the reason', async () => {
    const refused = async (OID: unknown, reason: string) => {
      const customOIDs = [{ OID, value: 'DER:05:00' }];
      await assert.rejects(caSignCSR(params({ extensions: { customOIDs } })), (err: unknown) => {
        assert.ok(failsAt('build extensions')(err), String(err));
        assert.ok(!(err instanceof UnsupportedError), 'a refusal, not a fallback');
        assert.ok(String(err).includes(reason), String(err));
        return true;
      });
    };
    // the OID is an openssl.cnf key there: only a dotted OID, as given
    for (const OID of [' 1.2.3.4', '1.2.3.4 ', 'nsComment', '$ENV::HOME', '1.02.3', '1', 1.2, undefined]) {
      await refused(OID, `customOIDs OID ${JSON.stringify(OID)} is not a dotted OID such as 1.3.6.1.4.1.311.20.2`);
    }
    const ownOption = {
      '2.5.29.15': 'keyUsage',
      '2.5.29.17': 'subjectAltName (SANs)',
      '2.5.29.19': 'basicConstraints',
      '2.5.29.31': 'crlDistributionPoints',
      '2.5.29.32': 'certificatePolicies (policies)',
      '2.5.29.37': 'extendedKeyUsage',
      '1.3.6.1.5.5.7.1.1': 'authorityInfoAccess',
      '1.3.6.1.5.5.7.1.24': 'tlsfeature',
    };
    for (const [OID, name] of Object.entries(ownOption)) {
      await refused(OID, `customOIDs OID ${OID} is the ${name} extension, which is set with its own option`);
    }
    const keyIdentifiers = { '2.5.29.14': 'subjectKeyIdentifier', '2.5.29.35': 'authorityKeyIdentifier' };
    for (const [OID, name] of Object.entries(keyIdentifiers)) {
      await refused(OID, `customOIDs OID ${OID} is the ${name} extension, which every certificate gets from its key`);
    }
    // an entry that is null, as node-openssl-cert2 refuses it
    await assert.rejects(
      caSignCSR(params({ extensions: { customOIDs: [null] } })),
      (err: unknown) => failsAt('build extensions')(err) && !(err instanceof UnsupportedError),
    );
    // dotted, but against X.660: left to OpenSSL, as before
    await assert.rejects(
      caSignCSR(params({ extensions: { customOIDs: [{ OID: '1.40.1', value: 'DER:05:00' }] } })),
      failsAt('build extensions', UnsupportedError),
    );
  });

  test('refuses an empty permanent identifier, as node-openssl-cert2 does', async () => {
    await assert.rejects(
      caSignCSR(params({ extensions: { SANs: { permanentIdentifier: ['  '] } } })),
      failsAt('build extensions'),
    );
    await assert.rejects(
      caSignCSR(params({ extensions: { SANs: { permanentIdentifier: [42] } } })),
      failsAt('build extensions'),
    );
  });

  test('refuses policy user notices OpenSSL or node-openssl-cert2 refuses, naming the field', async () => {
    const withPolicies = (policies: unknown[]) => params({ extensions: { policies } });
    const refused = async (policies: unknown[], field: string) => {
      await assert.rejects(caSignCSR(withPolicies(policies)), (err: unknown) => {
        assert.ok(failsAt('build extensions')(err), String(err));
        assert.ok(!(err instanceof UnsupportedError), 'a refusal, not a fallback');
        assert.ok(String(err).includes(field), String(err));
        return true;
      });
    };
    for (const notice of [
      { organization: 'O', noticeNumbers: [] },
      { organization: 'O', noticeNumbers: '1,2' },
      { noticeNumbers: [] },
      { noticeNumbers: '1,2' },
    ]) {
      await refused([{ policyIdentifier: '1.2.3.4', userNotice: [notice] }], 'policy userNotice noticeNumbers');
    }
    await refused([{ policyIdentifier: '1.2.3.4', userNotice: [null] }], 'policy userNotice entries');
    await refused([{ policyIdentifier: '1.2.3.4', userNotice: [undefined] }], 'policy userNotice entries');
    // node-openssl-cert2 also writes the notices of a policy it leaves out for having no identifier
    await refused([{ policyIdentifier: '', userNotice: [null] }], 'policy userNotice entries');
    await refused([{ userNotice: [{ noticeNumbers: '1,2' }] }], 'policy userNotice noticeNumbers');
  });

  test('leaves policy user notices OpenSSL encodes oddly, or that are not the documented shape, to OpenSSL', async () => {
    const withNotice = (userNotice: unknown) =>
      params({ extensions: { policies: [{ policyIdentifier: '1.2.3.4', userNotice }] } });
    // OpenSSL issues an invalid organization for numbers without one, and UTF-8 bytes in a BMPString; numbers that
    // aren't safe integers and values that aren't strings, node-openssl-cert2 writes as text for OpenSSL to read
    for (const notice of [
      { noticeNumbers: [1] },
      { organization: '', noticeNumbers: [1] },
      { organization: 'O', noticeNumbers: [1.5] },
      { organization: 'O', noticeNumbers: ['0x10'] },
      { organization: 'O', noticeNumbers: [2 ** 53] },
      { explicitText: 'BMP:ab' },
      { explicitText: 'BMPSTRING:ab' },
      { explicitText: 'UTF8:a\uD800b' },
      { explicitText: 42 },
      { organization: 42, noticeNumbers: [1] },
      'text',
    ]) {
      await assert.rejects(caSignCSR(withNotice([notice])), failsAt('build extensions', UnsupportedError));
    }
    for (const userNotice of ['abc', { explicitText: 'not a list' }]) {
      await assert.rejects(caSignCSR(withNotice(userNotice)), failsAt('build extensions', UnsupportedError));
    }
  });
});

describe('verifyCSR', () => {
  const failsAt =
    (step: string, type: typeof SignerError = SignerError) =>
    (err: unknown) => {
      assert.ok(err instanceof type, String(err));
      assert.equal(err.step, step);
      return true;
    };
  const corpus = (file: string) => readFile(new URL(`../test/corpus/${file}`, import.meta.url), 'utf8');

  test('accepts a CSR whose signature verifies, for every CA key type', async () => {
    for (const spec of caKeySpecs) {
      await verifyCSR(await createCSR(spec, '/CN=unit.example.com'));
    }
  });

  test('accepts CSRs with version 2 whose signature verifies (ADR 0005)', async () => {
    await verifyCSR(await corpus('csr-version-2-meraki.pem'));
    await verifyCSR(await corpus('csr-version-2-scep-ca.pem'));
  });

  test('refuses a CSR whose signature does not verify, without quoting it', async () => {
    const csr = await createCSR(rsa, '/CN=unit.example.com');
    const der = Buffer.from(csr.replace(/-----[^-]+-----|\s/g, ''), 'base64');
    der[der.length - 1] = (der[der.length - 1] ?? 0) ^ 0xff;
    const body = der.toString('base64');
    const tampered = `-----BEGIN CERTIFICATE REQUEST-----\n${(body.match(/.{1,64}/g) ?? []).join('\n')}\n-----END CERTIFICATE REQUEST-----\n`;
    await assert.rejects(verifyCSR(tampered), (err: unknown) => {
      failsAt('verify CSR signature')(err);
      assert.ok(!String(err).includes(body.slice(0, 40)));
      return true;
    });
  });

  test('refuses a signature with unused bits, as OpenSSL does, though its bytes verify', async () => {
    await assert.rejects(
      verifyCSR(withBitsLeft(await createCSR(rsa, '/CN=unit.example.com'))),
      failsAt('verify CSR signature'),
    );
  });

  test('refuses what is not a certificate request', async () => {
    await assert.rejects(verifyCSR('not a CSR'), failsAt('parse CSR'));
    const cert = (await createCA(rsa)).cert.replace(/CERTIFICATE/g, 'CERTIFICATE REQUEST');
    await assert.rejects(verifyCSR(cert), failsAt('parse CSR'));
  });

  test('leaves an RSA-PSS signature to OpenSSL', async () => {
    const pss = await createCSR(
      { name: 'RSA-PSS', type: 'rsa-pss', options: { modulusLength: 2048 }, pqc: false },
      '/CN=unit.example.com',
    );
    await assert.rejects(verifyCSR(pss), failsAt('verify CSR signature', UnsupportedError));
  });
});

describe('csrPublicKeyInfo', () => {
  const pubkeyDER = async (csr: string) =>
    Buffer.from((await openssl(['req', '-pubkey', '-noout'], csr)).replace(/-----[^-]+-----|\s/g, ''), 'base64');

  test("returns the CSR's SubjectPublicKeyInfo bytes, as OpenSSL reads them, for every CA key type", async () => {
    for (const spec of caKeySpecs) {
      const csr = await createCSR(spec, '/CN=unit.example.com');
      assert.deepEqual(Buffer.from(await csrPublicKeyInfo(csr)), await pubkeyDER(csr), spec.name);
    }
  });

  test('returns the key as OpenSSL encodes it, not as the request sent it', async () => {
    for (const parameters of [null, Buffer.from('30800201010000', 'hex')]) {
      const csr = rsaKeyCSR(parameters);
      const der = Buffer.from(await csrPublicKeyInfo(csr));
      assert.deepEqual(der, await pubkeyDER(csr));
      // RSA's parameters are NULL
      assert.ok(der.subarray(0, 20).includes(Buffer.from('2a864886f70d0101010500', 'hex')));
    }
  });

  test('reads CSRs with version 2 (ADR 0005)', async () => {
    const csr = await readFile(new URL('../test/corpus/csr-version-2-meraki.pem', import.meta.url), 'utf8');
    assert.deepEqual(Buffer.from(await csrPublicKeyInfo(csr)), await pubkeyDER(csr));
  });

  // an RSA CSR (empty subject, no attributes) whose public key info `mutate` changed, signed so the signature verifies
  async function resignedWith(mutate: (spki: Uint8Array) => Uint8Array): Promise<string> {
    const { publicKey, privateKey } = await promisify(generateKeyPair)('rsa', { modulusLength: 2048 });
    const spki = new Uint8Array(publicKey.export({ type: 'spki', format: 'der' }));
    const cri = encodeTlv(0x30, Uint8Array.of(2, 1, 0), Uint8Array.of(0x30, 0), mutate(spki), Uint8Array.of(0xa0, 0));
    // sha256WithRSAEncryption
    const algorithm = Buffer.from('300d06092a864886f70d01010b0500', 'hex');
    const signature = sign('sha256', cri, privateKey);
    const csr = encodeTlv(0x30, cri, algorithm, encodeTlv(0x03, Uint8Array.of(0), signature));
    const body = (
      Buffer.from(csr)
        .toString('base64')
        .match(/.{1,64}/g) ?? []
    ).join('\n');
    return `-----BEGIN CERTIFICATE REQUEST-----\n${body}\n-----END CERTIFICATE REQUEST-----\n`;
  }

  test('reads the public key info as OpenSSL decodes it, which is what the signature is checked with', async () => {
    // the key BIT STRING says 1 bit is unused: OpenSSL clears it, so the key is another one and the signature fails
    const unusedBits = await resignedWith((spki) => {
      const tlv = readTlv(spki, 0, spki.length, 'test');
      const key = readChildren(spki, tlv, 'test')[1]!;
      const copy = spki.slice();
      copy[key.contentStart] = 1;
      return copy;
    });
    await assert.rejects(
      verifyCSR(unusedBits),
      (err: unknown) => err instanceof SignerError && err.step === 'verify CSR signature',
    );
    // a non-minimal length (BER), which OpenSSL accepts and re-encodes as DER
    let original: Uint8Array = new Uint8Array();
    const berLength = await resignedWith((spki) => {
      original = spki;
      const tlv = readTlv(spki, 0, spki.length, 'test');
      const length = tlv.end - tlv.contentStart;
      return Uint8Array.of(0x30, 0x83, 0, length >> 8, length & 0xff, ...spki.slice(tlv.contentStart));
    });
    await verifyCSR(berLength);
    assert.deepEqual(Buffer.from(await csrPublicKeyInfo(berLength)), Buffer.from(original));
  });

  test('refuses a CSR whose signature does not verify, and what is not a CSR', async () => {
    const csr = await createCSR(rsa, '/CN=unit.example.com');
    const der = Buffer.from(csr.replace(/-----[^-]+-----|\s/g, ''), 'base64');
    der[der.length - 1] = (der[der.length - 1] ?? 0) ^ 0xff;
    const tampered = `-----BEGIN CERTIFICATE REQUEST-----\n${(der.toString('base64').match(/.{1,64}/g) ?? []).join('\n')}\n-----END CERTIFICATE REQUEST-----\n`;
    const failsAt = (step: string) => (err: unknown) => err instanceof SignerError && err.step === step;
    await assert.rejects(csrPublicKeyInfo(tampered), failsAt('verify CSR signature'));
    await assert.rejects(csrPublicKeyInfo('not a CSR'), failsAt('parse CSR'));
  });
});
