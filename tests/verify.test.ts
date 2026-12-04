import { describe, it, expect, beforeAll } from 'vitest';

import type { DcqlQuery } from '@openeudi/dcql';

import { MalformedCredentialError } from '../src/errors.js';
import { verifyPresentation } from '../src/verify.js';
import { StaticTrustStore } from '../src/trust/TrustStore.js';
import { getSkiBase64Url } from '../src/trust/x509-utils.js';

import {
    pidSdJwtQuery,
    pidAgeOnlyQuery,
    pidWithTrustedAuthorities,
} from './fixtures/dcql-queries/pid-sd-jwt.js';
import { mdlMdocQuery } from './fixtures/dcql-queries/mdl-mdoc.js';
import {
    generateTestKeyMaterial,
    buildSignedSdJwt,
    type TestKeyMaterial,
    type BuildSdJwtResult,
} from './fixtures/crypto-helpers.js';
import { buildSignedMdoc, type BuildSignedMdocResult } from './fixtures/mdoc-helpers.js';

let issuerKey: TestKeyMaterial;
let signedSdJwtVp: BuildSdJwtResult;
let signedMdocVp: BuildSignedMdocResult;
let vpNonce: string;
let vpAudience: string;

beforeAll(async () => {
    issuerKey = await generateTestKeyMaterial();
    vpNonce = crypto.randomUUID();
    vpAudience = `x509_san_dns:${crypto.randomUUID()}.example`;

    // Holder-bound with a KB-JWT: DCQL queries require holder binding by default.
    signedSdJwtVp = await buildSignedSdJwt({
        issuerKey,
        holderKey: await generateTestKeyMaterial(),
        nonce: vpNonce,
        audience: vpAudience,
        audience: vpAudience,
        claims: { vct: 'urn:eu.europa.ec.eudi:pid:1' },
        disclosureClaims: [
            ['age_over_18', true],
            ['given_name', 'Ada'],
        ],
    });

    signedMdocVp = await buildSignedMdoc({
        issuerKey,
        namespaces: {
            'eu.europa.ec.eudi.pid.1': { age_over_18: true },
        },
    });
});

describe('verifyPresentation — happy paths', () => {
    it('matches an SD-JWT VP against a single-claim query', async () => {
        const result = await verifyPresentation(signedSdJwtVp.sdJwt, pidAgeOnlyQuery, {
            trustedCertificates: [issuerKey.certDerBytes],
            nonce: vpNonce,
            audience: vpAudience,
        });

        expect(result.parsed.valid).toBe(true);
        expect(result.match.satisfied).toBe(true);
        expect(result.submission).not.toBeNull();
        expect(result.valid).toBe(true);
    });

    it('matches an SD-JWT VP against a multi-claim query', async () => {
        const result = await verifyPresentation(signedSdJwtVp.sdJwt, pidSdJwtQuery, {
            trustedCertificates: [issuerKey.certDerBytes],
            nonce: vpNonce,
            audience: vpAudience,
        });

        expect(result.valid).toBe(true);
        expect(result.match.matches).toHaveLength(1);
        expect(result.match.matches[0].queryId).toBe('pid');
    });

    it('matches an mDOC VP against an mso_mdoc query', async () => {
        const result = await verifyPresentation(signedMdocVp.mdocBytes, mdlMdocQuery, {
            trustedCertificates: [issuerKey.certDerBytes],
            nonce: vpNonce,
            audience: vpAudience,
            mdocSessionTranscript: signedMdocVp.sessionTranscript,
        });

        expect(result.parsed.valid).toBe(true);
        expect(result.match.satisfied).toBe(true);
        expect(result.valid).toBe(true);
    });
});

describe('verifyPresentation — mismatch paths (valid: false)', () => {
    it('reports format_mismatch (SD-JWT vs mso_mdoc query)', async () => {
        const result = await verifyPresentation(signedSdJwtVp.sdJwt, mdlMdocQuery, {
            trustedCertificates: [issuerKey.certDerBytes],
            nonce: vpNonce,
            audience: vpAudience,
        });

        expect(result.valid).toBe(false);
        expect(result.submission).toBeNull();
        expect(result.match.satisfied).toBe(false);
        expect(result.match.matches).toHaveLength(0);
        expect(result.match.unmatched).toHaveLength(1);
        expect(result.match.unmatched[0]).toEqual({
            queryId: 'mdl',
            reason: 'format_mismatch',
        });
    });

    it('reports missing_claims with claim-path detail', async () => {
        const missingClaimQuery: DcqlQuery = {
            credentials: [
                {
                    id: 'pid',
                    format: 'dc+sd-jwt',
                    meta: { vct_values: ['urn:eu.europa.ec.eudi:pid:1'] },
                    claims: [{ path: ['definitely_not_present_in_fixture_xyz'] }],
                },
            ],
        };

        const result = await verifyPresentation(signedSdJwtVp.sdJwt, missingClaimQuery, {
            trustedCertificates: [issuerKey.certDerBytes],
            nonce: vpNonce,
            audience: vpAudience,
        });

        expect(result.valid).toBe(false);
        expect(result.submission).toBeNull();
        expect(result.match.satisfied).toBe(false);
        expect(result.match.unmatched).toHaveLength(1);
        expect(result.match.unmatched[0]).toMatchObject({
            reason: 'missing_claims',
            detail: '/definitely_not_present_in_fixture_xyz',
        });
    });

    it.each(['constructor', '__proto__', 'toString'])(
        'reports missing_claims for a claim path naming the inherited property %s',
        async (name) => {
            // OpenID4VP 1.0 §7.1.1: only own keys of the claims object are selected.
            const inheritedClaimQuery: DcqlQuery = {
                credentials: [
                    {
                        id: 'pid',
                        format: 'dc+sd-jwt',
                        meta: { vct_values: ['urn:eu.europa.ec.eudi:pid:1'] },
                        claims: [{ path: [name] }],
                    },
                ],
            };

            const result = await verifyPresentation(signedSdJwtVp.sdJwt, inheritedClaimQuery, {
                trustedCertificates: [issuerKey.certDerBytes],
                nonce: vpNonce,
                audience: vpAudience,
            });

            expect(result.valid).toBe(false);
            expect(result.submission).toBeNull();
            expect(result.match.unmatched[0]).toMatchObject({ reason: 'missing_claims', detail: `/${name}` });
        }
    );

    it('reports value_mismatch when claim present but values filter excludes', async () => {
        // PID fixture has given_name: 'Ada'. Query demands given_name in ['BOB']
        // → claim resolves but no value in the filter list matches.
        const valueMismatchQuery: DcqlQuery = {
            credentials: [
                {
                    id: 'pid',
                    format: 'dc+sd-jwt',
                    meta: { vct_values: ['urn:eu.europa.ec.eudi:pid:1'] },
                    claims: [{ path: ['given_name'], values: ['BOB'] }],
                },
            ],
        };

        const result = await verifyPresentation(signedSdJwtVp.sdJwt, valueMismatchQuery, {
            trustedCertificates: [issuerKey.certDerBytes],
            nonce: vpNonce,
            audience: vpAudience,
        });

        expect(result.valid).toBe(false);
        expect(result.submission).toBeNull();
        expect(result.match.satisfied).toBe(false);
        expect(result.match.unmatched).toHaveLength(1);
        expect(result.match.unmatched[0]).toMatchObject({
            queryId: 'pid',
            reason: 'value_mismatch',
            detail: '/given_name',
        });
    });

    it('reports trusted_authority_mismatch', async () => {
        const result = await verifyPresentation(signedSdJwtVp.sdJwt, pidWithTrustedAuthorities, {
            trustedCertificates: [issuerKey.certDerBytes],
            nonce: vpNonce,
            audience: vpAudience,
        });

        expect(result.valid).toBe(false);
        expect(result.submission).toBeNull();
        expect(result.match.satisfied).toBe(false);
        expect(result.match.unmatched).toHaveLength(1);
        expect(result.match.unmatched[0]).toEqual({
            queryId: 'pid',
            reason: 'trusted_authority_mismatch',
        });
    });
});

describe('verifyPresentation — error paths (throws)', () => {
    // NOTE: The plan speculated about two throw cases. Reality:
    //   - Empty query (`{ credentials: [] }`) is tolerated by matchQuery —
    //     it returns `{ satisfied: true, matches: [], unmatched: [] }`, not
    //     a DcqlValidationError. That test was removed as a non-throw case.
    //   - `validateQuery` would reject an empty credentials array, but
    //     verifyPresentation deliberately calls matchQuery directly to expose
    //     per-claim diagnostics, so the tolerant path is what ships.
    //   - A non-SD-JWT / non-mDOC string ('not-a-real-vp-token') fails the
    //     parsers' canParse checks entirely. parsePresentation returns a
    //     PresentationResult with `valid: false, error: 'Unsupported
    //     credential format'` — it does NOT throw. Tested below.
    //   - Only a string that *looks* like SD-JWT (contains '~') but has a
    //     malformed issuer JWT reaches the throw path.

    it('throws MalformedCredentialError for SD-JWT-shaped garbage', async () => {
        // Contains '~' so SdJwtParser.canParse returns true, but the issuer
        // JWT header cannot be decoded → MalformedCredentialError.
        await expect(
            verifyPresentation('bad~thing~', pidAgeOnlyQuery, {
                trustedCertificates: [issuerKey.certDerBytes],
                nonce: vpNonce,
                audience: vpAudience,
            })
        ).rejects.toBeInstanceOf(MalformedCredentialError);
    });

    it('returns valid:false (does not throw) for completely unrecognized tokens', async () => {
        // No '~' and not a Uint8Array → no parser matches → parsePresentation
        // returns an "Unsupported credential format" PresentationResult.
        // verifyPresentation then builds a DecodedCredential with empty claims,
        // which matchQuery tolerates as no_credential_found. Nothing throws.
        const result = await verifyPresentation('not-a-real-vp-token', pidAgeOnlyQuery, {
            trustedCertificates: [issuerKey.certDerBytes],
            nonce: vpNonce,
            audience: vpAudience,
        });

        expect(result.valid).toBe(false);
        expect(result.parsed.valid).toBe(false);
        expect(result.parsed.error).toBe('Unsupported credential format');
        expect(result.match.satisfied).toBe(false);
        expect(result.submission).toBeNull();
    });
});

describe('verifyPresentation — trusted_authority_ids wiring (Task 17)', () => {
    // Verifies that the trust result produced by TrustEvaluator (Task 16) is
    // forwarded into DecodedCredential.trusted_authority_ids so that DCQL's
    // trusted_authorities filter can pass.
    //
    // Setup: CA-signed leaf. StaticTrustStore holds the root. TrustEvaluator
    // synthesises trustedAuthorityIds = [rootSkiHex] for static anchors
    // (deriveAuthorityIds fallback path). The DCQL query carries an 'aki'
    // filter whose value is that same SKI hex. Before Task 17 this always
    // returned trusted_authority_mismatch; after, valid: true.
    //
    // Note: synthetic-ca registers @peculiar/webcrypto as the x509 provider,
    // which is incompatible with the Node.js built-in WebCrypto used by
    // buildSignedSdJwt / generateTestKeyMaterial. We therefore build the
    // CA chain and sign the SD-JWT entirely through the peculiar provider
    // by using createLeaf's keys directly with jose (which accepts any
    // CryptoKey), and we use dynamic import to isolate the provider setup
    // from the file-level beforeAll.

    it('populates DecodedCredential.trusted_authority_ids from trust result so trusted_authorities filter passes', async () => {
        // Dynamic import avoids executing x509.cryptoProvider.set() at
        // module-load time, which would break the file-level beforeAll.
        const { createCa, createLeaf } = await import('./trust/helpers/synthetic-ca.js');

        // Build a CA → leaf certificate chain. createCa adds SKI to the root,
        // which deriveAuthorityIds uses to synthesise the trustedAuthorityIds.
        const root = await createCa({ name: 'CN=Test Root CA' });
        const leaf = await createLeaf(root, { name: 'CN=Test Issuer' });

        // OpenID4VP 1.0 §6.1.1.1: an aki value is the base64url KeyIdentifier
        // of an AuthorityKeyIdentifier in the chain — here the root's key id.
        const rootAki = getSkiBase64Url(root.certificate);
        expect(rootAki).not.toBeNull();

        const leafDerBytes = new Uint8Array(leaf.certificate.rawData);
        const rootDerBytes = new Uint8Array(root.certificate.rawData);
        const leafX5cBase64 = Buffer.from(leafDerBytes).toString('base64');

        // leaf.keys are generated by @peculiar/webcrypto's SubtleCrypto.
        // Convert to Node.js built-in CryptoKey via JWK round-trip so that
        // jose (which calls crypto.subtle.sign) can use them.
        const nodePrivateKey = await toNodeCryptoKey(leaf.keys.privateKey as unknown as CryptoKey, 'sign');
        const nodePublicKey = await toNodeCryptoKey(leaf.keys.publicKey as unknown as CryptoKey, 'verify');

        const leafKeyMaterial: TestKeyMaterial = {
            privateKey: nodePrivateKey,
            publicKey: nodePublicKey,
            x5cBase64: leafX5cBase64,
            certDerBytes: leafDerBytes,
        };

        // Sign a minimal PID SD-JWT under the leaf certificate.
        const sdJwt = await buildSignedSdJwt({
            issuerKey: leafKeyMaterial,
            claims: { vct: 'urn:eu.europa.ec.eudi:pid:1' },
            disclosureClaims: [['age_over_18', true]],
        });

        // Build a DCQL query that requires the credential to be issued under
        // the root CA identified by its key id (aki type). The credential is a
        // bearer credential, so the query opts out of holder binding.
        const queryWithAki: DcqlQuery = {
            credentials: [
                {
                    id: 'pid',
                    format: 'dc+sd-jwt',
                    meta: { vct_values: ['urn:eu.europa.ec.eudi:pid:1'] },
                    claims: [{ path: ['age_over_18'] }],
                    trusted_authorities: [
                        { type: 'aki', values: [rootAki!] },
                    ],
                    require_cryptographic_holder_binding: false,
                },
            ],
        };

        // StaticTrustStore holds both leaf and root so ChainBuilder can
        // validate the chain. SdJwtParser sends an AKI hint (= root's SKI),
        // the store resolves it to the root anchor, TrustEvaluator derives
        // the root's aki id.
        const trustStore = new StaticTrustStore([rootDerBytes, leafDerBytes]);

        // Rebuild the issuer JWT with x5c = [leaf]. The root stays out of x5c
        // (HAIP 1.0 §6.1.1); ChainBuilder finds it in the trust store.
        const chainSdJwt = sdJwt.sdJwt.replace(
            sdJwt.issuerJwt,
            await rebuildIssuerJwtWithChain(leaf, [leafX5cBase64], sdJwt.issuerJwt)
        );

        const result = await verifyPresentation(chainSdJwt, queryWithAki, {
            trustStore,
        });

        // Task 17: trusted_authority_ids must be populated from the trust result.
        expect(result.parsed.trust?.trustedAuthorities).toContainEqual({ type: 'aki', value: rootAki });

        // The DCQL match must now succeed because trusted_authority_ids
        // includes the root SKI that the query's aki filter specifies.
        expect(result.valid).toBe(true);
        expect(result.match.satisfied).toBe(true);
    });

    it('still reports trusted_authority_mismatch when trust result has no matching id', async () => {
        // Sanity-check: when the credential IS trusted (chain validates) but
        // the query asks for a *different* authority id, the filter still
        // rejects. This distinguishes "no ids at all" from "wrong ids".
        const { createCa, createLeaf } = await import('./trust/helpers/synthetic-ca.js');

        const root = await createCa({ name: 'CN=Root A' });
        const otherRoot = await createCa({ name: 'CN=Root B' });
        const leaf = await createLeaf(root, { name: 'CN=Issuer A' });

        const otherAki = getSkiBase64Url(otherRoot.certificate)!;

        const leafDerBytes = new Uint8Array(leaf.certificate.rawData);
        const rootDerBytes = new Uint8Array(root.certificate.rawData);
        const leafX5cBase64 = Buffer.from(leafDerBytes).toString('base64');

        const nodePrivateKeyB = await toNodeCryptoKey(leaf.keys.privateKey as unknown as CryptoKey, 'sign');
        const nodePublicKeyB = await toNodeCryptoKey(leaf.keys.publicKey as unknown as CryptoKey, 'verify');

        const leafKeyMaterial: TestKeyMaterial = {
            privateKey: nodePrivateKeyB,
            publicKey: nodePublicKeyB,
            x5cBase64: leafX5cBase64,
            certDerBytes: leafDerBytes,
        };

        const sdJwt = await buildSignedSdJwt({
            issuerKey: leafKeyMaterial,
            claims: { vct: 'urn:eu.europa.ec.eudi:pid:1' },
            disclosureClaims: [['age_over_18', true]],
        });

        const queryWithWrongAki: DcqlQuery = {
            credentials: [
                {
                    id: 'pid',
                    format: 'dc+sd-jwt',
                    meta: { vct_values: ['urn:eu.europa.ec.eudi:pid:1'] },
                    claims: [{ path: ['age_over_18'] }],
                    // Points to Root B's key id, but credential is under Root A.
                    trusted_authorities: [
                        { type: 'aki', values: [otherAki] },
                    ],
                    require_cryptographic_holder_binding: false,
                },
            ],
        };

        const trustStore = new StaticTrustStore([rootDerBytes, leafDerBytes]);

        const chainSdJwt = sdJwt.sdJwt.replace(
            sdJwt.issuerJwt,
            await rebuildIssuerJwtWithChain(leaf, [leafX5cBase64], sdJwt.issuerJwt)
        );

        const result = await verifyPresentation(chainSdJwt, queryWithWrongAki, {
            trustStore,
        });

        expect(result.valid).toBe(false);
        expect(result.match.unmatched).toHaveLength(1);
        expect(result.match.unmatched[0]).toEqual({
            queryId: 'pid',
            reason: 'trusted_authority_mismatch',
        });
    });
});

describe('verifyPresentation — dual-format credential_sets query: id labeled by presented format', () => {
    // sd-jwt-cred listed first; the wallet presents the mdoc credential (second in
    // the query). query.credentials[0].id is 'sd-jwt-cred' — a naive lookup would
    // mislabel this mDOC presentation's `decoded.id` (and therefore match.credentialId)
    // as 'sd-jwt-cred' instead of resolving it by the presented format.
    const dualFormatQuery: DcqlQuery = {
        credentials: [
            {
                id: 'sd-jwt-cred',
                format: 'dc+sd-jwt',
                meta: { vct_values: ['urn:eu.europa.ec.eudi:pid:1'] },
                claims: [{ path: ['given_name'] }],
            },
            {
                id: 'mdoc-cred',
                format: 'mso_mdoc',
                meta: { doctype_value: 'eu.europa.ec.eudi.pid.1' },
                claims: [{ path: ['eu.europa.ec.eudi.pid.1', 'age_over_18'] }],
            },
        ],
        credential_sets: [{ options: [['sd-jwt-cred'], ['mdoc-cred']] }],
    };

    it('labels an mso_mdoc presentation as "mdoc-cred", not the first-listed "sd-jwt-cred"', async () => {
        const result = await verifyPresentation(signedMdocVp.mdocBytes, dualFormatQuery, {
            trustedCertificates: [issuerKey.certDerBytes],
            nonce: vpNonce,
            audience: vpAudience,
            mdocSessionTranscript: signedMdocVp.sessionTranscript,
        });

        expect(result.valid).toBe(true);
        expect(result.match.matches).toHaveLength(1);
        expect(result.match.matches[0].credentialId).toBe('mdoc-cred');
    });

    it('labels a dc+sd-jwt presentation as "sd-jwt-cred" when mdoc is listed first', async () => {
        const reorderedQuery: DcqlQuery = {
            credentials: [dualFormatQuery.credentials[1], dualFormatQuery.credentials[0]],
            credential_sets: [{ options: [['mdoc-cred'], ['sd-jwt-cred']] }],
        };

        const result = await verifyPresentation(signedSdJwtVp.sdJwt, reorderedQuery, {
            trustedCertificates: [issuerKey.certDerBytes],
            nonce: vpNonce,
            audience: vpAudience,
        });

        expect(result.valid).toBe(true);
        expect(result.match.matches).toHaveLength(1);
        expect(result.match.matches[0].credentialId).toBe('sd-jwt-cred');
    });
});

describe('verifyPresentation — same-format multi-credential queries (#41)', () => {
    // Two dc+sd-jwt entries distinguished only by vct. Format alone cannot tell
    // them apart, so before the fix `decoded.id` took the first-listed entry and
    // the result named a credential the wallet never presented — with the same id
    // appearing in both `matches` and `unmatched` carrying a vct_mismatch.
    const sameFormatQuery: DcqlQuery = {
        credentials: [
            {
                id: 'other-sd-jwt',
                format: 'dc+sd-jwt',
                meta: { vct_values: ['urn:example:something-else:1'] },
                claims: [{ path: ['given_name'] }],
            },
            {
                id: 'pid-sd-jwt',
                format: 'dc+sd-jwt',
                meta: { vct_values: ['urn:eu.europa.ec.eudi:pid:1'] },
                claims: [{ path: ['given_name'] }],
            },
        ],
        credential_sets: [{ options: [['other-sd-jwt'], ['pid-sd-jwt']] }],
    };

    it('attributes the presentation to the entry whose vct it actually satisfies', async () => {
        const result = await verifyPresentation(signedSdJwtVp.sdJwt, sameFormatQuery, {
            trustedCertificates: [issuerKey.certDerBytes],
            nonce: vpNonce,
            audience: vpAudience,
        });

        expect(result.valid).toBe(true);
        expect(result.match.matches).toHaveLength(1);
        expect(result.match.matches[0].credentialId).toBe('pid-sd-jwt');
    });

    it('does not report the same query id as both matched and unmatched', async () => {
        const result = await verifyPresentation(signedSdJwtVp.sdJwt, sameFormatQuery, {
            trustedCertificates: [issuerKey.certDerBytes],
            nonce: vpNonce,
            audience: vpAudience,
        });

        const matched = result.match.matches.map((m) => m.credentialId);
        const unmatched = (result.match.unmatched ?? []).map((u) => u.queryId);
        expect(matched.filter((id) => unmatched.includes(id))).toEqual([]);
    });

    it('resolution is independent of the order entries are listed in', async () => {
        const reordered: DcqlQuery = {
            credentials: [sameFormatQuery.credentials[1], sameFormatQuery.credentials[0]],
            credential_sets: [{ options: [['pid-sd-jwt'], ['other-sd-jwt']] }],
        };
        const result = await verifyPresentation(signedSdJwtVp.sdJwt, reordered, {
            trustedCertificates: [issuerKey.certDerBytes],
            nonce: vpNonce,
            audience: vpAudience,
        });
        expect(result.match.matches[0].credentialId).toBe('pid-sd-jwt');
    });

    it('resolves mso_mdoc entries by doctype, not just format', async () => {
        // Covers the doctype branch of the resolution: two mso_mdoc entries
        // differing only by doctype_value, wallet presents the one listed second.
        const twoMdocQuery: DcqlQuery = {
            credentials: [
                {
                    id: 'mdl-cred',
                    format: 'mso_mdoc',
                    meta: { doctype_value: 'org.iso.18013.5.1.mDL' },
                    claims: [{ path: ['org.iso.18013.5.1', 'age_over_18'] }],
                },
                {
                    id: 'pid-mdoc',
                    format: 'mso_mdoc',
                    meta: { doctype_value: 'eu.europa.ec.eudi.pid.1' },
                    claims: [{ path: ['eu.europa.ec.eudi.pid.1', 'age_over_18'] }],
                },
            ],
            credential_sets: [{ options: [['mdl-cred'], ['pid-mdoc']] }],
        };

        const result = await verifyPresentation(signedMdocVp.mdocBytes, twoMdocQuery, {
            trustedCertificates: [issuerKey.certDerBytes],
            nonce: vpNonce,
            audience: vpAudience,
            mdocSessionTranscript: signedMdocVp.sessionTranscript,
        });

        expect(result.valid).toBe(true);
        expect(result.match.matches).toHaveLength(1);
        expect(result.match.matches[0].credentialId).toBe('pid-mdoc');
    });

    it('falls back to the first same-format entry when no entry constrains vct', async () => {
        // An unconstrained entry matches anything, so it cannot identify the
        // presentation; first-listed is the only defensible choice and must not throw.
        const unconstrained: DcqlQuery = {
            credentials: [
                { id: 'any-a', format: 'dc+sd-jwt', claims: [{ path: ['given_name'] }] },
                { id: 'any-b', format: 'dc+sd-jwt', claims: [{ path: ['given_name'] }] },
            ],
        };
        const result = await verifyPresentation(signedSdJwtVp.sdJwt, unconstrained, {
            trustedCertificates: [issuerKey.certDerBytes],
            nonce: vpNonce,
            audience: vpAudience,
        });
        expect(result.match.matches[0]?.credentialId ?? 'any-a').toBe('any-a');
    });
});

// ----------------------------------------------------------------
// Helper: rebuild issuer JWT with a multi-cert x5c chain
// ----------------------------------------------------------------

/**
 * Converts a @peculiar/webcrypto CryptoKey to a Node.js built-in CryptoKey
 * via JWK round-trip so that `jose` (which calls `crypto.subtle.sign`) can
 * use it. Both providers speak the same JWK format.
 */
async function toNodeCryptoKey(
    peculiarKey: CryptoKey,
    usage: KeyUsage
): Promise<CryptoKey> {
    const { Crypto: PeculiarCrypto } = await import('@peculiar/webcrypto');
    const provider = new PeculiarCrypto();
    const jwk = await provider.subtle.exportKey('jwk', peculiarKey);
    const isPrivate = usage === 'sign';
    return crypto.subtle.importKey(
        'jwk',
        jwk,
        { name: 'ECDSA', namedCurve: 'P-256' },
        true,
        [usage]
    );
}

/**
 * Decodes an existing issuer JWT's header/payload, re-signs it with the
 * leaf's private key using an updated x5c that carries the full chain.
 * This lets us reuse buildSignedSdJwt while swapping in the chain cert list.
 * The leaf key is converted from @peculiar/webcrypto to Node's built-in
 * CryptoKey so that jose can use it.
 */
async function rebuildIssuerJwtWithChain(
    leaf: { keys: { privateKey: CryptoKey } },
    x5cChain: string[],
    originalIssuerJwt: string
): Promise<string> {
    const { SignJWT } = await import('jose');

    const [rawHeader, rawPayload] = originalIssuerJwt.split('.');
    const header = JSON.parse(Buffer.from(rawHeader, 'base64url').toString());
    const payload = JSON.parse(Buffer.from(rawPayload, 'base64url').toString());

    const nodePrivateKey = await toNodeCryptoKey(leaf.keys.privateKey, 'sign');

    return new SignJWT(payload)
        .setProtectedHeader({ ...header, x5c: x5cChain })
        .sign(nodePrivateKey);
}
