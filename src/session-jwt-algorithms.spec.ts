import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { exportJWK, generateKeyPair, SignJWT, type JWK } from 'jose';
import { verifyAccessToken } from './session.js';

type KeyEntry = {
  alg: string;
  kid: string;
  privateKey: CryptoKey;
  jwk: JWK;
};

const RSA_KEY_SIZES = [2048, 3072, 4096] as const;

describe('verifyAccessToken algorithm handling', () => {
  let server: http.Server;
  let issuer: string;
  let serveMixedJwks = false;
  const entries = new Map<string, KeyEntry>();
  const rsaSizeKeys = new Map<number, KeyEntry>();
  let rsaNoAlgKey: KeyEntry;
  let mlDsaKey: KeyEntry | undefined;

  const ENV_KEYS = ['WORKOS_API_HOSTNAME', 'WORKOS_API_HTTPS', 'WORKOS_API_PORT', 'WORKOS_CLIENT_ID'] as const;
  let originalEnv: Record<string, string | undefined>;

  // The timeout gives time to make the 3072-bit and 4096-bit RSA keys on a slow machine.
  beforeAll(async () => {
    originalEnv = Object.fromEntries(ENV_KEYS.map((k) => [k, process.env[k]]));

    // RS256 keys of 2048, 3072 and 4096 bits. The JWKS has all of them at the same time, as it has the old key and
    // the new key when an environment moves to a larger RSA key.
    for (const bits of RSA_KEY_SIZES) {
      const kid = `kid-rs256-${bits}`;
      const { privateKey, publicKey } = await generateKeyPair('RS256', { modulusLength: bits });
      rsaSizeKeys.set(bits, {
        alg: 'RS256',
        kid,
        privateKey,
        jwk: { ...(await exportJWK(publicKey)), kid, alg: 'RS256', use: 'sig' },
      });
    }

    const specs: Array<{ alg: string; kid: string }> = [
      { alg: 'RS256', kid: 'kid-rs256' },
      { alg: 'ES256', kid: 'kid-es256' },
      { alg: 'ES384', kid: 'kid-es384' },
      { alg: 'ES512', kid: 'kid-es512' },
      { alg: 'EdDSA', kid: 'kid-eddsa' },
    ];

    for (const { alg, kid } of specs) {
      const { privateKey, publicKey } = await generateKeyPair(alg);
      entries.set(alg, {
        alg,
        kid,
        privateKey,
        jwk: { ...(await exportJWK(publicKey)), kid, alg, use: 'sig' },
      });
    }

    // RSA key without alg: there is no algorithm allowlist, so a PS256 token from this key verifies.
    const rsaNoAlg = await generateKeyPair('PS256');
    rsaNoAlgKey = {
      alg: 'PS256',
      kid: 'kid-rsa-no-alg',
      privateKey: rsaNoAlg.privateKey,
      jwk: { ...(await exportJWK(rsaNoAlg.publicKey)), kid: 'kid-rsa-no-alg', use: 'sig' },
    };

    try {
      const mlDsa = await generateKeyPair('ML-DSA-65');
      const jwk: JWK = { ...(await exportJWK(mlDsa.publicKey)), kid: 'kid-ml-dsa-65', alg: 'ML-DSA-65', use: 'sig' };
      mlDsaKey = { alg: 'ML-DSA-65', kid: 'kid-ml-dsa-65', privateKey: mlDsa.privateKey, jwk };
    } catch {
      // This runtime's WebCrypto has no ML-DSA (Node 20/22).
    }

    const rs256OnlyKeys: JWK[] = [entries.get('RS256')!.jwk];
    const mixedKeys: JWK[] = [
      ...Array.from(entries.values(), (e) => e.jwk),
      ...Array.from(rsaSizeKeys.values(), (e) => e.jwk),
      rsaNoAlgKey.jwk,
      // The same RSA key pinned to RS256 by its JWK `alg`.
      { ...rsaNoAlgKey.jwk, kid: 'kid-rsa-pinned-rs256', alg: 'RS256' },
      ...(mlDsaKey ? [mlDsaKey.jwk] : []),
      // Include a future post-quantum key alongside supported keys to verify JWKS tolerance.
      { kty: 'AKP', alg: 'ML-DSA-65', kid: 'kid-future-pq', use: 'sig', pub: 'AAAA' } as JWK,
    ];

    server = http.createServer((req, res) => {
      if (req.url === `/sso/jwks/${process.env.WORKOS_CLIENT_ID}`) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ keys: serveMixedJwks ? mixedKeys : rs256OnlyKeys }));
        return;
      }
      res.writeHead(404);
      res.end();
    });

    const port = await new Promise<number>((resolve) => {
      server.listen(0, '127.0.0.1', () => resolve((server.address() as AddressInfo).port));
    });

    process.env.WORKOS_API_HOSTNAME = '127.0.0.1';
    process.env.WORKOS_API_HTTPS = 'false';
    process.env.WORKOS_API_PORT = String(port);
    issuer = `http://127.0.0.1:${port}`;
  }, 60_000);

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    for (const key of ENV_KEYS) {
      if (originalEnv[key] === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = originalEnv[key];
      }
    }
  });

  async function signUserToken(alg: string, kid: string, key: CryptoKey) {
    const now = Math.floor(Date.now() / 1000);
    return new SignJWT({ sid: 'session_123', auth_time: now })
      .setProtectedHeader({ alg, kid })
      .setIssuer(issuer)
      .setSubject('user_123')
      .setIssuedAt(now)
      .setExpirationTime(now + 3600)
      .sign(key);
  }

  it('remains backwards compatible with legacy RS256-only JWKS', async () => {
    serveMixedJwks = false;
    const rs256 = entries.get('RS256')!;
    const token = await signUserToken(rs256.alg, rs256.kid, rs256.privateKey);

    await expect(verifyAccessToken(token)).resolves.toBe(true);
  });

  it.each(['RS256', 'ES256', 'ES384', 'ES512', 'EdDSA'])(
    'accepts %s tokens against a mixed JWKS containing EC, EdDSA, and PQ keys',
    async (alg) => {
      serveMixedJwks = true;
      // Rotate clientId once so verifyAccessToken rebuilds the JWKS cache for the mixed set.
      process.env.WORKOS_CLIENT_ID = 'client_mixed_jwks_test';
      const entry = entries.get(alg)!;
      const token = await signUserToken(entry.alg, entry.kid, entry.privateKey);

      await expect(verifyAccessToken(token)).resolves.toBe(true);
    },
  );

  it.each(RSA_KEY_SIZES)('accepts an RS256 token signed by a %i-bit RSA key', async (bits) => {
    serveMixedJwks = true;
    process.env.WORKOS_CLIENT_ID = 'client_mixed_jwks_test';
    const entry = rsaSizeKeys.get(bits)!;
    // The modulus in the JWKS has the size under test, not the 2048-bit default of jose.
    expect(Buffer.from(entry.jwk.n!, 'base64url').length * 8).toBe(bits);

    const token = await signUserToken(entry.alg, entry.kid, entry.privateKey);

    await expect(verifyAccessToken(token)).resolves.toBe(true);
  });

  it.each(RSA_KEY_SIZES)('rejects an RS256 token of a %i-bit RSA key when the signature changes', async (bits) => {
    serveMixedJwks = true;
    process.env.WORKOS_CLIENT_ID = 'client_mixed_jwks_test';
    const entry = rsaSizeKeys.get(bits)!;
    const token = await signUserToken(entry.alg, entry.kid, entry.privateKey);
    const [header, payload, signature] = token.split('.');
    const changedToken = `${header}.${payload}.${signature[0] === 'A' ? 'B' : 'A'}${signature.slice(1)}`;

    await expect(verifyAccessToken(changedToken)).resolves.toBe(false);
  });

  it('accepts PS256 tokens signed by an RSA JWK without alg', async () => {
    serveMixedJwks = true;
    process.env.WORKOS_CLIENT_ID = 'client_mixed_jwks_test';
    const token = await signUserToken(rsaNoAlgKey.alg, rsaNoAlgKey.kid, rsaNoAlgKey.privateKey);

    await expect(verifyAccessToken(token)).resolves.toBe(true);
  });

  it('rejects a PS256 token when the matching RSA JWK pins alg to RS256', async () => {
    serveMixedJwks = true;
    process.env.WORKOS_CLIENT_ID = 'client_mixed_jwks_test';
    // A JWK's `alg` pins the key to one algorithm, which lets WorkOS restrict algorithms per key without an SDK allowlist.
    const token = await signUserToken('PS256', 'kid-rsa-pinned-rs256', rsaNoAlgKey.privateKey);

    await expect(verifyAccessToken(token)).resolves.toBe(false);
  });

  // WebCrypto has ML-DSA from Node 24.7.0.
  const [nodeMajor, nodeMinor] = process.versions.node.split('.').map(Number);
  const itWithMlDsa = nodeMajor > 24 || (nodeMajor === 24 && nodeMinor >= 7) ? it : it.skip;
  itWithMlDsa('verifies ML-DSA-65 tokens when the runtime supports ML-DSA', async () => {
    serveMixedJwks = true;
    process.env.WORKOS_CLIENT_ID = 'client_mixed_jwks_test';
    const token = await signUserToken(mlDsaKey!.alg, mlDsaKey!.kid, mlDsaKey!.privateKey);

    await expect(verifyAccessToken(token)).resolves.toBe(true);
  });

  it('rejects alg:none and HS256 tokens', async () => {
    serveMixedJwks = true;
    process.env.WORKOS_CLIENT_ID = 'client_mixed_jwks_test';
    const now = Math.floor(Date.now() / 1000);
    const noneToken =
      Buffer.from(JSON.stringify({ alg: 'none', kid: 'kid-rs256' })).toString('base64url') +
      '.' +
      Buffer.from(
        JSON.stringify({ sub: 'user_123', sid: 'session_123', auth_time: now, iss: issuer, exp: now + 3600 }),
      ).toString('base64url') +
      '.';
    const hsToken = await new SignJWT({ sid: 'session_123', auth_time: now })
      .setProtectedHeader({ alg: 'HS256', kid: 'kid-rs256' })
      .setIssuer(issuer)
      .setSubject('user_123')
      .setIssuedAt(now)
      .setExpirationTime(now + 3600)
      .sign(new TextEncoder().encode('super-secret-hmac-key-for-testing-only'));

    await expect(verifyAccessToken(noneToken)).resolves.toBe(false);
    await expect(verifyAccessToken(hsToken)).resolves.toBe(false);
  });
});
