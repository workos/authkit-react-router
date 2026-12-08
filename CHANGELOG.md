# Changelog

All notable changes to `@workos-inc/authkit-react-router` are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
While the package is pre-1.0, minor version bumps (e.g. `0.4.x → 0.10.0`) are
used to signal breaking changes.

## [0.15.0](https://github.com/workos/authkit-react-router/compare/v0.14.1...v0.15.0) (2026-12-08)


### Features

* upgrade jose to v6 ([#111](https://github.com/workos/authkit-react-router/issues/111)) ([4f05351](https://github.com/workos/authkit-react-router/commit/4f053518348473f9c9e414c991a81e0dd44f5154))


### Bug Fixes

* guard missing session headers in loader ([#113](https://github.com/workos/authkit-react-router/issues/113)) ([bfb8b0e](https://github.com/workos/authkit-react-router/commit/bfb8b0eb36bd0fe9e948850073d8fda6fb5d5b12))

## [0.14.1](https://github.com/workos/authkit-react-router/compare/v0.14.0...v0.14.1) (2026-12-04)


### Bug Fixes

* accept any JWT algorithm the JWKS can verify ([#110](https://github.com/workos/authkit-react-router/issues/110)) ([c0e954b](https://github.com/workos/authkit-react-router/commit/c0e954be8760fbd389db10b44b03f74b378cdd04))
* enforce explicit JWT algorithm allowlist ([#106](https://github.com/workos/authkit-react-router/issues/106)) ([87031dc](https://github.com/workos/authkit-react-router/commit/87031dcd35015494a223423d41bbf731a054bbe7))

## [0.14.0](https://github.com/workos/authkit-react-router/compare/v0.13.0...v0.14.0) (2026-11-24)


### Features

* support React Router 8 ([#102](https://github.com/workos/authkit-react-router/issues/102)) ([33cc872](https://github.com/workos/authkit-react-router/commit/33cc872911cb4856c10d24da415b47d79b40c995))


### Bug Fixes

* point missing-config errors to npx workos@latest install ([#98](https://github.com/workos/authkit-react-router/issues/98)) ([d87b56f](https://github.com/workos/authkit-react-router/commit/d87b56fcbaa7da646e134b367f0d004f120962cd))
* **session:** Reject non-user access tokens in session cookies ([#99](https://github.com/workos/authkit-react-router/issues/99)) ([a52eeb6](https://github.com/workos/authkit-react-router/commit/a52eeb66f448a23ba64f418e79214a6a9e34f3d5))

## [0.13.0](https://github.com/workos/authkit-react-router/compare/v0.12.5...v0.13.0) (2026-10-06)


### Features

* support keyless PKCE public clients ([#96](https://github.com/workos/authkit-react-router/issues/96)) ([379a24f](https://github.com/workos/authkit-react-router/commit/379a24f9ad68e91eeb13f5882b91798aba6a93e5))

## [0.12.5](https://github.com/workos/authkit-react-router/compare/v0.12.4...v0.12.5) (2026-09-15)


### Bug Fixes

* keep session material and open redirects out of switchToOrganization ([#94](https://github.com/workos/authkit-react-router/issues/94)) ([900ce8a](https://github.com/workos/authkit-react-router/commit/900ce8a7f965beeaf36bcb3fb510d910f409c806))

## [0.12.4](https://github.com/workos/authkit-react-router/compare/v0.12.3...v0.12.4) (2026-09-15)


### Bug Fixes

* keep the PKCE verifier out of OAuth state ([#78](https://github.com/workos/authkit-react-router/issues/78)) ([7359e71](https://github.com/workos/authkit-react-router/commit/7359e71efc5a23de1595255a5965b45e2775f33f))

## [0.12.3](https://github.com/workos/authkit-react-router/compare/v0.12.2...v0.12.3) (2026-09-08)


### Bug Fixes

* Derive expected access token issuer from API origin ([#85](https://github.com/workos/authkit-react-router/issues/85)) ([06324b8](https://github.com/workos/authkit-react-router/commit/06324b8ebe09e47b2c4e53050293219ff1428ffb))

## [0.12.2](https://github.com/workos/authkit-react-router/compare/v0.12.1...v0.12.2) (2026-07-30)


### Bug Fixes

* Preserve session on transient refresh failures ([#79](https://github.com/workos/authkit-react-router/issues/79)) ([c920a46](https://github.com/workos/authkit-react-router/commit/c920a46cf565365a4c7b25dc368f6ca827638d1d))

## [0.12.1](https://github.com/workos/authkit-react-router/compare/v0.12.0...v0.12.1) (2026-06-23)


### Bug Fixes

* cache JWKS instance across verifyAccessToken calls ([#67](https://github.com/workos/authkit-react-router/issues/67)) ([fe77bbd](https://github.com/workos/authkit-react-router/commit/fe77bbd1afe9e61384cb7949ca02098c2d84f8a0))

## [Unreleased]

## [0.12.0] - 2026-06-23

### Added

- `getFeatureFlagsRuntimeClient` returns a shared WorkOS Feature Flags runtime
  client for server-side flag evaluation.
- `authkitLoader` can now populate `auth.featureFlags` from a Feature Flags
  runtime client via the `featureFlags.runtimeClient` option.
- `authkitLoader` now supports `onFeatureFlagsError` for reporting runtime
  feature-flag evaluation failures before falling back to JWT claims.

### Changed

- Minimum `@workos-inc/node` is now `^8.13.0` for the Feature Flags runtime
  client APIs.

## [0.11.0] - 2026-04-27

### Added

- **PKCE + CSRF protection** on the authorization-code flow. Each sign-in /
  sign-up redirect now sets a short-lived (10 minute), flow-specific
  `wos-auth-verifier-<hash>` cookie containing a sealed OAuth `state` value,
  and the callback verifies the round-tripped `state` matches the cookie
  (double-submit) before exchanging the code plus PKCE verifier. Concurrent
  flows get distinct cookie names so stacked sign-in attempts don't
  overwrite each other.
- `getSignInUrl` / `getSignUpUrl` / `getAuthorizationUrl` now accept the
  incoming `Request` so the PKCE cookie's `Secure` attribute reflects the
  live request protocol (fixes local-dev with `http://localhost` and an
  `https://` `WORKOS_REDIRECT_URI`).

### Changed

- **Breaking:** `getSignInUrl`, `getSignUpUrl`, and `getAuthorizationUrl`
  now return `{ url, headers }` instead of a bare URL string. The
  `headers` include a `Set-Cookie` that **must** travel to the browser on
  the redirect response; otherwise the callback will reject the flow as
  a CSRF failure. See the
  [migration guide](./README.md#migrating-from-04x) for the redirect-route
  pattern that replaces the old "render a sign-in URL in a `<Link>`"
  approach.
- **Breaking:** Minimum `@workos-inc/node` is now `^8.9.0` (for the
  `pkce` namespace).
- `authkitLoader` and `switchToOrganization` automatically forward the
  new PKCE cookie on redirects they initiate, so most consumers don't
  need to thread it through manually.
- `switchToOrganization` no longer emits an empty `Set-Cookie: ''` header
  when `refreshSession` returns without one.
- `signOut` / `terminateSession` now also clears any orphan
  `wos-auth-verifier-*` cookies left behind by abandoned OAuth flows
  (tabs closed mid-sign-in, etc.) so they don't accumulate under the
  browser's per-domain cookie cap.
- The callback now clears the PKCE verifier cookie on WorkOS error
  callbacks (`?error=…&state=…` with no `code`) instead of only on
  success/exception paths, so abandoned flows don't leave orphan
  cookies until the 10-minute TTL expires.
- `verifyAccessToken` now validates the JWT `iss` claim against
  `https://api.workos.com` (the fixed issuer WorkOS stamps on every
  access token) in addition to the signature, so a token signed by a
  different WorkOS project whose JWKS happens to resolve to the same
  keys is rejected.

### Docs

- New **Sign-in endpoint** section documenting the `initiate_login_uri`
  dashboard setting, including a callout that a configured sign-in
  endpoint is required for dashboard impersonation to work.
- New **Troubleshooting** entry for the
  `Missing required auth parameter` error surfaced when an
  impersonation flow reaches the callback without routing through the
  sign-in endpoint.
