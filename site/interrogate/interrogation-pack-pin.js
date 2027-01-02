/* Read-only community tool, provided as is without warranty; not affiliated with the author's employer or Microsoft. MIT.
   interrogation-pack-pin.js: build-pinned external SHA-256 digest for the vendored avd-assess
   interrogation-pack.json snapshot (avd-ops ADR 0062 / ADR 0074). Verified via WebCrypto before JSON.parse(). */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.InterrogationPackPin = factory();
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const PACK_ASSESS_COMMIT = '8d7ff694aa35e78b3f877d75eb81787ad004546e';
  const PACK_SHA256 = '22e27d69de3726db9fd4f73649ee45670a3fa954189e6c6bc8997aad33654f34';
  const PACK_BYTES = 93390;

  return {
    PACK_ASSESS_COMMIT,
    PACK_SHA256,
    PACK_BYTES
  };
});
