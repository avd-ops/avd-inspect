/* Read-only community tool, provided as is without warranty; not affiliated with the author's employer or Microsoft. MIT.
   pricing-catalog-pin.js: build-pinned external SHA-256 digest and freshness metadata for the vendored
   pricing-catalog.snapshot.json payload (avd-ops ADR 0074). Verified via WebCrypto before JSON.parse(). */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.PricingCatalogPin = factory();
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const CATALOG_SHA256 = 'd1922d1f7a0adadec09c692ad9471318a6c5aa8c334d6d09644a5c8cc2ec394c';
  const CATALOG_BYTES = 211761;
  const CATALOG_PRICED_AT_UTC = '2026-12-28T00:00:00Z';
  const SNAPSHOT_WARN_DAYS = 30;

  return {
    CATALOG_SHA256,
    CATALOG_BYTES,
    CATALOG_PRICED_AT_UTC,
    SNAPSHOT_WARN_DAYS
  };
});
