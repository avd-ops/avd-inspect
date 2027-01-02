#!/usr/bin/env node
/* Read-only community tool, provided as is without warranty; not affiliated with the author's employer or Microsoft. MIT.
   sync-interrogation-pack.mjs: deterministic offline verifier & pack/catalog/schema/pin sync tool
   for avd-inspect (ADR 0062 / ADR 0074 / ADR 0087 Track B). Pure Node.js stdlib, LF-only output. */
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

const HELP = `Usage:
  node scripts/sync-interrogation-pack.mjs --check [--source <avd-toolkit-dir>]
  node scripts/sync-interrogation-pack.mjs --source <avd-toolkit-dir>
`;

function parseArgs(argv) {
  let check = false;
  let source = null;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--check') check = true;
    else if (a === '--source') {
      if (i + 1 >= argv.length) throw new Error('--source requires a directory path');
      source = resolve(argv[++i]);
    } else if (a === '--help' || a === '-h') {
      process.stdout.write(HELP);
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }
  if (!check && !source) {
    throw new Error('Specify --source <avd-toolkit-dir> or --check');
  }
  return { check, source };
}

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function sha384Sri(buf) {
  return 'sha384-' + createHash('sha384').update(buf).digest('base64');
}

function assertPureLf(buf, label) {
  if (buf.includes(0x0d)) {
    throw new Error(`${label} contains CR (\\r) bytes; pure LF required`);
  }
}

function readLfBytes(filePath, label = filePath) {
  if (!existsSync(filePath)) throw new Error(`Missing required file: ${label}`);
  const buf = readFileSync(filePath);
  assertPureLf(buf, label);
  return buf;
}

function writeLfString(filePath, text) {
  if (text.includes('\r')) throw new Error(`Refusing to write CR bytes to ${filePath}`);
  writeFileSync(filePath, Buffer.from(text, 'utf8'));
}

function writeLfBytes(filePath, buf) {
  assertPureLf(buf, filePath);
  writeFileSync(filePath, buf);
}

function buildPackDataJs(packText) {
  return [
    '/* Read-only community tool, provided as is without warranty; not affiliated with the author\'s employer or Microsoft. MIT.',
    '   interrogation-pack-data.js: offline raw-LF UTF-8 JSON payload for interrogation-pack.json (verified against interrogation-pack-pin.js). */',
    '(function (root, factory) {',
    '  if (typeof module === \'object\' && module.exports) module.exports = factory();',
    '  else root.InterrogationPackData = factory();',
    '})(typeof globalThis !== \'undefined\' ? globalThis : this, function () {',
    '  \'use strict\';',
    `  const PACK_RAW_JSON = ${JSON.stringify(packText)};`,
    '  return { PACK_RAW_JSON };',
    '});',
    ''
  ].join('\n');
}

function buildPackPinJs(commit, sha256, bytes) {
  return [
    '/* Read-only community tool, provided as is without warranty; not affiliated with the author\'s employer or Microsoft. MIT.',
    '   interrogation-pack-pin.js: build-pinned external SHA-256 digest for the vendored avd-assess',
    '   interrogation-pack.json snapshot (avd-ops ADR 0062 / ADR 0074). Verified via WebCrypto before JSON.parse(). */',
    '(function (root, factory) {',
    '  if (typeof module === \'object\' && module.exports) module.exports = factory();',
    '  else root.InterrogationPackPin = factory();',
    '})(typeof globalThis !== \'undefined\' ? globalThis : this, function () {',
    '  \'use strict\';',
    '',
    `  const PACK_ASSESS_COMMIT = '${commit}';`,
    `  const PACK_SHA256 = '${sha256}';`,
    `  const PACK_BYTES = ${bytes};`,
    '',
    '  return {',
    '    PACK_ASSESS_COMMIT,',
    '    PACK_SHA256,',
    '    PACK_BYTES',
    '  };',
    '});',
    ''
  ].join('\n');
}

function buildCatalogDataJs(catText) {
  return [
    '/* Read-only community tool, provided as is without warranty; not affiliated with the author\'s employer or Microsoft. MIT.',
    '   pricing-catalog-data.js: offline raw-LF UTF-8 JSON payload for pricing-catalog.snapshot.json (verified against pricing-catalog-pin.js). */',
    '(function (root, factory) {',
    '  if (typeof module === \'object\' && module.exports) module.exports = factory();',
    '  else root.PricingCatalogData = factory();',
    '})(typeof globalThis !== \'undefined\' ? globalThis : this, function () {',
    '  \'use strict\';',
    `  const CATALOG_RAW_JSON = ${JSON.stringify(catText)};`,
    '  return { CATALOG_RAW_JSON };',
    '});',
    ''
  ].join('\n');
}

function buildCatalogPinJs(sha256, bytes, pricedAtUtc, warnDays) {
  return [
    '/* Read-only community tool, provided as is without warranty; not affiliated with the author\'s employer or Microsoft. MIT.',
    '   pricing-catalog-pin.js: build-pinned external SHA-256 digest and freshness metadata for the vendored',
    '   pricing-catalog.snapshot.json payload (avd-ops ADR 0074). Verified via WebCrypto before JSON.parse(). */',
    '(function (root, factory) {',
    '  if (typeof module === \'object\' && module.exports) module.exports = factory();',
    '  else root.PricingCatalogPin = factory();',
    '})(typeof globalThis !== \'undefined\' ? globalThis : this, function () {',
    '  \'use strict\';',
    '',
    `  const CATALOG_SHA256 = '${sha256}';`,
    `  const CATALOG_BYTES = ${bytes};`,
    `  const CATALOG_PRICED_AT_UTC = '${pricedAtUtc}';`,
    `  const SNAPSHOT_WARN_DAYS = ${warnDays};`,
    '',
    '  return {',
    '    CATALOG_SHA256,',
    '    CATALOG_BYTES,',
    '    CATALOG_PRICED_AT_UTC,',
    '    SNAPSHOT_WARN_DAYS',
    '  };',
    '});',
    ''
  ].join('\n');
}

function recomputeHtmlSri(htmlText, baseDir) {
  return htmlText.replace(/<(script|link)\b([^>]+)>/g, (full, tagName, attrs) => {
    const refMatch = attrs.match(/(?:src|href)="([^"]+)"/);
    if (!refMatch) return full;
    const target = refMatch[1];
    if (!target.endsWith('.js') && !target.endsWith('.mjs') && !target.endsWith('.css')) return full;
    const resolved = join(baseDir, target.split('#')[0]);
    const buf = readLfBytes(resolved, `site/interrogate/${target}`);
    const sri = sha384Sri(buf);
    if (!/integrity="sha384-[A-Za-z0-9+/=]+"/.test(attrs)) {
      throw new Error(`Missing sha384 integrity attribute on ${target} in site/interrogate/index.html`);
    }
    const updatedAttrs = attrs.replace(/integrity="sha384-[A-Za-z0-9+/=]+"/, `integrity="${sri}"`);
    return `<${tagName}${updatedAttrs}>`;
  });
}

function updateWorkloadFixtures(catSha256, pricedAtUtc) {
  const wpPath = join(ROOT, 'tests/portal/fixtures/workload-conformance-transcripts.json');
  const wpDoc = JSON.parse(readLfBytes(wpPath, 'tests/portal/fixtures/workload-conformance-transcripts.json').toString('utf8'));
  const wpCore = require(join(ROOT, 'site/interrogate/workload-plan-core.js'));
  const prefixed = `sha256:${catSha256}`;
  let changed = wpDoc.catalogSha256 !== prefixed || wpDoc.catalogPricedAtUtc !== pricedAtUtc;
  wpDoc.catalogSha256 = prefixed;
  wpDoc.catalogPricedAtUtc = pricedAtUtc;
  for (const c of wpDoc.cases || []) {
    if (c.expectedWorkloadPlan) {
      if (c.expectedWorkloadPlan.pricingCatalogSha256 !== prefixed || c.expectedWorkloadPlan.pricedAtUtc !== pricedAtUtc) {
        c.expectedWorkloadPlan.pricingCatalogSha256 = prefixed;
        c.expectedWorkloadPlan.pricedAtUtc = pricedAtUtc;
        const fp = wpCore.computePlanFingerprint(c.expectedWorkloadPlan);
        c.expectedWorkloadPlan.planFingerprint = fp;
        c.expectedFingerprint = fp;
        changed = true;
      }
    }
  }
  if (changed) {
    writeLfString(wpPath, JSON.stringify(wpDoc, null, 2) + '\n');
  }
  return changed;
}

function syncFromSource(sourceDir) {
  const stdDir = join(sourceDir, 'standards');
  const deployContractsDir = join(sourceDir, 'deploy/contracts/deploy');

  const packBuf = readLfBytes(join(stdDir, 'interrogation-pack.json'), 'source standards/interrogation-pack.json');
  const packShaBuf = readLfBytes(join(stdDir, 'interrogation-pack.sha256'), 'source standards/interrogation-pack.sha256');
  const packSha = sha256Hex(packBuf);
  const declaredPackSha = packShaBuf.toString('utf8').trim().split(/\s+/)[0].toLowerCase();
  if (declaredPackSha !== packSha) {
    throw new Error(`Source interrogation-pack.sha256 (${declaredPackSha}) != sha256(interrogation-pack.json) (${packSha})`);
  }

  const intakeV2Buf = readLfBytes(join(stdDir, 'contracts/schemas/intake-v2.schema.json'), 'source intake-v2.schema.json');
  const bundleV2Buf = readLfBytes(join(stdDir, 'contracts/schemas/interrogation-bundle-v2.schema.json'), 'source interrogation-bundle-v2.schema.json');
  const txBuf = readLfBytes(join(stdDir, 'tests/fixtures/interrogation/interrogation-conformance-transcripts.json'), 'source interrogation-conformance-transcripts.json');
  const goldenBuf = readLfBytes(join(stdDir, 'tests/fixtures/interrogation/golden-c11-c19-scenarios.json'), 'source golden-c11-c19-scenarios.json');
  const catBuf = readLfBytes(join(deployContractsDir, 'retail-catalog.snapshot.json'), 'source retail-catalog.snapshot.json');
  const catJson = JSON.parse(catBuf.toString('utf8'));
  const catSha = sha256Hex(catBuf);
  const pricedAtUtc = String(catJson.pricedAtUtc || '');
  const warnDays = Number(catJson.snapshotWarnDays ?? 30);

  // 1. Write pack, schema, catalog, and conformance fixtures
  writeLfBytes(join(ROOT, 'site/interrogate/interrogation-pack.json'), packBuf);
  writeLfBytes(join(ROOT, 'contracts/interrogation-pack.json'), packBuf);
  writeLfBytes(join(ROOT, 'site/interrogate/interrogation-pack.sha256'), packShaBuf);
  writeLfBytes(join(ROOT, 'contracts/interrogation-pack.sha256'), packShaBuf);
  writeLfBytes(join(ROOT, 'contracts/intake-v2.schema.json'), intakeV2Buf);
  writeLfBytes(join(ROOT, 'standards/schemas/intake-v2.schema.json'), intakeV2Buf);
  writeLfBytes(join(ROOT, 'contracts/interrogation-bundle-v2.schema.json'), bundleV2Buf);
  writeLfBytes(join(ROOT, 'standards/schemas/interrogation-bundle-v2.schema.json'), bundleV2Buf);
  writeLfBytes(join(ROOT, 'tests/portal/fixtures/interrogation-conformance-transcripts.json'), txBuf);
  writeLfBytes(join(ROOT, 'tests/portal/fixtures/golden-c11-c19-scenarios.json'), goldenBuf);
  writeLfBytes(join(ROOT, 'site/interrogate/pricing-catalog.snapshot.json'), catBuf);

  // 2. Write JS data/pin wrappers & pricing lock
  const contractsPinsPath = join(ROOT, 'contracts/PINS.json');
  const assessPinsPath = join(ROOT, 'assess/PINS.json');
  const checksPinsPath = join(ROOT, 'checks/PINS.json');
  const contractsPins = JSON.parse(readLfBytes(contractsPinsPath, 'contracts/PINS.json').toString('utf8'));
  const assessPins = JSON.parse(readLfBytes(assessPinsPath, 'assess/PINS.json').toString('utf8'));
  const checksPins = JSON.parse(readLfBytes(checksPinsPath, 'checks/PINS.json').toString('utf8'));
  const commit = String(contractsPins.commit);

  writeLfString(join(ROOT, 'site/interrogate/interrogation-pack-data.js'), buildPackDataJs(packBuf.toString('utf8')));
  writeLfString(join(ROOT, 'site/interrogate/interrogation-pack-pin.js'), buildPackPinJs(commit, packSha, packBuf.length));
  writeLfString(join(ROOT, 'site/interrogate/pricing-catalog-data.js'), buildCatalogDataJs(catBuf.toString('utf8')));
  writeLfString(join(ROOT, 'site/interrogate/pricing-catalog-pin.js'), buildCatalogPinJs(catSha, catBuf.length, pricedAtUtc, warnDays));

  const lockPath = join(ROOT, 'site/interrogate/pricing-catalog.lock.json');
  const lockDoc = JSON.parse(readLfBytes(lockPath, 'pricing-catalog.lock.json').toString('utf8'));
  lockDoc.pricedAtUtc = pricedAtUtc;
  lockDoc.rawLfSha256 = `sha256:${catSha}`;
  lockDoc.bytes = catBuf.length;
  writeLfString(lockPath, JSON.stringify(lockDoc, null, 2) + '\n');

  // 3. Update workload conformance fixture catalog metadata + fingerprints if catalog SHA changed
  updateWorkloadFixtures(catSha, pricedAtUtc);

  // 4. Update standards/MANIFEST.json
  const stdManifestPath = join(ROOT, 'standards/MANIFEST.json');
  const stdManifest = JSON.parse(readLfBytes(stdManifestPath, 'standards/MANIFEST.json').toString('utf8'));
  const intakeSha = sha256Hex(intakeV2Buf);
  const bundleSha = sha256Hex(bundleV2Buf);
  stdManifest.files['schemas/intake-v2.schema.json'].sha256 = intakeSha;
  stdManifest.files['schemas/intake-v2.schema.json'].bytes = intakeV2Buf.length;
  stdManifest.files['schemas/interrogation-bundle-v2.schema.json'].sha256 = bundleSha;
  stdManifest.files['schemas/interrogation-bundle-v2.schema.json'].bytes = bundleV2Buf.length;
  const stdManifestText = JSON.stringify(stdManifest, null, 2) + '\n';
  writeLfString(stdManifestPath, stdManifestText);
  const stdDigest = sha256Hex(Buffer.from(stdManifestText, 'utf8'));

  // 5. Update assess/datapackage.json resource entries for synced contract files
  const dpPath = join(ROOT, 'assess/datapackage.json');
  const dp = JSON.parse(readLfBytes(dpPath, 'assess/datapackage.json').toString('utf8'));
  const dpUpdates = {
    'interrogation-pack.json': { bytes: packBuf.length, hash: `sha256:${packSha}` },
    'interrogation-pack.sha256': { bytes: packShaBuf.length, hash: `sha256:${sha256Hex(packShaBuf)}` },
    'contracts/schemas/intake-v2.schema.json': { bytes: intakeV2Buf.length, hash: `sha256:${intakeSha}` },
    'contracts/schemas/interrogation-bundle-v2.schema.json': { bytes: bundleV2Buf.length, hash: `sha256:${bundleSha}` }
  };
  for (const res of dp.resources || []) {
    if (Object.prototype.hasOwnProperty.call(dpUpdates, res.path)) {
      res.bytes = dpUpdates[res.path].bytes;
      res.hash = dpUpdates[res.path].hash;
    }
  }
  const dpText = JSON.stringify(dp, null, 2) + '\n';
  writeLfString(dpPath, dpText);
  const dpHash = sha256Hex(Buffer.from(dpText, 'utf8'));

  // 6. Update all three PINS.json files consistently
  contractsPins.files['intake-v2.schema.json'] = intakeSha;
  contractsPins.files['interrogation-bundle-v2.schema.json'] = bundleSha;
  contractsPins.files['interrogation-pack.json'] = packSha;
  contractsPins.files['interrogation-pack.sha256'] = sha256Hex(packShaBuf);
  contractsPins.standardsDigest = stdDigest;
  contractsPins.manifest = dpHash;
  contractsPins.release = assessPins.release;
  contractsPins.commit = assessPins.commit;

  assessPins.standardsDigest = stdDigest;
  assessPins.manifest = dpHash;
  checksPins.standardsDigest = stdDigest;

  writeLfString(assessPinsPath, JSON.stringify(assessPins, null, 4));
  writeLfString(contractsPinsPath, JSON.stringify(contractsPins, null, 4));
  writeLfString(checksPinsPath, JSON.stringify(checksPins, null, 2) + '\n');

  // 7. Recompute SHA-384 SRI hashes in site/interrogate/index.html
  const htmlPath = join(ROOT, 'site/interrogate/index.html');
  const htmlText = readLfBytes(htmlPath, 'site/interrogate/index.html').toString('utf8');
  const updatedHtml = recomputeHtmlSri(htmlText, join(ROOT, 'site/interrogate'));
  writeLfString(htmlPath, updatedHtml);

  process.stdout.write(`SYNCED pack=${packSha.slice(0, 12)} catalog=${catSha.slice(0, 12)} manifest=${dpHash.slice(0, 12)} standardsDigest=${stdDigest.slice(0, 12)}\n`);
}

function verifyOffline(sourceDir) {
  const errs = [];
  const check = (cond, msg) => { if (!cond) errs.push(msg); };

  const packSite = readLfBytes(join(ROOT, 'site/interrogate/interrogation-pack.json'), 'site/interrogate/interrogation-pack.json');
  const packContracts = readLfBytes(join(ROOT, 'contracts/interrogation-pack.json'), 'contracts/interrogation-pack.json');
  check(packSite.equals(packContracts), 'site/interrogate/interrogation-pack.json != contracts/interrogation-pack.json');
  const packSha = sha256Hex(packSite);

  const shaSite = readLfBytes(join(ROOT, 'site/interrogate/interrogation-pack.sha256'), 'site/interrogate/interrogation-pack.sha256');
  const shaContracts = readLfBytes(join(ROOT, 'contracts/interrogation-pack.sha256'), 'contracts/interrogation-pack.sha256');
  check(shaSite.equals(shaContracts), 'site/interrogate/interrogation-pack.sha256 != contracts/interrogation-pack.sha256');
  check(shaSite.toString('utf8').trim().split(/\s+/)[0].toLowerCase() === packSha, 'interrogation-pack.sha256 digest mismatch');

  const packPin = require(join(ROOT, 'site/interrogate/interrogation-pack-pin.js'));
  const packData = require(join(ROOT, 'site/interrogate/interrogation-pack-data.js'));
  check(packPin.PACK_SHA256 === packSha, 'interrogation-pack-pin.js PACK_SHA256 mismatch');
  check(packPin.PACK_BYTES === packSite.length, 'interrogation-pack-pin.js PACK_BYTES mismatch');
  check(Buffer.from(packData.PACK_RAW_JSON, 'utf8').equals(packSite), 'interrogation-pack-data.js PACK_RAW_JSON mismatch');

  const intakeContracts = readLfBytes(join(ROOT, 'contracts/intake-v2.schema.json'), 'contracts/intake-v2.schema.json');
  const intakeStandards = readLfBytes(join(ROOT, 'standards/schemas/intake-v2.schema.json'), 'standards/schemas/intake-v2.schema.json');
  check(intakeContracts.equals(intakeStandards), 'contracts/intake-v2.schema.json != standards/schemas/intake-v2.schema.json');

  const bundleContracts = readLfBytes(join(ROOT, 'contracts/interrogation-bundle-v2.schema.json'), 'contracts/interrogation-bundle-v2.schema.json');
  const bundleStandards = readLfBytes(join(ROOT, 'standards/schemas/interrogation-bundle-v2.schema.json'), 'standards/schemas/interrogation-bundle-v2.schema.json');
  check(bundleContracts.equals(bundleStandards), 'contracts/interrogation-bundle-v2.schema.json != standards/schemas/interrogation-bundle-v2.schema.json');

  const catBytes = readLfBytes(join(ROOT, 'site/interrogate/pricing-catalog.snapshot.json'), 'site/interrogate/pricing-catalog.snapshot.json');
  const catSha = sha256Hex(catBytes);
  const catPin = require(join(ROOT, 'site/interrogate/pricing-catalog-pin.js'));
  const catData = require(join(ROOT, 'site/interrogate/pricing-catalog-data.js'));
  const catLock = JSON.parse(readLfBytes(join(ROOT, 'site/interrogate/pricing-catalog.lock.json'), 'site/interrogate/pricing-catalog.lock.json').toString('utf8'));
  check(catPin.CATALOG_SHA256 === catSha, 'pricing-catalog-pin.js CATALOG_SHA256 mismatch');
  check(catPin.CATALOG_BYTES === catBytes.length, 'pricing-catalog-pin.js CATALOG_BYTES mismatch');
  check(catLock.rawLfSha256 === `sha256:${catSha}`, 'pricing-catalog.lock.json rawLfSha256 mismatch');
  check(catLock.bytes === catBytes.length, 'pricing-catalog.lock.json bytes mismatch');
  check(catLock.pricedAtUtc === catPin.CATALOG_PRICED_AT_UTC, 'pricing-catalog.lock.json pricedAtUtc mismatch');
  check(Buffer.from(catData.CATALOG_RAW_JSON, 'utf8').equals(catBytes), 'pricing-catalog-data.js CATALOG_RAW_JSON mismatch');

  const wpDoc = JSON.parse(readLfBytes(join(ROOT, 'tests/portal/fixtures/workload-conformance-transcripts.json'), 'tests/portal/fixtures/workload-conformance-transcripts.json').toString('utf8'));
  check(wpDoc.catalogSha256 === `sha256:${catSha}`, 'workload-conformance-transcripts.json catalogSha256 mismatch');
  check(wpDoc.catalogPricedAtUtc === catPin.CATALOG_PRICED_AT_UTC, 'workload-conformance-transcripts.json catalogPricedAtUtc mismatch');

  const txDoc = JSON.parse(readLfBytes(join(ROOT, 'tests/portal/fixtures/interrogation-conformance-transcripts.json'), 'tests/portal/fixtures/interrogation-conformance-transcripts.json').toString('utf8'));
  check(txDoc.packSha256 === `sha256:${packSha}`, 'interrogation-conformance-transcripts.json packSha256 mismatch');
  const goldenDoc = JSON.parse(readLfBytes(join(ROOT, 'tests/portal/fixtures/golden-c11-c19-scenarios.json'), 'tests/portal/fixtures/golden-c11-c19-scenarios.json').toString('utf8'));
  check(goldenDoc.packSha256 === `sha256:${packSha}`, 'golden-c11-c19-scenarios.json packSha256 mismatch');

  const stdManifestBytes = readLfBytes(join(ROOT, 'standards/MANIFEST.json'), 'standards/MANIFEST.json');
  const stdDigest = sha256Hex(stdManifestBytes);
  const stdManifest = JSON.parse(stdManifestBytes.toString('utf8'));
  for (const [rel, meta] of Object.entries(stdManifest.files || {})) {
    const raw = readLfBytes(join(ROOT, 'standards', rel), `standards/${rel}`);
    check(raw.length === meta.bytes, `standards/MANIFEST.json bytes mismatch for ${rel}`);
    check(sha256Hex(raw) === meta.sha256, `standards/MANIFEST.json sha256 mismatch for ${rel}`);
  }

  const dpBytes = readLfBytes(join(ROOT, 'assess/datapackage.json'), 'assess/datapackage.json');
  const dpHash = sha256Hex(dpBytes);
  const dp = JSON.parse(dpBytes.toString('utf8'));
  const dpByPath = Object.fromEntries((dp.resources || []).map((r) => [r.path, r]));

  const assessPins = JSON.parse(readLfBytes(join(ROOT, 'assess/PINS.json'), 'assess/PINS.json').toString('utf8'));
  const contractsPins = JSON.parse(readLfBytes(join(ROOT, 'contracts/PINS.json'), 'contracts/PINS.json').toString('utf8'));
  const checksPins = JSON.parse(readLfBytes(join(ROOT, 'checks/PINS.json'), 'checks/PINS.json').toString('utf8'));
  for (const [name, pins] of [['assess', assessPins], ['contracts', contractsPins], ['checks', checksPins]]) {
    check(pins.source === 'vendored://standards/MANIFEST.json', `${name}/PINS.json source mismatch`);
    check(pins.standardsDigest === stdDigest, `${name}/PINS.json standardsDigest mismatch`);
    for (const [fname, fhash] of Object.entries(pins.files || {})) {
      const fbytes = readLfBytes(join(ROOT, name, fname), `${name}/${fname}`);
      check(sha256Hex(fbytes) === fhash, `${name}/${fname} sha256 mismatch`);
    }
  }
  check(contractsPins.release === assessPins.release, 'contracts/PINS.json release != assess/PINS.json release');
  check(contractsPins.commit === assessPins.commit, 'contracts/PINS.json commit != assess/PINS.json commit');
  check(contractsPins.manifest === assessPins.manifest, 'contracts/PINS.json manifest != assess/PINS.json manifest');
  check(assessPins.manifest === dpHash, 'assess/PINS.json manifest != sha256(assess/datapackage.json)');
  check(packPin.PACK_ASSESS_COMMIT === contractsPins.commit, 'PACK_ASSESS_COMMIT != contracts/PINS.json commit');

  for (const [dpPathKey, localRel] of [
    ['interrogation-pack.json', 'contracts/interrogation-pack.json'],
    ['interrogation-pack.sha256', 'contracts/interrogation-pack.sha256'],
    ['contracts/schemas/intake-v2.schema.json', 'contracts/intake-v2.schema.json'],
    ['contracts/schemas/interrogation-bundle-v2.schema.json', 'contracts/interrogation-bundle-v2.schema.json']
  ]) {
    const res = dpByPath[dpPathKey];
    const buf = readLfBytes(join(ROOT, localRel), localRel);
    check(Boolean(res), `assess/datapackage.json missing ${dpPathKey}`);
    if (res) {
      check(res.bytes === buf.length, `assess/datapackage.json bytes mismatch for ${dpPathKey}`);
      check(res.hash === `sha256:${sha256Hex(buf)}`, `assess/datapackage.json hash mismatch for ${dpPathKey}`);
    }
  }

  const htmlText = readLfBytes(join(ROOT, 'site/interrogate/index.html'), 'site/interrogate/index.html').toString('utf8');
  let assetCount = 0;
  for (const m of htmlText.matchAll(/<(?:script|link)\b([^>]+)>/g)) {
    const attrs = m[1];
    const refMatch = attrs.match(/(?:src|href)="([^"]+)"/);
    if (!refMatch) continue;
    const target = refMatch[1];
    if (!target.endsWith('.js') && !target.endsWith('.mjs') && !target.endsWith('.css')) continue;
    const integrity = (attrs.match(/integrity="(sha384-[A-Za-z0-9+/=]+)"/) || [])[1];
    const resolved = join(ROOT, 'site/interrogate', target.split('#')[0]);
    const actualSri = sha384Sri(readLfBytes(resolved, `site/interrogate/${target}`));
    check(Boolean(integrity), `Missing sha384 SRI on ${target}`);
    if (integrity) check(integrity === actualSri, `SRI mismatch on ${target}`);
    assetCount += 1;
  }
  check(assetCount === 12, `Expected 12 SRI-pinned assets in site/interrogate/index.html, got ${assetCount}`);

  if (sourceDir) {
    const pairs = [
      ['standards/interrogation-pack.json', 'site/interrogate/interrogation-pack.json'],
      ['standards/interrogation-pack.sha256', 'site/interrogate/interrogation-pack.sha256'],
      ['standards/contracts/schemas/intake-v2.schema.json', 'contracts/intake-v2.schema.json'],
      ['standards/contracts/schemas/interrogation-bundle-v2.schema.json', 'contracts/interrogation-bundle-v2.schema.json'],
      ['standards/tests/fixtures/interrogation/interrogation-conformance-transcripts.json', 'tests/portal/fixtures/interrogation-conformance-transcripts.json'],
      ['standards/tests/fixtures/interrogation/golden-c11-c19-scenarios.json', 'tests/portal/fixtures/golden-c11-c19-scenarios.json'],
      ['deploy/contracts/deploy/retail-catalog.snapshot.json', 'site/interrogate/pricing-catalog.snapshot.json']
    ];
    for (const [srcRel, dstRel] of pairs) {
      const sBuf = readLfBytes(join(sourceDir, srcRel), `source ${srcRel}`);
      const dBuf = readLfBytes(join(ROOT, dstRel), dstRel);
      check(sBuf.equals(dBuf), `Out of sync with --source: ${dstRel} != ${srcRel}`);
    }
  }

  if (errs.length) {
    throw new Error(`Pack/catalog sync check failed:\n- ${errs.join('\n- ')}`);
  }
  process.stdout.write(`RESULT PASS pack=${packSha.slice(0, 12)} catalog=${catSha.slice(0, 12)} assets=${assetCount}${sourceDir ? ' (matched --source)' : ' (offline)'}\n`);
}

try {
  const { check, source } = parseArgs(process.argv.slice(2));
  if (check) {
    verifyOffline(source);
  } else {
    syncFromSource(source);
  }
} catch (err) {
  process.stderr.write(`${err.message}\n`);
  process.exit(1);
}
