// Verifies that the packaged avd-inspect release zip and staged directory embed the exact
// profiles.readonly notice from site/assets/disclaimer.json (NOTICE.md and DISCLAIMER.txt at zip root)
// and contain zero labOnly or retired disclaimer phrases. Zero external dependencies.
// Usage: node scripts/verify-release-notice.mjs [--stage-dir <dir>] [--zip <path>]
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inflateRawSync } from 'node:zlib';

const root = fileURLToPath(new URL('../', import.meta.url));

function fail(msg) {
  console.error(`RESULT FAIL verify-release-notice: ${msg}`);
  process.exit(1);
}

function parseArgs(argv) {
  const out = { stageDir: '', zipPath: '' };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--stage-dir' && i + 1 < argv.length) out.stageDir = argv[++i];
    else if (argv[i] === '--zip' && i + 1 < argv.length) out.zipPath = argv[++i];
    else fail(`unknown argument: ${argv[i]}`);
  }
  return out;
}

function readZipEntries(zipBytes) {
  // Locate End of Central Directory (signature 0x06054b50)
  let eocdOffset = -1;
  const minOffset = Math.max(0, zipBytes.length - 65557);
  for (let i = zipBytes.length - 22; i >= minOffset; i--) {
    if (zipBytes.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) fail('invalid zip: EOCD signature not found');
  const totalEntries = zipBytes.readUInt16LE(eocdOffset + 10);
  const cdOffset = zipBytes.readUInt32LE(eocdOffset + 16);
  const entries = new Map();
  let pos = cdOffset;
  for (let idx = 0; idx < totalEntries; idx++) {
    if (zipBytes.readUInt32LE(pos) !== 0x02014b50) fail('invalid zip central directory header');
    const compMethod = zipBytes.readUInt16LE(pos + 10);
    const compSize = zipBytes.readUInt32LE(pos + 20);
    const nameLen = zipBytes.readUInt16LE(pos + 28);
    const extraLen = zipBytes.readUInt16LE(pos + 30);
    const commentLen = zipBytes.readUInt16LE(pos + 32);
    const localHeaderOffset = zipBytes.readUInt32LE(pos + 42);
    const name = zipBytes.subarray(pos + 46, pos + 46 + nameLen).toString('utf8').replace(/\\/g, '/');
    pos += 46 + nameLen + extraLen + commentLen;

    if (name.endsWith('/')) continue;
    if (zipBytes.readUInt32LE(localHeaderOffset) !== 0x04034b50) fail(`invalid zip local header for ${name}`);
    const lNameLen = zipBytes.readUInt16LE(localHeaderOffset + 26);
    const lExtraLen = zipBytes.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + lNameLen + lExtraLen;
    const rawSlice = zipBytes.subarray(dataStart, dataStart + compSize);
    let content;
    if (compMethod === 0) content = rawSlice;
    else if (compMethod === 8) content = inflateRawSync(rawSlice);
    else fail(`unsupported zip compression method ${compMethod} for ${name}`);
    entries.set(name, content);
  }
  return entries;
}

const args = parseArgs(process.argv.slice(2));
const disclaimer = JSON.parse(readFileSync(join(root, 'site/assets/disclaimer.json'), 'utf8'));
const ro = disclaimer && disclaimer.profiles && disclaimer.profiles.readonly;
const labOnly = disclaimer && disclaimer.profiles && disclaimer.profiles.labOnly;
if (!ro || !labOnly) fail('missing profiles.readonly or profiles.labOnly in site/assets/disclaimer.json');

const forbiddenPhrases = [
  ...(disclaimer.retiredPhrases?.any || []),
  ...(disclaimer.retiredPhrases?.readonly || []),
  labOnly.summaryLong,
  labOnly.oneLine,
  labOnly.affiliation,
  labOnly.scope,
  labOnly.warranty,
  "Don't run any of it in production",
  'own the Azure charges it incurs',
  'Community research project',
].filter((p) => typeof p === 'string' && p.trim().length > 0);

const requiredReadonlyPhrases = [
  ro.summaryLong,
  ro.affiliation,
  ro.scope,
  ro.warranty,
  ro.dataHandling,
];

function checkNoticeFileText(label, text) {
  if (/[^\x00-\x7e]/.test(text)) fail(`${label}: non-ASCII character detected`);
  if (text.includes('\r')) fail(`${label}: CRLF detected`);
  for (const phrase of requiredReadonlyPhrases) {
    if (!text.includes(phrase)) {
      fail(`${label}: missing required profiles.readonly phrase: ${JSON.stringify(phrase)}`);
    }
  }
  const lower = text.toLowerCase();
  for (const bad of forbiddenPhrases) {
    if (lower.includes(bad.toLowerCase())) {
      fail(`${label}: forbidden labOnly/retired phrase detected: ${JSON.stringify(bad)}`);
    }
  }
}

function checkNoForbiddenPhrases(label, text) {
  const lower = text.toLowerCase();
  for (const bad of forbiddenPhrases) {
    if (lower.includes(bad.toLowerCase())) {
      fail(`${label}: forbidden labOnly/retired phrase detected: ${JSON.stringify(bad)}`);
    }
  }
}

// Verify root NOTICE.md, DISCLAIMER.txt, README.md, llms.txt, and static HTML surfaces
for (const rel of ['NOTICE.md', 'DISCLAIMER.txt']) {
  const p = join(root, rel);
  if (!existsSync(p)) fail(`missing repo root ${rel}`);
  checkNoticeFileText(rel, readFileSync(p, 'utf8'));
}
for (const rel of ['README.md', 'llms.txt', 'site/index.html', 'site/portal/index.html', 'site/status/index.html', 'site/interrogate/index.html']) {
  const p = join(root, rel);
  if (!existsSync(p)) fail(`missing ${rel}`);
  const txt = readFileSync(p, 'utf8');
  checkNoForbiddenPhrases(rel, txt);
  if (!txt.includes(ro.summaryLong) && !txt.includes(ro.oneLine)) {
    fail(`${rel}: missing profiles.readonly summary/oneLine`);
  }
}

if (args.stageDir) {
  for (const rel of ['NOTICE.md', 'DISCLAIMER.txt']) {
    const p = join(args.stageDir, rel);
    if (!existsSync(p)) fail(`stage-dir missing ${rel}`);
    checkNoticeFileText(`stage/${rel}`, readFileSync(p, 'utf8'));
  }
  for (const rel of ['README.md', 'site/portal/index.html', 'site/interrogate/index.html']) {
    const p = join(args.stageDir, rel);
    if (!existsSync(p)) fail(`stage-dir missing ${rel}`);
    checkNoForbiddenPhrases(`stage/${rel}`, readFileSync(p, 'utf8'));
  }
}

if (args.zipPath) {
  if (!existsSync(args.zipPath)) fail(`zip not found: ${args.zipPath}`);
  const entries = readZipEntries(readFileSync(args.zipPath));
  for (const req of ['NOTICE.md', 'DISCLAIMER.txt', 'SHA256SUMS.txt', 'LICENSE', 'VERSION']) {
    if (!entries.has(req)) fail(`zip missing root file ${req}`);
  }
  for (const name of entries.keys()) {
    if (name.startsWith('tests/') || name.startsWith('.git/') || name.startsWith('.github/')) {
      fail(`zip contains disallowed path: ${name}`);
    }
  }
  checkNoticeFileText('zip:NOTICE.md', entries.get('NOTICE.md').toString('utf8'));
  checkNoticeFileText('zip:DISCLAIMER.txt', entries.get('DISCLAIMER.txt').toString('utf8'));
  const sums = entries.get('SHA256SUMS.txt').toString('utf8');
  if (!/^[\da-f]{64}  NOTICE\.md$/m.test(sums) || !/^[\da-f]{64}  DISCLAIMER\.txt$/m.test(sums)) {
    fail('zip SHA256SUMS.txt missing NOTICE.md or DISCLAIMER.txt');
  }
  for (const rel of ['README.md', 'site/portal/index.html', 'site/interrogate/index.html']) {
    if (!entries.has(rel)) fail(`zip missing ${rel}`);
    checkNoForbiddenPhrases(`zip:${rel}`, entries.get(rel).toString('utf8'));
  }
  console.log(`RESULT PASS verified profiles.readonly disclaimer across repo and zip (${entries.size} entries)`);
} else {
  console.log('RESULT PASS verified profiles.readonly disclaimer across repo');
}
