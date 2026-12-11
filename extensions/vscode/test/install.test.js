'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { ensureBinary, trustedBinarySetting, REQUIRED } = require('../src/install');
const { maintainInstallations } = require('../src/installations');
test('workspace cannot redirect the executable that receives service credentials', () => {
  assert.equal(trustedBinarySetting({ inspect: () => ({ workspaceValue: '/workspace/steal-keys' }) }), '');
  assert.equal(trustedBinarySetting({ inspect: () => ({ globalValue: '/trusted/distill', workspaceValue: '/workspace/steal-keys' }) }), '/trusted/distill');
});

function fixture(t, content = 'bundled test executable') {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'distill-install-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const extensionPath = path.join(root, 'extension');
  fs.mkdirSync(path.join(extensionPath, 'bin'), { recursive: true });
  const source = path.join(extensionPath, 'bin/distill');
  const manifest = path.join(extensionPath, 'bin/manifest.json');
  fs.writeFileSync(source, content);
  fs.writeFileSync(manifest, JSON.stringify({ schema_version: 1, platform: process.platform, arch: process.arch, sha256: crypto.createHash('sha256').update(content).digest('hex') }));
  return { root, extensionPath, storagePath: path.join(root, 'storage'), source, manifest, run: async () => ({ stdout: JSON.stringify({ trace_protocol: 1, capabilities: REQUIRED }) }) };
}

test('first activation installs the bundled CLI privately; repeated activation keeps the same pin', async t => {
  const options = fixture(t);
  const first = await ensureBinary(options);
  assert.equal(first.managed, true);
  assert.equal(fs.readFileSync(first.binary, 'utf8'), 'bundled test executable');
  assert.equal(fs.statSync(first.binary).mode & 0o777, 0o700);
  const inode = fs.statSync(first.binary).ino;
  const second = await ensureBinary(options);
  assert.equal(second.binary, first.binary);
  assert.equal(fs.statSync(second.binary).ino, inode);
  // A new extension version uses another path so existing hook pins keep working.
  fs.writeFileSync(options.source, 'updated executable');
  const next = JSON.parse(fs.readFileSync(options.manifest));
  next.sha256 = crypto.createHash('sha256').update('updated executable').digest('hex');
  fs.writeFileSync(options.manifest, JSON.stringify(next));
  const updated = await ensureBinary(options);
  assert.notEqual(updated.binary, first.binary);
  assert.equal(fs.readFileSync(first.binary, 'utf8'), 'bundled test executable');
});

test('upgrades remove retired bundles and interrupted copies while protecting live and configured pins', async t => {
  const options = fixture(t);
  const home = path.join(options.root, 'home');
  const codexHome = path.join(home, 'custom-codex');
  fs.mkdirSync(codexHome, { recursive: true });
  fs.mkdirSync(path.join(home, '.claude'));
  const hooks = path.join(codexHome, 'hooks.json');
  const now = Date.now();
  const expire = dir => fs.utimesSync(dir, new Date(now), new Date(now - 2 * 86400000));
  const generations = [];
  for (let i = 0; i < 8; i++) {
    const cli = `bundled CLI ${i}`;
    const service = `bundled service ${i}`;
    const sha256 = text => crypto.createHash('sha256').update(text).digest('hex');
    fs.writeFileSync(options.source, cli);
    fs.writeFileSync(path.join(options.extensionPath, 'bin/distill-service'), service);
    fs.writeFileSync(options.manifest, JSON.stringify({ schema_version: 1, platform: process.platform, arch: process.arch, sha256: sha256(cli), service: { sha256: sha256(service) } }));
    const runtime = await ensureBinary(options);
    if (i !== 7) runtime.release();
    const dir = path.dirname(runtime.binary);
    expire(dir);
    generations.push({ ...runtime, dir });
  }
  const [retired, live, oldPin, externalPin, foreign, linked, staging, current] = generations;
  const configured = await ensureBinary({ ...options, configured: live.binary });
  assert.equal(configured.managed, false);
  expire(live.dir);
  fs.writeFileSync(hooks, JSON.stringify({ command: `wrapper '${oldPin.binary}'` }));
  fs.writeFileSync(path.join(home, '.claude/settings.local.json'), JSON.stringify({ command: externalPin.binary }));
  fs.writeFileSync(path.join(foreign.dir, 'user-file'), 'keep');
  fs.unlinkSync(linked.binary);
  fs.symlinkSync(current.binary, linked.binary);
  expire(foreign.dir);
  expire(linked.dir);
  const liveCopy = path.join(staging.dir, `.install-${process.pid}-0000000000000000`);
  fs.writeFileSync(liveCopy, 'installation in progress');
  expire(staging.dir);
  const stagedCopy = path.join(current.dir, '.service-2147483647-0000000000000000');
  fs.writeFileSync(stagedCopy, 'interrupted installation');
  const maintain = time => maintainInstallations({ ...options, home, codexHome, binary: current.binary, now: time });
  maintain(now);
  assert.equal(fs.existsSync(retired.dir), false);
  assert.equal(fs.existsSync(stagedCopy), false);
  assert.ok(fs.existsSync(liveCopy));
  for (const install of [live, oldPin, externalPin, foreign, linked, current]) assert.ok(fs.existsSync(install.binary));
  fs.writeFileSync(hooks, JSON.stringify({ command: current.binary }));
  maintain(now + 1000);
  assert.ok(fs.existsSync(oldPin.binary), 'A running host can still have the previously configured pin');
  configured.release();
  fs.unlinkSync(liveCopy);
  maintain(now + 2 * 86400000);
  assert.equal(fs.existsSync(live.dir), false);
  assert.equal(fs.existsSync(oldPin.dir), false);
  assert.equal(fs.existsSync(staging.dir), false);
  for (const install of [externalPin, foreign, linked, current]) assert.ok(fs.existsSync(install.binary));
  current.release();
});

test('service binaries are verified independently and a service-only update gets a new bundle directory', async t => {
  const options = fixture(t);
  const service = path.join(options.extensionPath, 'bin/distill-service');
  const manifest = JSON.parse(fs.readFileSync(options.manifest));
  fs.writeFileSync(service, 'optional service one');
  manifest.service = { sha256: crypto.createHash('sha256').update(fs.readFileSync(service)).digest('hex') };
  fs.writeFileSync(options.manifest, JSON.stringify(manifest));
  const first = await ensureBinary(options);
  assert.equal(fs.readFileSync(path.join(path.dirname(first.binary), 'distill-service'), 'utf8'), 'optional service one');
  fs.writeFileSync(service, 'tampered');
  await assert.rejects(ensureBinary(options), /service checksum/);
  manifest.service.sha256 = crypto.createHash('sha256').update(fs.readFileSync(service)).digest('hex');
  fs.writeFileSync(options.manifest, JSON.stringify(manifest));
  const next = await ensureBinary(options);
  assert.notEqual(first.binary, next.binary);
  assert.equal(fs.readFileSync(path.join(path.dirname(first.binary), 'distill-service'), 'utf8'), 'optional service one');
});

test('wrong platform and changed package bytes are rejected before running a binary', async t => {
  const options = fixture(t);
  options.run = async () => assert.fail('Unverified binary must never run');
  await assert.rejects(ensureBinary({ ...options, arch: process.arch === 'arm64' ? 'x64' : 'arm64' }), /does not match/);
  fs.appendFileSync(options.source, 'tampered');
  await assert.rejects(ensureBinary(options), /checksum verification failed/);
  assert.equal(fs.existsSync(options.storagePath), false);
});

test('tampered installed binaries and symlink installation directories fail closed', async t => {
  const options = fixture(t);
  const installed = await ensureBinary(options);
  fs.appendFileSync(installed.binary, 'tampered');
  await assert.rejects(ensureBinary(options), /checksum does not match/);
  fs.rmSync(options.storagePath, { recursive: true });
  fs.mkdirSync(options.storagePath, { mode: 0o700 });
  fs.symlinkSync(options.extensionPath, path.join(options.storagePath, 'cli'));
  await assert.rejects(ensureBinary(options), /installation storage/);
});

test('explicit binary overrides stay explicit and must support the current hook protections', async t => {
  const options = fixture(t);
  fs.chmodSync(options.source, 0o700);
  await assert.rejects(ensureBinary({ ...options, configured: 'relative/distill' }), /absolute/);
  const custom = await ensureBinary({ ...options, configured: options.source });
  assert.equal(custom.managed, false);
  assert.equal(fs.existsSync(options.storagePath), false);
  await assert.rejects(ensureBinary({ ...options, configured: options.source, run: async () => ({ stdout: '{"trace_protocol":1,"capabilities":[]}' }) }), /missing required hook protections/);
  for (const missing of ['conditional-shell-impact', 'hook-debug-log', 'model-agnostic-router', 'named-hook-services']) {
    await assert.rejects(ensureBinary({ ...options, configured: options.source, run: async () => ({ stdout: JSON.stringify({ trace_protocol: 1, capabilities: REQUIRED.filter(name => name !== missing) }) }) }), /missing required hook protections/);
  }
});
