'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');

const GRACE_MS = 24 * 60 * 60 * 1000;
const MAX_HOOK_CONFIG = 1024 * 1024;
const VERSION = /^[a-f0-9]{64}$/;
const MARKER = /^\.(use|prune)-(\d+)(?:-[a-f0-9]{16})?$/;
const STAGING = /^\.(?:install|service)-(\d+)-[a-f0-9]{16}$/;
const BINARIES = new Set(['distill', 'distill-service']);

function isAlive(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 1 || pid > 2147483647) return true;
  try { process.kill(pid, 0); return true; }
  catch (error) { return error.code !== 'ESRCH'; }
}

function hasPruner(directory) {
  return fs.readdirSync(directory).some(name => {
    const marker = name.match(MARKER);
    return marker?.[1] === 'prune' && isAlive(Number(marker[2]));
  });
}

function claimBundle(directory) {
  const lease = path.join(directory, `.use-${process.pid}-${crypto.randomBytes(8).toString('hex')}`);
  try { fs.writeFileSync(lease, '', { flag: 'wx', mode: 0o600 }); }
  catch (error) { if (error.code === 'ENOENT') return; throw error; }
  const release = () => fs.rmSync(lease, { force: true });
  // A collector publishes its claim before checking for users. A new user
  // publishes its lease before checking for collectors.
  try { if (!hasPruner(directory)) return release; }
  catch (error) { release(); throw error; }
  release();
}

function hookFiles(home, codexHome, roots) {
  const files = new Set();
  const codex = directory => ['hooks.json', 'config.toml'].forEach(name => files.add(path.join(directory, name)));
  const claude = directory => ['settings.json', 'settings.local.json'].forEach(name => files.add(path.join(directory, name)));
  codex(path.join(home, '.codex'));
  if (codexHome) codex(codexHome);
  claude(path.join(home, '.claude'));
  for (const root of roots) {
    let directory = fs.realpathSync(root);
    for (;;) {
      codex(path.join(directory, '.codex'));
      claude(path.join(directory, '.claude'));
      const parent = path.dirname(directory);
      if (parent === directory || fs.existsSync(path.join(directory, '.git'))) break;
      directory = parent;
    }
  }
  return files;
}

function referencedVersions(files) {
  const versions = new Set();
  const buffer = Buffer.alloc(MAX_HOOK_CONFIG + 1);
  for (const file of files) {
    let fd;
    try { fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK); }
    catch (error) { if (error.code === 'ENOENT') continue; throw error; }
    try {
      if (!fs.fstatSync(fd).isFile()) throw new Error('Cannot inventory Distill hook configuration.');
      let size = 0;
      while (size < buffer.length) {
        const count = fs.readSync(fd, buffer, size, buffer.length - size, null);
        if (!count) break;
        size += count;
      }
      if (size > MAX_HOOK_CONFIG) throw new Error('Distill hook configuration exceeds the inventory size limit.');
      // Match the directory digest anywhere in the configuration to preserve
      // pins even inside custom wrappers and shell-quoted paths.
      for (const version of buffer.toString('utf8', 0, size).match(/[a-f0-9]{64}/g) || []) versions.add(version);
    } finally { fs.closeSync(fd); }
  }
  return versions;
}

function owned(stat) { return stat.uid === process.getuid() && (stat.mode & 0o022) === 0; }

function bundleFiles(directory, ignore) {
  const files = [];
  for (const name of fs.readdirSync(directory)) {
    if (name === ignore) continue;
    const pid = name.match(MARKER)?.[2] ?? name.match(STAGING)?.[1];
    if (pid ? isAlive(Number(pid)) : !BINARIES.has(name)) return;
    const file = path.join(directory, name);
    const stat = fs.lstatSync(file);
    if (!stat.isFile() || !owned(stat)) return;
    files.push(file);
  }
  return files;
}

function removeInterruptedInstalls(directory) {
  for (const name of fs.readdirSync(directory)) {
    const pid = name.match(MARKER)?.[2] ?? name.match(STAGING)?.[1];
    if (!pid || isAlive(Number(pid))) continue;
    const file = path.join(directory, name);
    const stat = fs.lstatSync(file);
    if (stat.isFile() && owned(stat)) fs.unlinkSync(file);
  }
}

function maintainInstallations({ storagePath, binary, roots = [], home = process.env.HOME || os.homedir(), codexHome = process.env.CODEX_HOME, now = Date.now() }) {
  if (!path.isAbsolute(storagePath || '')) return;
  const versions = path.join(storagePath, 'cli');
  let installed;
  let referenced;
  try {
    for (const directory of [storagePath, versions]) {
      const stat = fs.lstatSync(directory);
      if (!stat.isDirectory() || !owned(stat)) return;
    }
    installed = fs.readdirSync(versions).filter(version => VERSION.test(version));
    if (!installed.length) return;
    referenced = referencedVersions(hookFiles(home, codexHome, roots));
  } catch { return; } // An incomplete inventory must not retire pins.

  const current = binary && path.dirname(binary);
  for (const version of installed) {
    const directory = path.join(versions, version);
    try {
      const stat = fs.lstatSync(directory);
      if (!stat.isDirectory() || !owned(stat)) continue;
      if (directory === current || referenced.has(version)) {
        // Older host sessions can still have the old command in memory after
        // setup refreshes its config. Give them a reload window from this point.
        if (directory !== current) fs.utimesSync(directory, stat.atime, new Date(now));
        removeInterruptedInstalls(directory);
        continue;
      }
      if (now - stat.mtimeMs < GRACE_MS || !bundleFiles(directory)) continue;
      const claim = `.prune-${process.pid}`;
      const marker = path.join(directory, claim);
      fs.writeFileSync(marker, '', { flag: 'wx', mode: 0o600 });
      try {
        const files = bundleFiles(directory, claim);
        if (!files) continue;
        for (const file of files) fs.unlinkSync(file);
      } finally { fs.rmSync(marker, { force: true }); }
      fs.rmdirSync(directory);
    } catch { /* A concurrent install or unexpected entry leaves the directory for a later pass. */ }
  }
}

module.exports = { claimBundle, maintainInstallations };
