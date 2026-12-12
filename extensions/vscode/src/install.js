'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const { execFile: execFileCallback, execFileSync } = require('node:child_process');
const execFile = promisify(execFileCallback);
const { resolveBinary } = require('./client');
const { claimBundle } = require('./installations');
const REQUIRED = ['assessments', 'completion', 'memory-only', 'workspace-context', 'hook-source-inspection', 'user-hook-setup', 'critical-hook-block', 'shell-context-coverage', 'node-hook-launcher', 'coding-workflows', 'native-critical-approval', 'foreground-critical-approval', 'conditional-shell-impact', 'hook-debug-log', 'node-module-analysis', 'structured-diagnostics', 'direct-file-hooks', 'optional-service', 'configurable-router', 'versioned-hook-policy', 'native-gemini-claude', 'session-only-router', 'background-model-advice', 'model-agnostic-router', 'pipe-credentials', 'severity-batching', 'named-hook-services', 'decisions-api', 'critical-descriptions'];

function digest(bytes) { return crypto.createHash('sha256').update(bytes).digest('hex'); }
function privateDirectory(directory) {
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  const stat = fs.lstatSync(directory);
  if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== process.getuid() || stat.mode & 0o022) throw new Error('Distill installation storage must be owned by you and not writable by other users.');
}
function validInstalled(binary, expected) {
  const stat = fs.lstatSync(binary);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.uid !== process.getuid() || stat.mode & 0o022) throw new Error('Unsafe Distill installation file.');
  fs.accessSync(binary, fs.constants.X_OK);
  if (digest(fs.readFileSync(binary)) !== expected) throw new Error('Installed Distill checksum does not match the extension package.');
}

function install(source, target, expected) {
  if (!fs.existsSync(target)) {
    const temporary = path.join(path.dirname(target), `.install-${process.pid}-${crypto.randomBytes(8).toString('hex')}`);
    try {
      // Node's reflink flag is unavailable on macOS. The system cp uses
      // clonefile there. Both forms fall back to a regular copy if needed.
      if (process.platform === 'darwin') execFileSync('/bin/cp', ['-cn', source, temporary], { timeout: 10000, stdio: 'pipe' });
      else fs.copyFileSync(source, temporary, fs.constants.COPYFILE_EXCL | fs.constants.COPYFILE_FICLONE);
      fs.chmodSync(temporary, 0o700);
      validInstalled(temporary, expected);
      try {
        fs.linkSync(temporary, target);
        return;
      } catch (error) { if (error.code !== 'EEXIST') throw error; }
    } finally { fs.rmSync(temporary, { force: true }); }
  }
  validInstalled(target, expected);
}

function leaseConfiguredBinary(binary, storagePath) {
  const directory = path.dirname(binary);
  if (path.basename(binary) !== 'distill' || !/^[a-f0-9]{64}$/.test(path.basename(directory)) || !path.isAbsolute(storagePath || '')) return;
  const versions = path.join(storagePath, 'cli');
  if (!fs.existsSync(versions) || fs.realpathSync(versions) !== path.dirname(directory)) return;
  privateDirectory(storagePath);
  privateDirectory(versions);
  privateDirectory(directory);
  const release = claimBundle(directory);
  if (!release) throw new Error('Distill is still cleaning up an older installation. Reconnect to retry.');
  return release;
}

async function ensureBinary({ extensionPath, storagePath, configured = '', platform = process.platform, arch = process.arch, run = execFile }) {
  if (!['darwin', 'linux'].includes(platform) || !['arm64', 'x64'].includes(arch)) throw new Error('Distill supports local macOS and Linux on arm64/x64.');
  let binary;
  let managed = false;
  let sha256;
  let release;
  let files;
  if (configured && configured !== 'distill') {
    binary = resolveBinary(configured);
    release = leaseConfiguredBinary(binary, storagePath);
  } else {
    const manifestPath = path.join(extensionPath, 'bin/manifest.json');
    if (!fs.existsSync(manifestPath)) throw new Error('This extension package has no bundled Distill CLI. Install the platform-specific VSIX, or set Distill: Binary Path for development.');
    if (fs.statSync(manifestPath).size > 16384) throw new Error('Invalid bundled Distill manifest.');
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    if (manifest.schema_version !== 1 || manifest.platform !== platform || manifest.arch !== arch || !/^[0-9a-f]{64}$/.test(manifest.sha256)) throw new Error('This Distill extension package does not match this platform or has an invalid manifest.');
    const source = path.join(extensionPath, 'bin/distill');
    const stat = fs.lstatSync(source);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 128 * 1024 * 1024) throw new Error('Invalid bundled Distill binary.');
    sha256 = digest(fs.readFileSync(source));
    if (sha256 !== manifest.sha256) throw new Error('Bundled Distill checksum verification failed. Reinstall the extension.');
    const service = path.join(extensionPath, 'bin/distill-service');
    if (manifest.service) {
      if (!/^[0-9a-f]{64}$/.test(manifest.service.sha256)) throw new Error('Invalid bundled service manifest.');
      const stat = fs.lstatSync(service);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 128 * 1024 * 1024) throw new Error('Invalid bundled service binary.');
      if (digest(fs.readFileSync(service)) !== manifest.service.sha256) throw new Error('Bundled service checksum verification failed.');
    }
    if (!path.isAbsolute(storagePath || '')) throw new Error('Distill needs local extension storage to install its CLI.');
    privateDirectory(storagePath);
    const versions = path.join(storagePath, 'cli');
    privateDirectory(versions);
    const directory = path.join(versions, manifest.service ? digest(Buffer.from(sha256 + manifest.service.sha256)) : sha256);
    for (let attempt = 0; attempt < 20 && !release; attempt++) {
      try {
        privateDirectory(directory);
        release = claimBundle(directory);
      } catch (error) { if (error.code !== 'ENOENT') throw error; }
      if (!release) await new Promise(resolve => setTimeout(resolve, 25));
    }
    if (!release) throw new Error('Distill is still cleaning up an older installation. Reconnect to retry.');
    binary = path.join(directory, 'distill');
    files = [[source, binary, sha256]];
    if (manifest.service) files.push([service, path.join(directory, 'distill-service'), manifest.service.sha256]);
    managed = true;
  }
  try {
    for (const file of files || []) install(...file);
    const health = JSON.parse((await run(binary, ['doctor', '--json'], { timeout: 15000, maxBuffer: 1024 * 1024 })).stdout);
    if (health.trace_protocol !== 1 || !REQUIRED.every(name => health.capabilities?.includes(name))) throw new Error('This Distill CLI is missing required hook protections. Install the current extension package or update your custom CLI.');
    return { binary, managed, sha256, health, release };
  } catch (error) {
    release?.();
    throw error;
  }
}

function linkUserCli({ binary, storagePath, home = os.homedir() }) {
  if (!path.isAbsolute(binary || '') || !path.isAbsolute(storagePath || '') || !path.isAbsolute(home || '')) return null;
  const managedRoot = path.join(storagePath, 'cli');
  try {
    const resolvedBinary = fs.realpathSync(binary);
    const resolvedRoot = fs.realpathSync(managedRoot);
    if (!resolvedBinary.startsWith(resolvedRoot + path.sep)) return null;
    const binDir = path.join(home, '.local', 'bin');
    fs.mkdirSync(binDir, { recursive: true, mode: 0o755 });
    const dirStat = fs.lstatSync(binDir);
    if (!dirStat.isDirectory() || dirStat.isSymbolicLink() || dirStat.uid !== process.getuid() || (dirStat.mode & 0o022)) return null;
    const linkPath = path.join(binDir, 'distill');
    if (fs.existsSync(linkPath) || (() => { try { fs.lstatSync(linkPath); return true; } catch { return false; } })()) {
      const linkStat = fs.lstatSync(linkPath);
      if (!linkStat.isSymbolicLink()) return null;
      const target = path.resolve(binDir, fs.readlinkSync(linkPath));
      const managedPrefix = path.resolve(managedRoot) + path.sep;
      const resolvedPrefix = resolvedRoot + path.sep;
      if (!target.startsWith(managedPrefix) && !target.startsWith(resolvedPrefix)) return null;
      if (target === resolvedBinary) return linkPath;
      fs.unlinkSync(linkPath);
    }
    fs.symlinkSync(resolvedBinary, linkPath);
    return linkPath;
  } catch {
    return null;
  }
}

function trustedBinarySetting(configuration) { return configuration.inspect('binaryPath')?.globalValue || ''; }

module.exports = { trustedBinarySetting, ensureBinary, linkUserCli, REQUIRED };
