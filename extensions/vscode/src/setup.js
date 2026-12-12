'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { promisify, isDeepStrictEqual } = require('node:util');
const execFile = promisify(require('node:child_process').execFile);

const SUPPORTED_HOSTS = ['codex', 'claude', 'antigravity'];

const serviceName = host => {
  if (host === 'codex') return 'Distill for Codex';
  if (host === 'claude') return 'Distill for Claude Code';
  if (host === 'antigravity') return 'Distill for Antigravity CLI';
  return `Distill for ${host}`;
};

const toolLabel = host => {
  if (host === 'codex') return 'Codex';
  if (host === 'claude') return 'Claude Code';
  if (host === 'antigravity') return 'Antigravity CLI';
  return host;
};

const nextStepMessage = host => {
  if (host === 'codex') return 'In Codex /hooks, review and trust “Distill for Codex”.';
  if (host === 'claude') return 'Restart or resume Claude Code to load “Distill for Claude Code”.';
  if (host === 'antigravity') return 'Restart Antigravity CLI (agy) to load “Distill for Antigravity CLI”.';
  return '';
};

class HookSetupDeclined extends Error {
  constructor() {
    super('Distill is installed. Run Distill: Connect User Hooks when you want to connect it.');
    this.code = 'DISTILL_SETUP_DECLINED';
  }
}

function commandOnPath(name, env = process.env) {
  const pathEnv = env?.PATH || '';
  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, name);
    try {
      const stat = fs.statSync(candidate);
      if (stat.isFile()) {
        fs.accessSync(candidate, fs.constants.X_OK);
        return true;
      }
    } catch {}
  }
  return false;
}

function isToolInstalled(host, home = os.homedir(), env = process.env) {
  if (host === 'codex') {
    const codexHome = env?.CODEX_HOME || path.join(home, '.codex');
    return fs.existsSync(codexHome) || commandOnPath('codex', env);
  }
  if (host === 'claude') {
    return fs.existsSync(path.join(home, '.claude')) || commandOnPath('claude', env);
  }
  if (host === 'antigravity') {
    return fs.existsSync(path.join(home, '.gemini', 'config'))
      || fs.existsSync(path.join(home, '.gemini', 'antigravity-cli'))
      || commandOnPath('agy', env);
  }
  return false;
}

function detectHosts(home = os.homedir(), env = process.env) {
  // Codex is configured before its first chat; also connect existing Claude and Antigravity installs.
  const hosts = ['codex'];
  if (fs.existsSync(path.join(home, '.claude'))) hosts.push('claude');
  if (fs.existsSync(path.join(home, '.gemini', 'config')) || fs.existsSync(path.join(home, '.gemini', 'antigravity-cli'))) {
    hosts.push('antigravity');
  }
  return hosts;
}

async function planHost({ binary, extensionPath, roots = [], debugLog, runtime = process.execPath, env = process.env, home = env.HOME || os.homedir(), host, force = false, run = execFile }) {
  if (!SUPPORTED_HOSTS.includes(host)) throw new Error('Unsupported Distill hook host.');
  const policies = [`hook-policy-v3-${host}.toml`, `hook-policy-v2-${host}.toml`, `hook-policy-${host}.toml`].map(name => path.join(home, '.config/distill', name));
  const stored = policies.find(file => fs.existsSync(file));
  const globalPolicies = [path.join(home, '.config/distill/config.toml'), path.join(home, 'Library/Application Support/distill/config.toml')];
  const args = ['setup', host];
  if (host !== 'antigravity') args.push('--node-runtime', runtime);
  const options = { env, timeout: 10000, maxBuffer: 1024 * 1024 };
  // Activation refreshes hook pins. Retain explicitly enabled diagnostics
  // instead of silently disabling them on the next extension reload.
  let log = debugLog;
  if (log === undefined) {
    const inventory = JSON.parse((await run(binary, ['hook-sources', host], options)).stdout);
    const logs = new Set((inventory.handlers || []).filter(handler => handler.scope === 'user').flatMap(handler => {
      const flags = handler.args || [];
      return flags.flatMap((flag, index) => flag === '--debug-log' ? [flags[index + 1]] : flag.startsWith('--debug-log=') ? [flag.slice('--debug-log='.length)] : []);
    }).filter(value => typeof value === 'string' && path.isAbsolute(value)));
    if (logs.size > 1) throw new Error('Distill user hooks specify different debug logs. Choose one path before reconnecting.');
    log = [...logs][0];
  }
  if (log) args.push('--debug-log', log);
  if (host === 'codex') args.push('--labels');
  if (!stored && !globalPolicies.some(file => fs.existsSync(file))) args.push('--config', path.join(extensionPath, 'config/extension-policy.toml'));
  for (const root of roots) args.push('--workspace-root', fs.realpathSync(root));
  const preview = JSON.parse((await run(binary, [...args, '--check'], options)).stdout);
  let existing;
  if (fs.existsSync(preview.path)) {
    try { existing = JSON.parse(fs.readFileSync(preview.path, 'utf8')); } catch {}
  }
  const launcher = path.join(home, '.config/distill/hook-launcher.js');
  const launcherOk = host === 'antigravity' || fs.existsSync(launcher);
  const upToDate = stored === preview.policy_path && launcherOk && isDeepStrictEqual(existing, preview.configuration);
  return { preview, host, changed: force || !upToDate, upToDate, args, options };
}

async function inspectTools({ binary, extensionPath, roots = [], runtime = process.execPath, env = process.env, home = env.HOME || os.homedir(), hosts = SUPPORTED_HOSTS, run = execFile }) {
  const tools = [];
  for (const host of hosts) {
    if (!SUPPORTED_HOSTS.includes(host)) continue;
    const installed = isToolInstalled(host, home, env);
    let connected = false;
    let needsUpdate = false;
    let hookPath = '';
    let error = '';
    try {
      const plan = await planHost({ binary, extensionPath, roots, runtime, env, home, host, force: false, run });
      connected = plan.upToDate;
      needsUpdate = installed && !plan.upToDate;
      hookPath = plan.preview.path || '';
    } catch (err) {
      error = err?.message || 'Could not inspect hook status.';
      needsUpdate = installed;
    }
    tools.push({
      host,
      name: toolLabel(host),
      serviceName: serviceName(host),
      installed,
      connected,
      needsUpdate,
      path: hookPath,
      nextStep: nextStepMessage(host),
      ...(error ? { error } : {}),
    });
  }
  return tools;
}

async function configureUserHooks({ binary, extensionPath, roots = [], debugLog, runtime = process.execPath, env = process.env, home = env.HOME || os.homedir(), hosts = detectHosts(home, env), isDirty = () => false, force = false, approve = async () => true, run = execFile }) {
  if (debugLog !== undefined && debugLog !== '' && !path.isAbsolute(debugLog)) throw new Error('Hook debug log path must be absolute.');
  const plans = [];
  for (const host of hosts) {
    const plan = await planHost({ binary, extensionPath, roots, debugLog, runtime, env, home, host, force, run });
    if (isDirty(plan.preview.path)) throw new Error('Save or revert the open user hooks file before Distill can update it.');
    plans.push(plan);
  }
  const changes = plans.filter(plan => plan.changed);
  // One service-level decision covers all required lifecycle events and hosts.
  // The agent's own trust review remains independent of this setup permission.
  if (changes.length && !await approve(changes.map(({ preview, host }) => ({ host, name: serviceName(host), path: preview.path })))) throw new HookSetupDeclined();
  if (changes.some(({ preview }) => isDirty(preview.path))) throw new Error('Save or revert the open user hooks file before Distill can update it.');
  const results = [];
  for (const { preview, host, changed, args, options } of plans) {
    if (!changed) { results.push({ ...preview, host, changed: false }); continue; }
    const setup = JSON.parse((await run(binary, args, options)).stdout);
    results.push({ ...setup, host });
  }
  return results;
}

module.exports = {
  SUPPORTED_HOSTS,
  configureUserHooks,
  detectHosts,
  isToolInstalled,
  inspectTools,
  serviceName,
  toolLabel,
  nextStepMessage,
  HookSetupDeclined,
};
