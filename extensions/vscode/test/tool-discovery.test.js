'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { linkUserCli } = require('../src/install');
const { detectHosts, inspectTools, configureUserHooks, HookSetupDeclined } = require('../src/setup');
const { createRouterSettings } = require('../src/settings');

const extensionPath = path.resolve(__dirname, '..');
const binary = process.env.DISTILL_TEST_BINARY || path.resolve(extensionPath, '../../target/debug/distill');

test('linkUserCli links managed CLI into ~/.local/bin without overwriting custom binaries', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'distill-cli-link-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const home = path.join(root, 'home');
  const storagePath = path.join(root, 'storage');
  const v1 = path.join(storagePath, 'cli', 'a'.repeat(64));
  const v2 = path.join(storagePath, 'cli', 'b'.repeat(64));
  fs.mkdirSync(home);
  fs.mkdirSync(v1, { recursive: true });
  fs.mkdirSync(v2, { recursive: true });
  const bin1 = path.join(v1, 'distill');
  const bin2 = path.join(v2, 'distill');
  fs.writeFileSync(bin1, '#!/bin/sh\n');
  fs.writeFileSync(bin2, '#!/bin/sh\n');
  fs.chmodSync(bin1, 0o700);
  fs.chmodSync(bin2, 0o700);

  const linked1 = linkUserCli({ binary: bin1, storagePath, home });
  assert.equal(linked1, path.join(home, '.local', 'bin', 'distill'));
  assert.equal(fs.realpathSync(linked1), fs.realpathSync(bin1));

  // Upgrading to a new managed version updates the managed symlink.
  const linked2 = linkUserCli({ binary: bin2, storagePath, home });
  assert.equal(linked2, linked1);
  assert.equal(fs.realpathSync(linked2), fs.realpathSync(bin2));

  // A user-owned regular binary is never overwritten.
  fs.unlinkSync(linked2);
  fs.writeFileSync(linked2, '#!/bin/sh\necho custom\n');
  assert.equal(linkUserCli({ binary: bin1, storagePath, home }), null);
  assert.equal(fs.lstatSync(linked2).isSymbolicLink(), false);
});

test('detectHosts and inspectTools discover Codex, Claude Code, and Antigravity CLI and configure hooks with approval', { skip: !fs.existsSync(binary) }, async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'distill-discover-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const home = path.join(root, 'home');
  const workspace = path.join(root, 'workspace');
  fs.mkdirSync(path.join(home, '.gemini', 'config'), { recursive: true });
  fs.mkdirSync(path.join(home, '.claude'), { recursive: true });
  fs.mkdirSync(workspace);
  const env = { ...process.env, HOME: home, CODEX_HOME: path.join(home, '.codex'), PATH: '/usr/bin:/bin', DISTILL_TRACE_DIR: path.join(root, 'trace') };

  assert.deepEqual(detectHosts(home, env), ['codex', 'claude', 'antigravity']);

  const before = await inspectTools({ binary, extensionPath, roots: [workspace], home, env });
  const agyBefore = before.find(tool => tool.host === 'antigravity');
  const claudeBefore = before.find(tool => tool.host === 'claude');
  assert.equal(agyBefore.installed, true);
  assert.equal(agyBefore.connected, false);
  assert.equal(claudeBefore.installed, true);
  assert.equal(claudeBefore.connected, false);

  let approvedNames = [];
  const connected = await configureUserHooks({
    binary, extensionPath, roots: [workspace], home, env, hosts: ['antigravity'],
    approve: async services => { approvedNames = services.map(s => s.name); return true; },
  });
  assert.deepEqual(approvedNames, ['Distill for Antigravity CLI']);
  assert.equal(connected[0].changed, true);

  const after = await inspectTools({ binary, extensionPath, roots: [workspace], home, env });
  const agyAfter = after.find(tool => tool.host === 'antigravity');
  assert.equal(agyAfter.installed, true);
  assert.equal(agyAfter.connected, true);
  assert.equal(agyAfter.needsUpdate, false);
});

test('opening LLM settings automatically scans installed tools and requests approval for unconnected ones', async () => {
  let receive;
  const messages = [];
  const connectCalls = [];
  let agyConnected = false;
  const disposable = () => ({ dispose() {} });
  const uri = fsPath => ({ scheme: 'file', fsPath });
  const vscode = {
    ViewColumn: { Active: 1 },
    Uri: { joinPath: (base, ...parts) => uri(path.join(base.fsPath, ...parts)) },
    window: {
      createWebviewPanel: () => ({
        reveal() {}, dispose() {}, onDidDispose: disposable,
        webview: {
          cspSource: 'test', asWebviewUri: value => value.fsPath,
          onDidReceiveMessage: handler => { receive = handler; return disposable(); },
          postMessage: async message => { messages.push(message); return true; },
          set html(_value) {},
        },
      }),
    },
    commands: { executeCommand: async () => {} },
  };
  const settings = createRouterSettings(vscode, { extensionUri: uri(extensionPath), subscriptions: [] }, {
    configuration: () => ({ inspect: () => ({}) }),
    credentials: { has: async () => false },
    apply: async () => {},
    forget: async () => {},
    inspectTools: async () => ({
      cliInstalled: true,
      tools: [
        { host: 'codex', name: 'Codex', installed: true, connected: true, path: '/home/.codex/hooks.json' },
        { host: 'antigravity', name: 'Antigravity CLI', installed: true, connected: agyConnected, path: '/home/.gemini/config/hooks.json' },
      ],
    }),
    connectTools: async hosts => {
      connectCalls.push(hosts);
      agyConnected = true;
      return { changed: hosts.length };
    },
  });
  settings.open();
  await receive({ type: 'ready' });
  assert.deepEqual(connectCalls, [['antigravity']]);
  const last = messages.at(-1);
  assert.equal(last.type, 'settings-state');
  assert.equal(last.tools.find(t => t.host === 'antigravity').connected, true);
  assert.match(last.toolsMessage, /Hooks connected/);

  // Re-sending ready in the same session does not re-prompt automatically.
  await receive({ type: 'ready' });
  assert.equal(connectCalls.length, 1);

  // Declining an explicit connect-tools request reports a calm message.
  const settingsDeclined = createRouterSettings(vscode, { extensionUri: uri(extensionPath), subscriptions: [] }, {
    configuration: () => ({ inspect: () => ({}) }),
    credentials: { has: async () => false },
    apply: async () => {},
    forget: async () => {},
    inspectTools: async () => ({
      cliInstalled: true,
      tools: [{ host: 'claude', name: 'Claude Code', installed: true, connected: false, path: '/home/.claude/settings.json' }],
    }),
    connectTools: async () => { throw new HookSetupDeclined(); },
  });
  settingsDeclined.open();
  await receive({ type: 'ready' });
  assert.match(messages.at(-1).toolsMessage, /Hook setup skipped/);
});
