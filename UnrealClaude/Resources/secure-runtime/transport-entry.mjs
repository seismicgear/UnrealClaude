import { spawn } from 'node:child_process';
import { realpathSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { ConfinementChannels, Frame } from './confinement-channel.mjs';
import { serveConnect, configuredProxy } from './connect-relay.mjs';
import { validateBridgeSession } from './bridge-session.mjs';

const MAX_BOOTSTRAP = 65536;
function requireKeys(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).sort().join(',') !== keys.sort().join(','))
    throw new Error('Invalid private launch bootstrap.');
}
function samePath(a, b) {
  const left = realpathSync(a), right = realpathSync(b);
  return process.platform === 'win32' ? left.toLowerCase() === right.toLowerCase() : left === right;
}
async function readLaunchFrame() {
  return new Promise((resolve, reject) => {
    let buffer = Buffer.alloc(0);
    const timer = setTimeout(fail, 15000);
    function cleanup() { clearTimeout(timer); process.stdin.removeListener('data', data); process.stdin.removeListener('end', fail); process.stdin.removeListener('error', fail); }
    function fail() { cleanup(); buffer.fill(0); reject(new Error('The editor launch bootstrap was refused.')); }
    function data(chunk) {
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length > MAX_BOOTSTRAP) { fail(); return; }
      const newline = buffer.indexOf(10);
      if (newline === -1) return;
      if (newline !== buffer.length - 1) { fail(); return; }
      process.stdin.pause(); cleanup();
      try { resolve(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(buffer.subarray(0, newline)))); }
      catch { reject(new Error('The editor launch bootstrap was refused.')); }
      finally { buffer.fill(0); }
    }
    process.stdin.on('data', data); process.stdin.once('end', fail); process.stdin.once('error', fail);
    process.stdin.resume();
  });
}
function childEnvironment(source) {
  const env = { ...source };
  for (const name of Object.keys(env)) {
    if (/^(NODE_OPTIONS|NODE_PATH|BUN_OPTIONS|LD_PRELOAD|LD_LIBRARY_PATH|LD_AUDIT|DYLD_.*|OPENSSL_CONF|OPENSSL_MODULES|SSLKEYLOGFILE|BUN_TLS_VERBOSE_DEBUG|UNREALCLAUDE_BRIDGE_SESSION_FD)$/i.test(name))
      delete env[name];
  }
  // These are actual supported Claude Code controls. Updates must go back
  // through the independently trusted release installer before execution.
  env.DISABLE_AUTOUPDATER = '1'; env.DISABLE_UPDATES = '1';
  env.NODE_TLS_REJECT_UNAUTHORIZED = '1';
  // The real CLI waits for its MCP initialization before consuming the prompt.
  env.MCP_CONNECTION_NONBLOCKING = '0';
  delete env.DEBUG;
  return env;
}
function waitSpawn(child) {
  return new Promise((resolve, reject) => { child.once('spawn', resolve); child.once('error', reject); });
}
function write(stream, bytes) {
  return new Promise((resolve, reject) => stream.write(bytes, error => error ? reject(error) : resolve()));
}
function bridgeReady(stream, sessionId) {
  return new Promise((resolve, reject) => {
    let bytes = Buffer.alloc(0);
    const timer = setTimeout(fail, 15000);
    function cleanup() { clearTimeout(timer); stream.removeListener('data', data); stream.removeListener('error', fail); stream.removeListener('end', end); }
    function fail() { cleanup(); reject(new Error('The owned bridge did not initialize.')); }
    function data(part) { bytes = Buffer.concat([bytes, part]); if (bytes.length > 1024) fail(); }
    function end() {
      cleanup();
      try {
        const value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
        requireKeys(value, ['schema', 'sessionId']);
        if (value.schema !== 'ki.unrealclaude.bridge-ready.v1' || value.sessionId !== sessionId) throw new Error();
        resolve();
      } catch { reject(new Error('The owned bridge did not initialize.')); }
    }
    stream.on('data', data); stream.once('end', end); stream.once('error', fail);
  });
}

export async function runAdmittedUnrealClaude({ configuration, admission, paths, recheck, checkExecutable }) {
  if (typeof recheck !== 'function' || typeof checkExecutable !== 'function') throw new Error('Independent release custody is required.');
  if (!['linux', 'win32', 'darwin'].includes(process.platform)) throw new Error('This platform has no admitted native confinement implementation.');
  for (const role of ['runtime', 'cliEntry', 'bridgeEntry', 'bridgeLauncher', 'bridgeRelay', 'transportEntry', 'confinementEntry', 'pluginDirectory'])
    if (typeof paths?.[role] !== 'string' || !isAbsolute(paths[role])) throw new Error('The installed release is incomplete.');
  if (!samePath(process.execPath, paths.runtime)) throw new Error('The active Node executable does not match the admitted runtime.');
  const frame = await readLaunchFrame();
  requireKeys(frame, ['schema', 'projectDirectory', 'pluginDirectory', 'bridge', 'cli']);
  requireKeys(frame.cli, ['allowedTools', 'skipPermissions']);
  if (frame.schema !== 'ki.unrealclaude.launch.v1' || !isAbsolute(frame.projectDirectory) ||
      !isAbsolute(frame.pluginDirectory) || !samePath(frame.pluginDirectory, paths.pluginDirectory) ||
      !Array.isArray(frame.cli.allowedTools) || frame.cli.allowedTools.length > 256 ||
      frame.cli.allowedTools.some(value => typeof value !== 'string' || value.length < 1 || value.length > 512 || /[\r\n\0]/.test(value)) ||
      typeof frame.cli.skipPermissions !== 'boolean')
    throw new Error('The editor launch bootstrap does not match this release.');
  const session = validateBridgeSession(frame.bridge);
  const projectDirectory = realpathSync(frame.projectDirectory);
  const policy = admission?.manifest?.transport;
  if (!policy || policy.schema !== 'ki.unrealclaude.native-transport.v1' || policy.defaultGroup !== 'X25519MLKEM768' ||
      !Array.isArray(policy.highValueOrigins) || policy.highValueOrigins.length > 128 ||
      !['X25519MLKEM768', 'SecP384r1MLKEM1024'].includes(policy.upstreamProxyGroup))
    throw new Error('The admitted release has no native transport policy.');
  const environment = childEnvironment(process.env);
  const proxy = configuredProxy(environment);
  for (const name of ['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'NO_PROXY', 'no_proxy', 'ALL_PROXY', 'all_proxy'])
    delete environment[name];
  const bridgeEnvironment = {};
  for (const name of ['PATH', 'SystemRoot', 'WINDIR', 'TEMP', 'TMP', 'LANG', 'LC_ALL', 'HOME', 'USERPROFILE', 'APPDATA',
    'LOCALAPPDATA', 'INJECT_CONTEXT', 'MCP_REQUEST_TIMEOUT_MS', 'MCP_ASYNC_ENABLED', 'MCP_ASYNC_TIMEOUT_MS',
    'MCP_POLL_INTERVAL_MS', 'MCP_TOOL_CACHE_TTL_MS'])
    if (environment[name] !== undefined) bridgeEnvironment[name] = environment[name];
  await recheck();
  for (const role of ['runtime', 'cliEntry', 'bridgeEntry', 'bridgeLauncher', 'bridgeRelay', 'confinementEntry'])
    await checkExecutable(paths[role]);
  const cliDescriptor = await checkExecutable(paths.cliEntry);
  const runtimeDescriptor = await checkExecutable(paths.runtime);
  const relayDescriptor = await checkExecutable(paths.bridgeRelay);
  if ([cliDescriptor, runtimeDescriptor, relayDescriptor].some(value => !value || !/^[a-f0-9]{64}$/.test(value.sha256)))
    throw new Error('An admitted native launch descriptor is unavailable.');
  const mcp = { mcpServers: { unrealclaude: { type: 'stdio', command: paths.confinementEntry,
    args: ['--bridge-relay', '--runtime', paths.runtime, '--runtime-sha256', runtimeDescriptor.sha256,
      '--entry', paths.bridgeRelay, '--entry-sha256', relayDescriptor.sha256] } } };
  const argv = ['-p', '--verbose', '--output-format', 'stream-json', '--input-format', 'stream-json', '--mcp-config', JSON.stringify(mcp)];
  if (frame.cli.skipPermissions) argv.push('--dangerously-skip-permissions');
  if (frame.cli.allowedTools.length) argv.push('--allowedTools', frame.cli.allowedTools.join(','));

  const controller = new AbortController();
  let helper, mux, bridge, bridgeStarting, bridgeStarts = 0, stopped = false, normalExit = false, rechecking = false;
  const allBridges = new Set();
  let periodic;
  const stop = () => {
    if (stopped) return; stopped = true;
    clearInterval(periodic); controller.abort();
    mux?.stop();
    process.stdin.unpipe(helper?.stdin);
    helper?.stdin.destroy();
    for (const child of allBridges) child.stop();
    // The native helper owns process-tree termination, filters and namespace
    // lifetime. Killing it before it consumes STOP would break that custody.
    if (helper && helper.exitCode === null) {
      const deadline = setTimeout(() => helper.kill('SIGKILL'), 5000); deadline.unref();
      helper.once('exit', () => clearTimeout(deadline));
    }
  };
  const fatal = () => { if (!normalExit) process.exitCode = 1; stop(); };
  async function current() {
    try { await recheck(); } catch (error) { fatal(); throw error; }
  }
  process.once('SIGTERM', fatal); process.once('SIGINT', fatal);
  process.stdin.once('error', fatal); process.stdout.once('error', fatal);
  process.once('disconnect', fatal);

  async function startBridge() {
    if (stopped || bridge || ++bridgeStarts > 4) throw new Error('The editor bridge lease is unavailable.');
    await current();
    await checkExecutable(paths.runtime); await checkExecutable(paths.bridgeLauncher); await checkExecutable(paths.bridgeEntry);
    controller.signal.throwIfAborted();
    const child = spawn(paths.runtime, [paths.bridgeLauncher, paths.bridgeEntry], {
      cwd: projectDirectory, shell: false, windowsHide: true,
      env: { ...bridgeEnvironment, UNREALCLAUDE_BRIDGE_SESSION_FD: '3' }, stdio: ['pipe', 'pipe', 'pipe', 'pipe', 'pipe', 'pipe'],
    });
    const closed = new Promise(resolve => child.once('close', resolve));
    const lease = { stdin: child.stdin, stdout: child.stdout, closed, claimed: false, stop() {
      child.stdio[5].destroy(); child.stdin.destroy(); child.kill('SIGTERM');
      const deadline = setTimeout(() => child.kill('SIGKILL'), 1000); deadline.unref();
      child.once('exit', () => clearTimeout(deadline));
    } };
    bridge = lease; allBridges.add(lease);
    child.stdin.on('error', () => lease.stop()); child.stdout.on('error', () => lease.stop());
    // The bridge's diagnostics are not an output channel for project data.
    child.stderr.on('data', () => {});
    child.once('error', () => lease.stop());
    closed.finally(() => { if (bridge === lease) bridge = undefined; allBridges.delete(lease); }).catch(() => {});
    const initialized = bridgeReady(child.stdio[4], session.sessionId);
    initialized.catch(() => {});
    await waitSpawn(child);
    const bootstrap = Buffer.from(JSON.stringify(session));
    try { await write(child.stdio[3], bootstrap); child.stdio[3].end(); }
    finally { bootstrap.fill(0); }
    await initialized;
    if (stopped) { lease.stop(); throw new Error('The editor session ended.'); }
    return lease;
  }
  async function openBridge() {
    if (!bridge) {
      if (!bridgeStarting) bridgeStarting = startBridge().finally(() => { bridgeStarting = undefined; });
      await bridgeStarting;
    }
    if (stopped || !bridge || bridge.claimed) throw new Error('The editor bridge lease is unavailable.');
    bridge.claimed = true;
    await current(); controller.signal.throwIfAborted();
    return bridge;
  }

  try {
    await startBridge();
    helper = spawn(paths.confinementEntry, ['--control-fd', '3'], {
      cwd: projectDirectory, shell: false, windowsHide: true, env: environment,
      stdio: ['pipe', 'pipe', 'pipe', 'pipe'],
    });
    helper.stdout.pause();
    helper.stderr.on('data', () => {});
    helper.stdin.on('error', () => { if (!mux?.terminal) fatal(); });
    await waitSpawn(helper);
    mux = new ConfinementChannels(helper.stdio[3]);
    mux.on('failure', fatal); mux.on('helperError', fatal);
    mux.on('connection', channel => {
      void serveConnect(channel, { signal: controller.signal, recheck: current, openBridge, policy, proxy })
        .catch(() => { if (!mux.terminal) fatal(); });
    });
    const ready = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Native confinement startup timed out.')), 30000);
      mux.once('ready', value => { clearTimeout(timer); resolve(value); });
      helper.once('exit', () => { clearTimeout(timer); reject(new Error('Native confinement ended before admission.')); });
      mux.once('failure', () => { clearTimeout(timer); reject(new Error('Native confinement startup failed.')); });
      mux.once('helperError', () => { clearTimeout(timer); reject(new Error('Native confinement startup failed.')); });
    });
    // 'close' follows the real OS exit and draining every stdio pipe. EXIT is a
    // separate once-only receipt; neither an unconfirmed receipt nor fd3 EOF can
    // substitute for actual process completion.
    const exited = new Promise(resolve => helper.once('close', (code, signal) => {
      normalExit = code === 0 && !signal && !stopped && mux.terminal?.code === 0 && mux.terminal?.signal === 0;
      if (!normalExit) process.exitCode = 1;
      stop(); resolve();
    }));
    helper.once('error', fatal);
    await mux.json(Frame.BOOT, { schema: 'ki.unrealclaude.confinement.v1', executable: paths.cliEntry, executableSha256: cliDescriptor.sha256, argv,
      cwd: projectDirectory, env: environment, enforceTransportSettings: true });
    const native = await ready;
    if (native?.schema !== 'ki.unrealclaude.confinement-ready.v1' || native.isolated !== true ||
        !Number.isSafeInteger(native.pid) || native.pid < 1 || !Number.isSafeInteger(native.proxyPort) ||
        native.proxyPort < 1 || native.proxyPort > 65535 || native.platform !== process.platform ||
        native.boundary !== ({ linux: 'linux-network-namespace', win32: 'windows-native-client-wfp', darwin: 'macos-seatbelt-native' }[process.platform]))
      throw new Error('Native confinement did not admit this process.');
    await current(); controller.signal.throwIfAborted();
    await write(process.stdout, Buffer.from(JSON.stringify({ type: 'unrealclaude_ready', sessionId: session.sessionId }) + '\n'));
    helper.stdout.pipe(process.stdout, { end: false }); helper.stdout.resume();
    process.stdin.pipe(helper.stdin); process.stdin.resume();
    periodic = setInterval(async () => {
      if (stopped || rechecking) return;
      rechecking = true;
      try { await current(); } catch { fatal(); } finally { rechecking = false; }
    }, 1000);
    periodic.unref();
    await exited;
  } finally {
    stop();
    process.removeListener('SIGTERM', fatal); process.removeListener('SIGINT', fatal);
    process.stdin.removeListener('error', fatal); process.stdout.removeListener('error', fatal);
    process.removeListener('disconnect', fatal);
  }
}
