import { connect as tcpConnect, isIP } from 'node:net';
import { connect as tlsConnect, createSecureContext, checkServerIdentity } from 'node:tls';
import { constants } from 'node:crypto';
import { Transform } from 'node:stream';
import { HybridHandshakeGate } from './tls-handshake-gate.mjs';

const MAX_HEADER = 16384, MAX_HELD = 131072;
const CONNECTION_ESTABLISHED = Buffer.from('HTTP/1.1 200 Connection Established\r\n\r\n');
const opaqueFailure = () => new Error('The required authenticated hybrid connection was refused.');

function authority(value) {
  if (typeof value !== 'string' || value.length > 300 || !/^(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\]):[1-9][0-9]{0,4}$/.test(value)) throw opaqueFailure();
  const url = new URL('https://' + value);
  const port = Number(value.slice(value.lastIndexOf(':') + 1));
  if (port > 65535 || url.username || url.password || url.pathname !== '/' || url.search || url.hash) throw opaqueFailure();
  return { hostname: url.hostname.replace(/^\[|\]$/g, ''), port, origin: url.origin };
}
async function readConnect(channel) {
  return new Promise((resolve, reject) => {
    let buffer = Buffer.alloc(0);
    const timer = setTimeout(fail, 15000);
    function cleanup() { clearTimeout(timer); channel.removeListener('data', onData); channel.removeListener('error', fail); channel.removeListener('end', fail); }
    function fail() { cleanup(); reject(opaqueFailure()); }
    function onData(chunk) {
      buffer = Buffer.concat([buffer, chunk]);
      const end = buffer.indexOf('\r\n\r\n');
      if (end === -1) { if (buffer.length > MAX_HEADER) fail(); return; }
      if (end > MAX_HEADER || /[^\x09\x0a\x0d\x20-\x7e]/.test(buffer.subarray(0, end).toString('latin1'))) { fail(); return; }
      const lines = buffer.subarray(0, end).toString('ascii').split('\r\n');
      const match = /^CONNECT ([^ ]+) HTTP\/1\.1$/.exec(lines.shift() || '');
      if (!match || lines.length > 64) { fail(); return; }
      const headers = new Map();
      for (const line of lines) {
        const field = /^([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*([^\r\n]*)$/.exec(line);
        if (!field || headers.has(field[1].toLowerCase())) { fail(); return; }
        headers.set(field[1].toLowerCase(), field[2].trim());
      }
      if (headers.get('host')?.toLowerCase() !== match[1].toLowerCase() ||
          ['transfer-encoding', 'upgrade', 'origin', 'referer', 'proxy-authorization'].some(name => headers.has(name)) ||
          (headers.has('content-length') && headers.get('content-length') !== '0')) { fail(); return; }
      channel.pause(); cleanup();
      resolve({ target: match[1], remaining: buffer.subarray(end + 4) });
    }
    channel.on('data', onData); channel.once('error', fail); channel.once('end', fail);
  });
}
function waitWrite(socket, data) {
  return new Promise((resolve, reject) => socket.write(data, error => error ? reject(error) : resolve()));
}
function abortableConnect(create, signal) {
  return new Promise((resolve, reject) => {
    signal.throwIfAborted();
    const socket = create(), timer = setTimeout(fail, 30000);
    function fail() { clearTimeout(timer); signal.removeEventListener('abort', fail); socket.destroy(); reject(opaqueFailure()); }
    signal.addEventListener('abort', fail, { once: true }); socket.once('error', fail);
    socket.once('connect', () => { clearTimeout(timer); signal.removeEventListener('abort', fail); socket.removeListener('error', fail); resolve(socket); });
  });
}
function noProxyMatches(value, target) {
  return String(value || '').split(/[\s,]+/).filter(Boolean).some(raw => {
    if (raw === '*') return true;
    let host = raw.toLowerCase(), port;
    const suffix = /^(.*):([0-9]+)$/.exec(host);
    if (suffix && !host.includes(']') && host.indexOf(':') === host.lastIndexOf(':')) { host = suffix[1]; port = Number(suffix[2]); }
    if (port !== undefined && port !== target.port) return false;
    const requested = target.hostname.toLowerCase();
    if (host.startsWith('*.')) host = host.slice(1);
    return host.startsWith('.') ? requested === host.slice(1) || requested.endsWith(host) : requested === host;
  });
}
export function configuredProxy(environment) {
  const value = environment.https_proxy || environment.HTTPS_PROXY || environment.http_proxy || environment.HTTP_PROXY;
  if (!value) return null;
  const url = new URL(value);
  if (!['http:', 'https:'].includes(url.protocol) || url.hash || url.search || url.pathname !== '/' || !url.hostname)
    throw new Error('The configured upstream proxy is invalid.');
  if (url.protocol === 'http:' && (url.username || url.password))
    throw new Error('An upstream proxy credential requires authenticated hybrid HTTPS.');
  return { url, noProxy: environment.no_proxy || environment.NO_PROXY || '' };
}
async function hybridProxySocket(url, group, signal) {
  const hostname = url.hostname.replace(/^\[|\]$/g, '');
  const context = createSecureContext({ minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: group,
    ciphers: 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256', secureOptions: constants.SSL_OP_NO_TICKET });
  return new Promise((resolve, reject) => {
    signal.throwIfAborted();
    const socket = tlsConnect({ host: hostname, port: Number(url.port || 443), servername: isIP(hostname) ? undefined : hostname,
      secureContext: context, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: group, rejectUnauthorized: true,
      checkServerIdentity: (_name, certificate) => checkServerIdentity(hostname, certificate), ALPNProtocols: ['http/1.1'] });
    const timer = setTimeout(fail, 30000);
    function fail() { clearTimeout(timer); signal.removeEventListener('abort', fail); socket.destroy(); reject(opaqueFailure()); }
    signal.addEventListener('abort', fail, { once: true }); socket.once('error', fail);
    socket.once('secureConnect', () => {
      if (!socket.authorized || socket.getProtocol() !== 'TLSv1.3' || socket.isSessionReused() ||
          socket.getEphemeralKeyInfo()?.name !== group || (socket.alpnProtocol && socket.alpnProtocol !== 'http/1.1')) { fail(); return; }
      clearTimeout(timer); signal.removeEventListener('abort', fail); socket.removeListener('error', fail); resolve(socket);
    });
  });
}
async function dial(target, proxy, group, signal) {
  if (!proxy || noProxyMatches(proxy.noProxy, target))
    return abortableConnect(() => tcpConnect({ host: target.hostname, port: target.port }), signal);
  // An unauthenticated HTTP CONNECT proxy carries only the destination and the
  // native client's end-to-end hybrid TLS records. Proxy credentials require a
  // separate authenticated hybrid TLS connection before the CONNECT request.
  const socket = proxy.url.protocol === 'https:'
    ? await hybridProxySocket(proxy.url, group, signal)
    : await abortableConnect(() => tcpConnect({ host: proxy.url.hostname.replace(/^\[|\]$/g, ''), port: Number(proxy.url.port || 80) }), signal);
  try {
    const host = (isIP(target.hostname) === 6 ? '[' + target.hostname + ']' : target.hostname) + ':' + target.port;
    const auth = proxy.url.username || proxy.url.password
      ? 'Proxy-Authorization: Basic ' + Buffer.from(decodeURIComponent(proxy.url.username) + ':' + decodeURIComponent(proxy.url.password)).toString('base64') + '\r\n' : '';
    const response = new Promise((resolve, reject) => {
      let header = Buffer.alloc(0);
      const timer = setTimeout(fail, 30000);
      function cleanup() { clearTimeout(timer); socket.removeListener('data', receive); socket.removeListener('error', fail); signal.removeEventListener('abort', fail); }
      function fail() { cleanup(); socket.destroy(); reject(opaqueFailure()); }
      function receive(chunk) {
        header = Buffer.concat([header, chunk]); const end = header.indexOf('\r\n\r\n');
        if (end === -1) { if (header.length > MAX_HEADER) fail(); return; }
        if (end > MAX_HEADER || !/^HTTP\/1\.[01] 200(?: |\r\n)/.test(header.toString('ascii', 0, end + 2)) || header.length !== end + 4) { fail(); return; }
        socket.pause(); cleanup(); resolve();
      }
      signal.addEventListener('abort', fail, { once: true }); socket.once('error', fail); socket.on('data', receive);
    });
    await Promise.all([waitWrite(socket, Buffer.from('CONNECT ' + host + ' HTTP/1.1\r\nHost: ' + host + '\r\n' + auth + '\r\n')), response]);
    return socket;
  } catch { socket.destroy(); throw opaqueFailure(); }
}

export async function serveConnect(channel, options) {
  const { signal, recheck, openBridge, policy, proxy } = options;
  let remote, ended = false;
  const controller = new AbortController();
  const abort = () => controller.abort();
  signal.addEventListener('abort', abort, { once: true });
  const terminate = () => {
    if (ended) return; ended = true;
    controller.abort(); remote?.destroy(); channel.destroy(); signal.removeEventListener('abort', abort); clearTimeout(timer);
  };
  const timer = setTimeout(terminate, 30000);
  channel.once('error', terminate); channel.once('close', terminate);
  try {
    const request = await readConnect(channel);
    await recheck(); signal.throwIfAborted();
    if (request.target === 'unrealclaude-bridge.invalid:1') {
      if (request.remaining.length) throw opaqueFailure();
      const bridge = await openBridge();
      clearTimeout(timer);
      await waitWrite(channel, CONNECTION_ESTABLISHED);
      const currentBridge = new Transform({ highWaterMark: 65536, transform(bytes, encoding, callback) {
        recheck().then(() => { signal.throwIfAborted(); callback(null, bytes); }).catch(callback);
      } });
      currentBridge.once('error', terminate);
      channel.pipe(currentBridge).pipe(bridge.stdin); bridge.stdout.pipe(channel);
      channel.once('close', () => bridge.stop());
      bridge.closed.finally(terminate).catch(() => {});
      channel.resume(); return;
    }
    const target = authority(request.target);
    const group = policy.highValueOrigins.includes(target.origin) ? 'SecP384r1MLKEM1024' : policy.defaultGroup;
    const gate = new HybridHandshakeGate(target.hostname, group);
    let held = [], heldLength = 0, opening = false, clientBusy = false;
    async function ensureRemote() {
      if (opening || remote || !gate.client) return;
      opening = true;
      try {
        await recheck(); controller.signal.throwIfAborted();
        remote = await dial(target, proxy, policy.upstreamProxyGroup, controller.signal);
        if (ended) { remote.destroy(); return; }
        remote.on('error', terminate); remote.once('close', terminate);
        remote.on('end', () => channel.end());
        remote.on('data', bytes => {
          try {
            for (const part of gate.serverBytes(bytes)) if (!channel.write(part)) remote.pause();
            if (gate.admitted) clearTimeout(timer);
          } catch { terminate(); }
        });
        channel.on('drain', () => remote?.resume());
        remote.on('drain', () => { if (!clientBusy && !ended) channel.resume(); });
        for (const part of held) if (!remote.write(part)) channel.pause();
        held = []; heldLength = 0; remote.resume();
      } catch { terminate(); }
    }
    async function client(bytes) {
      channel.pause(); clientBusy = true;
      try {
        await recheck(); controller.signal.throwIfAborted();
        const parts = gate.clientBytes(bytes);
        for (const part of parts) {
          if (remote) { if (!remote.write(part)) channel.pause(); }
          else { held.push(part); heldLength += part.length; if (heldLength > MAX_HELD) throw opaqueFailure(); }
        }
        void ensureRemote();
      } catch { terminate(); }
      finally { clientBusy = false; if (!remote?.writableNeedDrain && !ended) channel.resume(); }
    }
    channel.on('data', client);
    channel.once('end', () => remote?.end());
    await waitWrite(channel, CONNECTION_ESTABLISHED);
    if (request.remaining.length) await client(request.remaining);
    else channel.resume();
  } catch { terminate(); }
}
