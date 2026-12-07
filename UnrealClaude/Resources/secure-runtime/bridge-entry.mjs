// The upstream ue5-mcp-bridge remains byte-exact at its existing gitlink.
import { request } from 'node:http';
import { connect } from 'node:net';
import { pathToFileURL } from 'node:url';
import { isAbsolute } from 'node:path';
import { writeSync, closeSync, createReadStream } from 'node:fs';
import { readBridgeSession } from './bridge-session.mjs';

const session = await readBridgeSession(process.env.UNREALCLAUDE_BRIDGE_SESSION_FD);
delete process.env.UNREALCLAUDE_BRIDGE_SESSION_FD;
const entry = process.argv[2];
if (!entry || !isAbsolute(entry) || process.argv.length !== 3) throw new Error('An admitted bridge entry is required.');
const base = new URL(session.url);
const outstanding = new Set();
const MAX_REQUEST = 1048576;
const MAX_RESPONSE = 67108864;
let stopped = false;

function stop() {
  stopped = true;
  for (const socket of outstanding) socket.destroy();
  outstanding.clear();
}
process.once('SIGTERM', () => { stop(); process.exitCode = 143; process.stdin.destroy(); });
process.once('SIGINT', () => { stop(); process.exitCode = 130; process.stdin.destroy(); });
process.stdin.once('end', stop);
process.once('disconnect', stop);
// Kept open only by the supervisor. Parent death closes this anonymous pipe
// even when the parent cannot run its ordinary child cleanup.
const custody = createReadStream('', { fd: 5, autoClose: true, highWaterMark: 1 });
custody.once('data', () => { stop(); process.exit(1); });
custody.once('end', () => { stop(); process.exit(0); });
custody.once('error', () => { stop(); process.exit(1); });

// Only this owned child receives the capability. The upstream bridge's global
// fetch calls use one exact native loopback socket; redirects are never followed.
globalThis.fetch = async (input, options = {}) => {
  if (stopped) throw new Error('The editor session ended.');
  if (typeof input !== 'string' && !(input instanceof URL)) throw new Error('Unsupported bridge request.');
  const url = new URL(String(input));
  const method = String(options.method || 'GET').toUpperCase();
  if (url.origin !== base.origin || url.username || url.password || url.hash || url.search ||
      !((method === 'GET' && /^\/mcp\/(tools|status)$/.test(url.pathname)) ||
        (method === 'POST' && /^\/mcp\/tool\/[a-zA-Z0-9_]{1,128}$/.test(url.pathname))))
    throw new Error('The bridge request is outside this editor session.');
  const supplied = new Headers(options.headers);
  for (const name of supplied.keys()) if (name !== 'content-type') throw new Error('Unsupported bridge header.');
  if (options.body !== undefined && typeof options.body !== 'string') throw new Error('Unsupported bridge body.');
  const body = Buffer.from(options.body || '', 'utf8');
  if (body.length > MAX_REQUEST || (method === 'GET' && body.length !== 0)) throw new Error('Bridge body exceeds its bound.');
  options.signal?.throwIfAborted();
  if (outstanding.size >= 32) throw new Error('The bridge request limit was reached.');
  return new Promise((resolve, reject) => {
    const socket = connect({ host: '127.0.0.1', port: Number(base.port) });
    outstanding.add(socket);
    let timer, req, done = false;
    const close = () => { clearTimeout(timer); options.signal?.removeEventListener('abort', abort); outstanding.delete(socket); };
    const fail = () => { if (!done) { done = true; reject(new Error('The authenticated editor connection ended.')); } socket.destroy(); close(); };
    const abort = () => fail();
    options.signal?.addEventListener('abort', abort, { once: true });
    timer = setTimeout(fail, 300000);
    socket.once('error', fail);
    socket.once('close', () => { if (!done) fail(); else close(); });
    socket.once('connect', () => {
      if (stopped || options.signal?.aborted || socket.remoteAddress !== '127.0.0.1' || socket.remotePort !== Number(base.port)) { fail(); return; }
      req = request(url, { method, agent: undefined, createConnection: () => socket,
        headers: { host: base.host, authorization: 'Bearer ' + session.capability,
          'x-unreal-session': session.sessionId, 'x-unreal-project': session.projectId,
          'content-type': 'application/json', 'content-length': String(body.length), connection: 'close' } }, response => {
        const chunks = []; let length = 0;
        response.on('data', chunk => { length += chunk.length; if (length > MAX_RESPONSE) { fail(); return; } chunks.push(chunk); });
        response.once('error', fail);
        response.once('aborted', fail);
        response.once('end', () => {
          if (done) return;
          const status = response.statusCode || 502;
          if (status === 401 || status === 403 || status === 410) stop();
          if (status >= 300 && status < 400) { fail(); return; }
          done = true; close();
          const headers = new Headers();
          for (const [key, value] of Object.entries(response.headers)) if (value !== undefined) headers.set(key, Array.isArray(value) ? value.join(', ') : value);
          resolve(new Response(Buffer.concat(chunks, length), { status, headers }));
        });
      });
      req.once('error', fail);
      if (stopped || options.signal?.aborted) { fail(); return; }
      req.end(body);
    });
    if (options.signal?.aborted) fail();
  });
};

process.env.UNREAL_MCP_URL = session.url;
delete process.env.DEBUG;
await import(pathToFileURL(entry).href);
await new Promise(resolve => setImmediate(resolve));
writeSync(4, JSON.stringify({ schema: 'ki.unrealclaude.bridge-ready.v1', sessionId: session.sessionId }) + '\n');
closeSync(4);
