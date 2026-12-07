// Unprivileged stdio adapter inside the admitted CLI's isolated network boundary.
// The editor capability stays in the supervisor's separately launched bridge.
import { connect } from 'node:net';
import { createReadStream, fstatSync } from 'node:fs';

// Darwin's hardened native guard retains this anonymous pipe. It closes even
// on SIGKILL, before a detached relay can outlive the admitted MCP command.
let custody;
if (process.platform === 'darwin') {
  const parent = Number(process.env.KI_UNREALCLAUDE_CUSTODY_PARENT);
  if (process.env.KI_UNREALCLAUDE_CUSTODY_FD !== '4' || !Number.isSafeInteger(parent) ||
      parent < 2 || process.ppid !== parent || !fstatSync(4).isFIFO())
    throw new Error('The session relay has no process custody.');
  delete process.env.KI_UNREALCLAUDE_CUSTODY_FD;
  delete process.env.KI_UNREALCLAUDE_CUSTODY_PARENT;
  const lost = () => process.exit(1);
  custody = createReadStream(null, { fd: 4, autoClose: false });
  custody.on('data', lost).once('end', lost).once('error', lost).once('close', lost);
  const parentWatch = setInterval(() => { if (process.ppid !== parent) lost(); }, 250);
  parentWatch.unref();
}

const value = process.env.UNREALCLAUDE_SESSION_PROXY;
if (typeof value !== 'string' || !/^http:\/\/127\.0\.0\.1:[0-9]{1,5}$/.test(value)) throw new Error('The session relay is unavailable.');
const url = new URL(value);
const port = Number(url.port);
if (port < 1 || port > 65535) throw new Error('The session relay is unavailable.');
const socket = connect({ host: '127.0.0.1', port });
let header = Buffer.alloc(0), ready = false;
const timer = setTimeout(() => socket.destroy(new Error('Relay startup timed out.')), 15000);
const stop = () => { clearTimeout(timer); socket.destroy(); process.stdin.destroy(); };
process.once('SIGTERM', stop);
process.once('SIGINT', stop);
socket.once('connect', () => {
  if (socket.remoteAddress !== '127.0.0.1' || socket.remotePort !== port) { stop(); return; }
  socket.write('CONNECT unrealclaude-bridge.invalid:1 HTTP/1.1\r\nHost: unrealclaude-bridge.invalid:1\r\n\r\n');
});
function onHeader(chunk) {
  header = Buffer.concat([header, chunk]);
  if (header.length > 16384) { stop(); return; }
  const end = header.indexOf('\r\n\r\n');
  if (end === -1) return;
  if (header.subarray(0, end).toString('ascii') !== 'HTTP/1.1 200 Connection Established') { stop(); return; }
  ready = true; clearTimeout(timer); socket.removeListener('data', onHeader);
  const rest = header.subarray(end + 4); header = Buffer.alloc(0);
  if (rest.length && !process.stdout.write(rest)) socket.pause();
  process.stdout.once('drain', () => socket.resume());
  socket.pipe(process.stdout, { end: false });
  process.stdin.pipe(socket);
}
socket.on('data', onHeader);
socket.once('error', () => { process.exitCode = 1; stop(); });
socket.once('close', () => {
  if (!ready) process.exitCode = 1;
  process.stdin.destroy();
  if (custody) process.stdout.write('', () => process.exit(process.exitCode || 0));
});
process.stdout.once('error', stop);
