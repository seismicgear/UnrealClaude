// TLS framing admission, not a TLS implementation. The native client's maintained
// TLS provider performs key establishment, certificate validation and encryption.
// Group IDs: OpenSSL include/internal/tlsgroups.h and BoringSSL openssl/ssl.h.
import { isIP } from 'node:net';

const GROUPS = Object.freeze({
  X25519MLKEM768: { id: 0x11ec, client: 1216, server: 1120 },
  SecP384r1MLKEM1024: { id: 0x11ed, client: 1665, server: 1665 },
});
const HRR_RANDOM = Buffer.from('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c', 'hex');
const MAX_HELLO = 65536;
const MAX_RECORD = 18432;

function refused() { return new Error('The native connection did not establish the required hybrid TLS session.'); }
class Reader {
  constructor(bytes) { this.bytes = bytes; this.offset = 0; }
  take(length) {
    if (!Number.isSafeInteger(length) || length < 0 || this.offset + length > this.bytes.length) throw refused();
    const value = this.bytes.subarray(this.offset, this.offset + length); this.offset += length; return value;
  }
  u8() { return this.take(1)[0]; }
  u16() { return this.take(2).readUInt16BE(0); }
  vector8() { return this.take(this.u8()); }
  vector16() { return this.take(this.u16()); }
  end() { if (this.offset !== this.bytes.length) throw refused(); }
}
function extensions(bytes) {
  const r = new Reader(bytes), found = new Map();
  while (r.offset < bytes.length) {
    const type = r.u16(), data = r.vector16();
    if (found.has(type)) throw refused();
    found.set(type, data);
  }
  return found;
}
function groups(bytes) {
  if (!bytes) throw refused();
  const r = new Reader(bytes), list = new Reader(r.vector16()); r.end();
  const result = new Set();
  while (list.offset < list.bytes.length) { const id = list.u16(); if (result.has(id)) throw refused(); result.add(id); }
  return result;
}
function shares(bytes) {
  if (!bytes) throw refused();
  const r = new Reader(bytes), list = new Reader(r.vector16()); r.end();
  const result = new Map();
  while (list.offset < list.bytes.length) {
    const id = list.u16(), value = list.vector16();
    if (result.has(id)) throw refused(); result.set(id, value.length);
  }
  return result;
}
function clientHello(bytes, hostname, required, retry, prior) {
  const r = new Reader(bytes);
  if (r.u16() !== 0x0303) throw refused();
  const random = r.take(32), session = r.vector8(), ciphers = r.vector16(), compression = r.vector8();
  if (session.length > 32 || ciphers.length < 2 || ciphers.length % 2 ||
      compression.length !== 1 || compression[0] !== 0) throw refused();
  const ext = extensions(r.vector16()); r.end();
  // Early application data cannot be replayed or sent before this gate.
  if (ext.has(42) || ext.has(0xfe0d)) throw refused(); // early_data and ECH
  const versions = new Reader(ext.get(43) || Buffer.alloc(0));
  const supported = versions.vector8(); versions.end();
  if (supported.length % 2) throw refused();
  let tls13 = false;
  for (let i = 0; i < supported.length; i += 2) if (supported.readUInt16BE(i) === 0x0304) tls13 = true;
  if (!tls13) throw refused();
  if (ext.has(0)) {
    const names = new Reader(ext.get(0)), list = new Reader(names.vector16()); names.end();
    if (list.u8() !== 0) throw refused();
    const host = list.vector16(); list.end();
    if (host.length === 0 || host.length > 253 || /[^\x21-\x7e]/.test(host.toString('latin1')) ||
        host.toString('ascii').toLowerCase() !== hostname.toLowerCase()) throw refused();
  } else if (!isIP(hostname)) throw refused();
  const offeredGroups = groups(ext.get(10)), offeredShares = shares(ext.get(51));
  if (!offeredGroups.has(required.id)) throw refused();
  if (offeredShares.has(required.id) && offeredShares.get(required.id) !== required.client) throw refused();
  if (retry && offeredShares.get(required.id) !== required.client) throw refused();
  if (ext.has(41)) {
    // PSK-only is forbidden. Resumption is permitted only with this connection's
    // fresh hybrid key_share; the native TLS provider authenticates its ticket.
    const modes = new Reader(ext.get(45) || Buffer.alloc(0)), modeList = modes.vector8(); modes.end();
    if (!modeList.includes(1)) throw refused();
  }
  if (prior && (!random.equals(prior.random) || !session.equals(prior.session) || !ciphers.equals(prior.ciphers)))
    throw refused();
  return { random: Buffer.from(random), session: Buffer.from(session), ciphers: Buffer.from(ciphers), offeredShares };
}
function serverHello(bytes, required, client, alreadyRetried) {
  const r = new Reader(bytes);
  if (r.u16() !== 0x0303) throw refused();
  const random = r.take(32), session = r.vector8(), cipher = r.u16(), compression = r.u8();
  if (!session.equals(client.session) || compression !== 0 || ![0x1301, 0x1302, 0x1303].includes(cipher)) throw refused();
  let offered = false;
  for (let i = 0; i < client.ciphers.length; i += 2) if (client.ciphers.readUInt16BE(i) === cipher) offered = true;
  if (!offered) throw refused();
  const ext = extensions(r.vector16()); r.end();
  const version = ext.get(43);
  if (!version || version.length !== 2 || version.readUInt16BE(0) !== 0x0304) throw refused();
  const retry = random.equals(HRR_RANDOM);
  if (retry) {
    if (alreadyRetried || ext.has(41) || (!ext.has(44) && !ext.has(51))) throw refused();
    for (const type of ext.keys()) if (![43, 44, 51].includes(type)) throw refused();
    if (ext.has(44)) {
      const cookie = new Reader(ext.get(44));
      if (!cookie.vector16().length) throw refused();
      cookie.end();
    }
    if (ext.has(51)) {
      const share = new Reader(ext.get(51));
      if (share.u16() !== required.id || client.offeredShares.has(required.id)) throw refused();
      share.end();
    } else if (client.offeredShares.get(required.id) !== required.client) throw refused();
  } else {
    const share = new Reader(ext.get(51) || Buffer.alloc(0));
    if (share.u16() !== required.id) throw refused();
    const key = share.vector16(); share.end();
    if (key.length !== required.server || client.offeredShares.get(required.id) !== required.client) throw refused();
    for (const type of ext.keys()) if (![43, 51, 41].includes(type)) throw refused();
  }
  return { retry, cipher };
}

class Records {
  constructor() { this.pending = Buffer.alloc(0); this.handshake = Buffer.alloc(0); this.retained = []; this.total = 0; this.ccs = 0; }
  push(chunk, consume) {
    this.pending = Buffer.concat([this.pending, chunk]);
    if (this.pending.length > MAX_HELLO + MAX_RECORD + 5) throw refused();
    while (this.pending.length >= 5) {
      const length = this.pending.readUInt16BE(3), version = this.pending.readUInt16BE(1);
      if (length < 1 || length > MAX_RECORD || version < 0x0301 || version > 0x0303) throw refused();
      if (this.pending.length < length + 5) return;
      const record = Buffer.from(this.pending.subarray(0, length + 5)); this.pending = this.pending.subarray(length + 5);
      consume(record[0], record.subarray(5), record);
    }
  }
  hello(body, record, expected, consume) {
    this.total += record.length;
    if (this.total > MAX_HELLO) throw refused();
    this.retained.push(record); this.handshake = Buffer.concat([this.handshake, body]);
    if (this.handshake.length < 4) return;
    if (this.handshake[0] !== expected) throw refused();
    const length = this.handshake.readUIntBE(1, 3);
    if (length > MAX_HELLO - 4 || this.handshake.length > length + 4) throw refused();
    if (this.handshake.length < length + 4) return;
    const records = this.retained, payload = this.handshake.subarray(4);
    this.retained = []; this.handshake = Buffer.alloc(0); this.total = 0;
    consume(payload, records);
  }
  compat(body) { if (body.length !== 1 || body[0] !== 1 || ++this.ccs > 2) throw refused(); }
}

export class HybridHandshakeGate {
  constructor(hostname, group = 'X25519MLKEM768') {
    if (!GROUPS[group]) throw refused();
    this.hostname = hostname; this.group = group; this.required = GROUPS[group];
    this.clientRecords = new Records(); this.serverRecords = new Records();
    this.client = null; this.retried = false; this.waitingRetry = false; this.admitted = false;
  }
  clientBytes(chunk) {
    if (this.admitted) {
      if (!this.clientRecords.pending.length) return [chunk];
      const prefix = this.clientRecords.pending; this.clientRecords.pending = Buffer.alloc(0);
      return [prefix, chunk];
    }
    const output = [];
    this.clientRecords.push(chunk, (type, body, record) => {
      if (this.admitted) { output.push(record); return; }
      if (type === 20 && this.client) { this.clientRecords.compat(body); output.push(record); return; }
      if (type !== 22 || (this.client && !this.waitingRetry)) throw refused();
      this.clientRecords.hello(body, record, 1, (payload, records) => {
        this.client = clientHello(payload, this.hostname, this.required, this.waitingRetry, this.client);
        this.waitingRetry = false; output.push(...records);
      });
    });
    if (this.clientRecords.pending.length && ![20, 22].includes(this.clientRecords.pending[0])) throw refused();
    return output;
  }
  serverBytes(chunk) {
    if (this.admitted) return [chunk];
    if (!this.client || this.waitingRetry) throw refused();
    const output = [];
    this.serverRecords.push(chunk, (type, body, record) => {
      if (this.admitted) { output.push(record); return; }
      if (type === 20) { this.serverRecords.compat(body); output.push(record); return; }
      if (type !== 22) throw refused();
      this.serverRecords.hello(body, record, 2, (payload, records) => {
        const result = serverHello(payload, this.required, this.client, this.retried);
        if (result.retry) { this.retried = true; this.waitingRetry = true; }
        else { this.admitted = true; this.cipher = result.cipher; }
        output.push(...records);
      });
    });
    // After the admitted ServerHello, remaining partial encrypted records can be
    // relayed unchanged; no handshake bytes are silently dropped at the switch.
    if (this.admitted && this.serverRecords.pending.length) {
      output.push(this.serverRecords.pending); this.serverRecords.pending = Buffer.alloc(0);
    }
    return output;
  }
}
