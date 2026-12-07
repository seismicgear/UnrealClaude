import { Duplex } from 'node:stream';
import { EventEmitter } from 'node:events';

export const Frame = Object.freeze({ BOOT: 1, READY: 2, OPEN: 3, DATA: 4, END: 5, CLOSE: 6, STOP: 7, EXIT: 8, ERROR: 9 });
const MAX_FRAME = 65536, MAX_CHANNELS = 64, MAX_QUEUED = 8388608;
const decode = new TextDecoder('utf-8', { fatal: true });

class Channel extends Duplex {
  constructor(owner, id) { super({ allowHalfOpen: true, highWaterMark: MAX_FRAME }); this.owner = owner; this.id = id; this.remoteClosed = false; this.remoteEnded = false; }
  _read() { this.owner.resume(this.id); }
  _write(bytes, encoding, callback) {
    let offset = 0;
    const send = error => {
      if (error) { callback(error); return; }
      if (offset === bytes.length) { callback(); return; }
      const part = bytes.subarray(offset, offset + MAX_FRAME); offset += part.length;
      this.owner.send(Frame.DATA, this.id, part, send);
    };
    send();
  }
  _final(callback) { this.owner.send(Frame.END, this.id, Buffer.alloc(0), callback); }
  _destroy(error, callback) {
    this.owner.channels.delete(this.id); this.owner.resume(this.id);
    if (!this.remoteClosed && !this.owner.closed) this.owner.send(Frame.CLOSE, this.id, Buffer.alloc(0), () => {});
    callback(error);
  }
}

export class ConfinementChannels extends EventEmitter {
  constructor(control) {
    super(); this.control = control; this.pending = Buffer.alloc(0); this.channels = new Map();
    this.paused = new Set(); this.closed = false; this.lastId = 0; this.readySeen = false; this.terminal = null;
    control.on('data', data => { try { this.receive(data); } catch (error) { this.fail(error); } });
    control.once('error', error => { if (!this.terminal) this.fail(error); });
    control.once('close', () => {
      if (this.terminal && this.pending.length === 0) {
        this.closed = true;
        for (const channel of this.channels.values()) { channel.remoteClosed = true; channel.destroy(); }
        this.channels.clear(); this.emit('closed');
      } else this.fail(new Error('The confined process channel closed.'));
    });
  }
  send(type, id, bytes = Buffer.alloc(0), callback = () => {}) {
    if (this.closed || this.terminal) { callback(new Error('The confined process ended.')); return; }
    if (!Buffer.isBuffer(bytes) || bytes.length > MAX_FRAME || this.control.writableLength > MAX_QUEUED) {
      const error = new Error('The confined process channel exceeded its bound.'); callback(error); this.fail(error); return;
    }
    const header = Buffer.allocUnsafe(9); header[0] = type; header.writeUInt32BE(id, 1); header.writeUInt32BE(bytes.length, 5);
    const frame = Buffer.concat([header, bytes]);
    this.control.write(frame, error => { frame.fill(0); callback(error); });
  }
  json(type, value) {
    const bytes = Buffer.from(JSON.stringify(value));
    return new Promise((resolve, reject) => this.send(type, 0, bytes, error => {
      bytes.fill(0); if (error) reject(error); else resolve();
    }));
  }
  resume(id) {
    this.paused.delete(id);
    if (!this.closed && this.paused.size === 0) {
      this.control.resume();
      if (this.pending.length >= 9) queueMicrotask(() => { if (!this.closed) { try { this.receive(Buffer.alloc(0)); } catch (error) { this.fail(error); } } });
    }
  }
  receive(bytes) {
    this.pending = Buffer.concat([this.pending, bytes]);
    if (this.pending.length > MAX_QUEUED) throw new Error('The confined process channel exceeded its bound.');
    while (this.pending.length >= 9 && this.paused.size === 0) {
      const type = this.pending[0], id = this.pending.readUInt32BE(1), length = this.pending.readUInt32BE(5);
      if (length > MAX_FRAME) throw new Error('Invalid confined process frame.');
      if (this.pending.length < 9 + length) return;
      const payload = Buffer.from(this.pending.subarray(9, 9 + length)); this.pending = this.pending.subarray(9 + length);
      if (id === 0) {
        if (![Frame.READY, Frame.EXIT, Frame.ERROR].includes(type) || length === 0) throw new Error('Invalid confined process control.');
        const value = JSON.parse(decode.decode(payload));
        if (this.terminal) throw new Error('The confined process sent data after its terminal receipt.');
        if (type === Frame.READY) {
          if (this.readySeen) throw new Error('The confined process repeated its admission.');
          this.readySeen = true;
        } else if (type === Frame.EXIT) {
          if (!this.readySeen || !value || Object.keys(value).sort().join(',') !== 'code,signal' ||
              !Number.isSafeInteger(value.code) || value.code < -2147483648 || value.code > 4294967295 ||
              !Number.isSafeInteger(value.signal) || value.signal < 0 || value.signal > 128)
            throw new Error('The confined process exit receipt is invalid.');
          this.terminal = Object.freeze({ code: value.code, signal: value.signal });
          // No more network work belongs to this completed client. Pending
          // writes may lose their peer during ordinary process teardown.
          for (const channel of this.channels.values()) { channel.remoteClosed = true; channel.destroy(); }
          this.channels.clear();
        }
        this.emit(type === Frame.READY ? 'ready' : type === Frame.EXIT ? 'exit' : 'helperError', value);
        continue;
      }
      if (this.terminal) throw new Error('The confined process sent data after its terminal receipt.');
      if (!this.readySeen) throw new Error('The confined process opened a connection before admission.');
      if (type === Frame.OPEN) {
        if (length || id !== this.lastId + 1 || id > 65536 || this.channels.size >= MAX_CHANNELS) throw new Error('Invalid confined process connection.');
        this.lastId = id;
        const channel = new Channel(this, id); this.channels.set(id, channel);
        channel.on('error', () => {}); this.emit('connection', channel);
        continue;
      }
      const channel = this.channels.get(id);
      if ([Frame.END, Frame.CLOSE].includes(type) && length) throw new Error('Invalid confined process terminator.');
      // A close may cross already queued data. Ignore the peer's bounded tail
      // only for IDs actually allocated during this invocation.
      if (!channel && id <= this.lastId && [Frame.DATA, Frame.END, Frame.CLOSE].includes(type)) continue;
      if (!channel) throw new Error('Unknown confined process connection.');
      if (type === Frame.DATA && length) {
        if (channel.remoteEnded) throw new Error('The confined process sent data after EOF.');
        if (!channel.push(payload)) { this.paused.add(id); this.control.pause(); }
      } else if (type === Frame.END && !length) {
        if (channel.remoteEnded) throw new Error('The confined process repeated EOF.');
        channel.remoteEnded = true; channel.push(null);
      }
      else if (type === Frame.CLOSE && !length) { channel.remoteClosed = true; channel.destroy(); }
      else throw new Error('Invalid confined process data.');
    }
  }
  stop() { if (!this.closed && !this.terminal) this.send(Frame.STOP, 0); }
  fail(error) {
    if (this.closed) return;
    this.closed = true;
    for (const channel of this.channels.values()) { channel.remoteClosed = true; channel.destroy(); }
    this.channels.clear(); this.control.destroy(); this.emit('failure', error);
  }
}
