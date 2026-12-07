/**
 * UnrealClaude owned runtime boundary. Upstream bridge remains a pinned submodule.
 * Session capability arrives over a supervisor-created anonymous pipe; only the
 * exact admitted bridge child receives that descriptor.
 */
import { createReadStream } from 'node:fs';

const MAX_SESSION_BYTES = 65536;
export async function readBridgeSession(descriptor) {
  if (descriptor !== '3') throw new Error('A private bridge bootstrap descriptor is required.');
  const input = createReadStream('', { fd: 3, autoClose: true, highWaterMark: MAX_SESSION_BYTES + 1 });
  const parts = []; let length = 0;
  try {
    for await (const part of input) {
      length += part.length;
      if (length > MAX_SESSION_BYTES) throw new Error('Invalid bridge bootstrap size.');
      parts.push(part);
    }
    const bytes = Buffer.concat(parts, length);
    if (bytes.byteLength < 1) throw new Error('Invalid bridge bootstrap size.');
    try { return validateBridgeSession(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))); }
    finally { bytes.fill(0); }
  } finally { input.destroy(); for (const part of parts) part.fill(0); }
}

export function validateBridgeSession(session) {
  if (!session || session.schema !== 'ki.unreal.bridge-session.v1' || typeof session.capability !== 'string' ||
      !/^[a-f0-9]{64}$/.test(session.capability) || typeof session.sessionId !== 'string' ||
      !/^[a-f0-9]{32}$/.test(session.sessionId) || typeof session.projectId !== 'string' ||
      !/^[a-f0-9]{64}$/.test(session.projectId) || typeof session.url !== 'string' ||
      !/^http:\/\/127\.0\.0\.1:[0-9]{4,5}$/.test(session.url) ||
      Number(new URL(session.url).port) < 1024 || Number(new URL(session.url).port) > 65535)
    throw new Error('Invalid private bridge bootstrap.');
  if (Object.keys(session).sort().join(',') !== 'capability,projectId,schema,sessionId,url')
    throw new Error('Invalid private bridge bootstrap.');
  return Object.freeze(session);
}

