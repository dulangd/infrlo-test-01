'use strict';
// postinstall: pre-download the pinned cloudflared binary at deploy build
// time so the app never has to download it at runtime. The runtime download
// is what killed the node twice on 2026-12-14: a 60s timeout on a ~40 MB
// binary, no retry, and a stream error that escaped as an unhandled 'error'
// event and took the whole process down.
//
// This script MUST NEVER FAIL the install: any error only logs
// CF_PREINSTALL_SKIP and exits 0. The runtime downloader in
// cloudflare-quick-tunnel.js (retry + non-fatal failure) covers the case
// where no binary was pre-installed.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const VERSION = String(process.env.CLOUDFLARED_VERSION || '2026.12.0').trim();
const SHA256 = {
  'cloudflared-linux-amd64': '55a73f40dfac9bee4a3bde83d8e8ff9364ba35816c4921adca949dc4fb9ba3ef',
  'cloudflared-linux-arm64': '113022beb797eb4bb1fa4a32f451aac7ea013dbfad1a55ee22b59c424bf2d373'
};
const TIMEOUT_MS = 300000;
const ATTEMPTS = 3;
const BACKOFF_MS = [2000, 5000];
const MIN_BYTES = 5 * 1024 * 1024;

function assetName(arch = process.arch) {
  if (arch === 'x64') return 'cloudflared-linux-amd64';
  if (arch === 'arm64') return 'cloudflared-linux-arm64';
  return '';
}

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

function sha256Buffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function validBinary(file, asset) {
  try {
    if (!fs.existsSync(file)) return false;
    if ((fs.statSync(file).size || 0) < MIN_BYTES) return false;
    fs.accessSync(file, fs.constants.X_OK);
    // Hashes are only valid for the pinned version; a CLOUDFLARED_VERSION
    // override skips the hash check (size + executable checks still apply).
    const expected = VERSION === '2026.12.0' ? (SHA256[asset] || '') : '';
    if (expected && sha256Buffer(fs.readFileSync(file)) !== expected) return false;
    return true;
  } catch {
    return false;
  }
}

async function downloadOnce(url) {
  const res = await fetch(url, {
    redirect: 'follow',
    headers: { 'user-agent': 'infrlo-node/1.3.3' },
    signal: AbortSignal.timeout(TIMEOUT_MS)
  });
  if (!res.ok) throw new Error(`download_http_${res.status}`);
  const buf = Buffer.from(await res.arrayBuffer());
  if (buf.length < MIN_BYTES) throw new Error(`download_too_small_${buf.length}`);
  return buf;
}

async function main() {
  const asset = assetName();
  const target = path.join(__dirname, '..', '.bin', 'cloudflared');
  if (!asset) {
    console.log(`CF_PREINSTALL_SKIP reason=unsupported_arch_${process.arch}`);
    return;
  }
  if (validBinary(target, asset)) {
    console.log(`CF_PREINSTALL_REUSE version=${VERSION} path=${target}`);
    return;
  }
  const url = `https://github.com/cloudflare/cloudflared/releases/download/${VERSION}/${asset}`;
  const expected = VERSION === '2026.12.0' ? (SHA256[asset] || '') : '';
  let lastError = null;
  for (let attempt = 1; attempt <= ATTEMPTS; attempt++) {
    try {
      console.log(`CF_PREINSTALL_DOWNLOAD_START version=${VERSION} attempt=${attempt}/${ATTEMPTS}`);
      const buf = await downloadOnce(url);
      if (expected && sha256Buffer(buf) !== expected) throw new Error('download_sha_mismatch');
      fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
      const tmp = `${target}.${process.pid}.tmp`;
      fs.writeFileSync(tmp, buf, { mode: 0o700 });
      fs.renameSync(tmp, target);
      fs.chmodSync(target, 0o700);
      console.log(`CF_PREINSTALL_READY version=${VERSION} bytes=${buf.length} path=${target}`);
      return;
    } catch (e) {
      lastError = e;
      console.log(`CF_PREINSTALL_RETRY attempt=${attempt}/${ATTEMPTS} reason=${String(e?.message || e)}`);
      if (attempt < ATTEMPTS) await sleep(BACKOFF_MS[attempt - 1] || 5000);
    }
  }
  console.log(`CF_PREINSTALL_SKIP reason=${String(lastError?.message || lastError || 'ERR')}`);
}

main().catch(e => {
  console.log(`CF_PREINSTALL_SKIP reason=${String(e?.message || e)}`);
});
