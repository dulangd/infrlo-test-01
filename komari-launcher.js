// komari-launcher.js — Infrlo sidecar for the Komari fleet monitor.
// Required by start.js at boot. Best-effort only: it never throws, never
// blocks the node, and does nothing when KOMARI_ENDPOINT / KOMARI_TOKEN
// are not set as app environment variables in the Infrlo console.
// It downloads the official Komari agent 1.6.20 (SHA-256 checked), starts
// it detached with -i 12 --disable-web-ssh --disable-auto-update, then
// returns immediately so the node boots in parallel. The agent only dials
// out to the user's own panel; it never touches the app.
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const https = require('https');
const tls = require('tls');
const { spawn } = require('child_process');

const APP_ROOT = __dirname;
const AGENT = path.join(APP_ROOT, 'komari-agent');
const LOG_FILE = path.join(APP_ROOT, 'komari-agent.log');

const RELEASES = {
  x64: {
    asset: 'komari-agent-linux-amd64',
    sha256: '8edd948cc99119a925bd3b69d31535357a7f76c15ec277cabe6bd0b1668b01fa',
    size: 8057016,
  },
  arm64: {
    asset: 'komari-agent-linux-arm64',
    sha256: '7876023b361e2f8fad7b64d237e69fe1bd8839724618ace901d4b867e536d181',
    size: 7536824,
  },
};

function log(msg) {
  const line = '[komari-launcher ' + new Date().toISOString() + '] ' + msg + '\n';
  try { fs.appendFileSync(LOG_FILE, line); } catch (e) { /* log is best-effort */ }
  try { process.stdout.write(line); } catch (e) { /* stdout may be gone */ }
}

// The Infrlo container has NO system CA store at all (the app's own
// ensureCaBundle had to write one: CF_CA_BUNDLE_READY certificates=144).
// The Go agent reads the system store, so it cannot verify the panel's
// ZeroSSL chain (leaf -> ZeroSSL CA 2 -> Sectigo R46 -> USERTrust RSA CA)
// and fails every call with x509 "certificate signed by unknown
// authority" (seen 2026-12-15: agent boots, gets its IP, then loops
// forever in POST fallback mode). The panel cert itself is fine — it
// verifies OK from any normal system. Fix: write the same roots Node
// ships (which include USERTrust RSA CA and Sectigo R46) to the exact
// file the app's own ensureCaBundle uses, and hand it to the agent via
// SSL_CERT_FILE, which Go honours on Linux. Never throws: on any failure
// returns undefined and the spawn proceeds as before.
function ensureAgentCaBundle() {
  try {
    const roots = Array.isArray(tls.rootCertificates) ? tls.rootCertificates.filter(Boolean) : [];
    if (!roots.length) return undefined;
    const home = process.env.HOME || os.tmpdir() || '/tmp';
    const dir = path.join(home, '.infrlo-node');
    const file = path.join(dir, 'ca-bundle.pem');
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(file, roots.join('\n') + '\n', { mode: 0o600 });
    return file;
  } catch (e) {
    return undefined;
  }
}

function sha256File(file) {
  return new Promise((resolve, reject) => {
    const h = crypto.createHash('sha256');
    const s = fs.createReadStream(file);
    s.on('data', (d) => h.update(d));
    s.on('end', () => resolve(h.digest('hex')));
    s.on('error', reject);
  });
}

function downloadFile(url, dest, redirectsLeft) {
  return new Promise((resolve) => {
    if (redirectsLeft < 0) { log('download: too many redirects'); resolve(false); return; }
    const req = https.get(url, { headers: { 'User-Agent': 'komari-launcher/1.0' } }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        downloadFile(res.headers.location, dest, redirectsLeft - 1).then(resolve);
        return;
      }
      if (res.statusCode !== 200) {
        log('download: HTTP ' + res.statusCode);
        res.resume();
        resolve(false);
        return;
      }
      const out = fs.createWriteStream(dest);
      res.pipe(out);
      out.on('finish', () => { out.close(); resolve(true); });
      out.on('error', (e) => { log('download write failed: ' + e.message); resolve(false); });
    });
    req.setTimeout(120000, () => { req.destroy(new Error('download timed out')); });
    req.on('error', (e) => { log('download failed: ' + e.message); resolve(false); });
  });
}

async function ensureAgent(rel) {
  try {
    const st = fs.statSync(AGENT);
    if (st.size === rel.size && (st.mode & 0o111)) {
      const sum = await sha256File(AGENT);
      if (sum === rel.sha256) return true;
      log('existing binary sha mismatch, re-downloading');
    } else {
      log('existing binary size/mode wrong (' + st.size + '), re-downloading');
    }
  } catch (e) { /* missing -> download */ }
  const url = 'https://github.com/komari-monitor/komari-agent/releases/download/1.6.20/' + rel.asset;
  log('agent binary missing/bad, downloading from ' + url);
  const tmp = AGENT + '.download';
  const ok = await downloadFile(url, tmp, 5);
  if (!ok) { try { fs.unlinkSync(tmp); } catch (e) {} return false; }
  try {
    const st = fs.statSync(tmp);
    if (st.size !== rel.size) { log('download size wrong: ' + st.size); fs.unlinkSync(tmp); return false; }
    const sum = await sha256File(tmp);
    if (sum !== rel.sha256) { log('download sha mismatch'); fs.unlinkSync(tmp); return false; }
    fs.renameSync(tmp, AGENT);
    fs.chmodSync(AGENT, 0o755);
    log('agent binary downloaded + verified');
    return true;
  } catch (e) {
    log('download verify failed: ' + e.message);
    try { fs.unlinkSync(tmp); } catch (_) {}
    return false;
  }
}

async function main() {
  const rel = RELEASES[os.arch()];
  if (!rel) { log('unsupported arch ' + os.arch() + ', skipping'); return; }
  const endpoint = String(process.env.KOMARI_ENDPOINT || '').trim();
  const token = String(process.env.KOMARI_TOKEN || '').trim();
  if (!endpoint || !token) { log('KOMARI_ENDPOINT/KOMARI_TOKEN not set, agent not started'); return; }
  const ok = await ensureAgent(rel);
  if (!ok) { log('agent binary unavailable, continuing with app only'); return; }
  const caFile = ensureAgentCaBundle();
  if (caFile) log('agent CA bundle ready: ' + caFile);
  try {
    const child = spawn(AGENT, ['-e', endpoint, '-t', token, '-i', '12', '--disable-web-ssh', '--disable-auto-update'], {
      detached: true,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, ...(caFile ? { SSL_CERT_FILE: caFile } : {}) },
    });
    // Mirror the agent's stdout/stderr into the app console log (prefixed)
    // AND the local log file. Before this change the agent wrote only to
    // komari-agent.log, which Infrlo exposes nowhere — an agent that died
    // or could not connect was invisible (seen 2026-12-14: started pid=94,
    // zero output, never reported). The parent app is long-lived, so these
    // pipes stay drained; the exit handler is the dead-agent signal.
    const forward = (stream) => {
      let buf = '';
      stream.on('data', (chunk) => {
        buf += String(chunk);
        let idx;
        while ((idx = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, idx).replace(/\r$/, '');
          buf = buf.slice(idx + 1);
          if (!line) continue;
          const out = '[komari-agent] ' + line + '\n';
          try { fs.appendFileSync(LOG_FILE, out); } catch (e) {}
          try { process.stdout.write(out); } catch (e) {}
        }
      });
    };
    if (child.stdout) forward(child.stdout);
    if (child.stderr) forward(child.stderr);
    child.on('error', (e) => log('komari-agent spawn error: ' + e.message));
    child.on('exit', (code, signal) => log('komari-agent exited code=' + code + ' signal=' + signal));
    child.unref();
    log('komari-agent started pid=' + child.pid);
  } catch (e) {
    log('agent spawn failed: ' + e.message);
  }
}

// Fire and forget: never let this module throw or delay the caller.
try {
  const p = main();
  if (p && typeof p.catch === 'function') p.catch((e) => log('launcher error: ' + (e && e.stack || e)));
} catch (e) {
  log('launcher fatal: ' + (e && e.stack || e));
}
