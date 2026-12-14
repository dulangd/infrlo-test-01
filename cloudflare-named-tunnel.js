'use strict';

const { spawn } = require('child_process');
const { ensureBinary, cloudflaredEnv, parseRegistered } = require('./cloudflare-quick-tunnel.js');

let child = null;
let active = null;

function sanitizeDiagnostic(value) {
  return String(value || '')
    .replace(/(--token\s+)[^\s]+/ig, '$1[REDACTED]')
    .replace(/((?:tunnel[_ -]?token|token)\s*[=:]\s*)[^\s,]+/ig, '$1[REDACTED]')
    .replace(/[\r\n]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 420);
}

function waitForRegistration(proc, timeoutMs = 90000) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let lastIssue = '';
    let outputBuffer = '';
    let pendingLine = '';
    let lastDiagnostic = '';

    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      err ? reject(err) : resolve(value);
    };

    const scanLine = rawLine => {
      const line = String(rawLine || '').trim();
      if (!line) return;

      if (/unauthorized|invalid.{0,20}token|authentication failed|forbidden/i.test(line)) {
        lastIssue = 'auth';
      } else if (/7844/.test(line) && /(fail|timeout|blocked|unreachable|refused)/i.test(line)) {
        lastIssue = 'port-7844';
      } else if (/quic/i.test(line) && /(fail|timeout|blocked|unreachable|refused|handshake)/i.test(line)) {
        lastIssue = 'quic';
      } else if (/failed to dial|connection timeout|connect timeout/i.test(line)) {
        lastIssue = 'edge-dial';
      } else if (/DNS/i.test(line) && /(fail|unresolv|error|timeout)/i.test(line)) {
        lastIssue = 'edge-dns';
      } else if (/x509|certificate|tls handshake/i.test(line)) {
        lastIssue = 'tls';
      }

      if (/\b(ERR|WRN)\b|error=|failed|failure|timeout|refused|unreachable|unauthorized|forbidden|certificate|x509|switching protocol|registered tunnel connection/i.test(line)) {
        const diagnostic = sanitizeDiagnostic(line);
        if (diagnostic && diagnostic !== lastDiagnostic) {
          lastDiagnostic = diagnostic;
          console.log('CF_NAMED_TUNNEL_DIAG ' + diagnostic);
        }
      }
    };

    const scan = chunk => {
      if (settled) return;
      const text = String(chunk || '');
      outputBuffer = (outputBuffer + text).slice(-12000);

      const reg = parseRegistered(outputBuffer);
      if (reg) {
        console.log('CF_NAMED_TUNNEL_EDGE_REGISTERED protocol=' + reg.protocol + ' location=' + reg.location);
        return finish(null, reg);
      }

      const combined = pendingLine + text;
      const lines = combined.split(/\r?\n/);
      pendingLine = lines.pop() || '';
      for (const line of lines) scanLine(line);
      if (pendingLine.length > 2000) {
        scanLine(pendingLine);
        pendingLine = '';
      }
    };

    proc.stdout.on('data', scan);
    proc.stderr.on('data', scan);
    proc.once('error', err => finish(err));
    proc.once('exit', (code, signal) => {
      if (!settled) {
        finish(new Error('cloudflared_named_exit_' + code + '_' + (signal || lastIssue || 'before-register')));
      }
    });

    const timer = setTimeout(() => {
      const error = new Error('cloudflared_named_timeout_' + (lastIssue || 'before-register'));
      finish(error);
      try {
        if (proc.exitCode == null && !proc.killed) proc.kill('SIGTERM');
      } catch {}
    }, timeoutMs);
  });
}

async function startNamedTunnel(token, hostname) {
  if (active && child && child.exitCode == null && !child.killed) return active;

  const tunnelToken = String(token || '').trim();
  const publicHost = String(hostname || '').trim().toLowerCase();
  if (!tunnelToken) throw new Error('missing_tunnel_token');
  if (!publicHost || !publicHost.includes('.')) throw new Error('invalid_tunnel_hostname');

  const protocol = String(process.env.CF_TUNNEL_PROTOCOL || 'auto').trim().toLowerCase();
  if (!['auto', 'quic', 'http2'].includes(protocol)) {
    throw new Error('invalid_cf_tunnel_protocol');
  }

  const binary = await ensureBinary();
  const args = ['tunnel', '--no-autoupdate'];
  if (protocol !== 'auto') args.push('--protocol', protocol);
  args.push('run', '--token', tunnelToken);

  console.log('CF_NAMED_TUNNEL_START host=' + publicHost + ' protocol=' + protocol + ' timeout_ms=90000');

  const proc = spawn(binary, args, {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: cloudflaredEnv()
  });
  child = proc;

  let registered;
  try {
    registered = await waitForRegistration(proc, 90000);
  } catch (e) {
    const code = String(e?.message || e || 'ERR').replace(/\s+/g, '_').slice(0, 120);
    console.log('CF_NAMED_TUNNEL_START_FAILED code=' + code);
    try {
      if (proc.exitCode == null && !proc.killed) proc.kill('SIGTERM');
    } catch {}
    if (child === proc) child = null;
    throw e;
  }

  active = {
    host: publicHost,
    port: 443,
    tls: true,
    edgeProtocol: registered.protocol,
    edgeLocation: registered.location
  };

  console.log('CF_NAMED_TUNNEL_READY host=' + publicHost + ' protocol=' + registered.protocol + ' location=' + registered.location);

  proc.once('exit', code => {
    if (active) console.log('CF_NAMED_TUNNEL_EXIT code=' + code);
    active = null;
    if (child === proc) child = null;
  });

  return active;
}

function stopNamedTunnel() {
  const proc = child;
  child = null;
  active = null;
  if (proc && proc.exitCode == null) {
    try { proc.kill('SIGTERM'); } catch {}
  }
}

module.exports = { startNamedTunnel, stopNamedTunnel };
