#!/usr/bin/env node
// Zero-dependency Node 22+ wrapper delegating MCP stdio strictly to `capgate mcp-proxy`.
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';

const PLATFORM_PACKAGES = {
  'darwin:arm64': '@capgate/cli-darwin-arm64/bin/capgate',
  'linux:arm64': '@capgate/cli-linux-arm64/bin/capgate',
  'linux:x64': '@capgate/cli-linux-x64/bin/capgate',
};

function resolveBinary() {
  if ('CAPGATE_MCP_BIN' in process.env) {
    const explicit = (process.env.CAPGATE_MCP_BIN ?? '').trim();
    if (!explicit) {
      process.stderr.write('error: CAPGATE_MCP_BIN is set to an empty path\n');
      process.exit(2);
    }
    return explicit;
  }
  const pkgPath = PLATFORM_PACKAGES[`${process.platform}:${process.arch}`];
  if (pkgPath) {
    try {
      const require = createRequire(import.meta.url);
      return require.resolve(pkgPath);
    } catch {
      // Fall back to CAPGATE_BIN or `capgate` on PATH when running from a source checkout
      // or installed with --omit=optional.
    }
  }
  if (process.env.CAPGATE_BIN) {
    return process.env.CAPGATE_BIN;
  }
  return 'capgate';
}

const bin = resolveBinary();
const child = spawn(bin, ['mcp-proxy', ...process.argv.slice(2)], {
  stdio: ['inherit', 'inherit', 'inherit'],
});

child.on('error', (err) => {
  process.stderr.write(`error: failed to launch ${bin}: ${err.message}\n`);
  process.exit(2);
});

child.on('exit', (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code ?? 2);
});
