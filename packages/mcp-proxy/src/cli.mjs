#!/usr/bin/env node
// Zero-dependency Node 22+ wrapper delegating MCP stdio strictly to `capgate mcp-proxy`.
import { spawn } from 'node:child_process';

const bin = process.env.CAPGATE_BIN || 'capgate';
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
