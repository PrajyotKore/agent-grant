#!/usr/bin/env node
import { spawn } from 'node:child_process';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { parseJsonStrict } from '../core/index.mjs';
import {
  loadGateRuntime,
  makeJsonRpcError,
  McpPolicyProxy,
  stripSensitiveTokens,
} from './proxy.mjs';

/**
 * Wrap a local stdio MCP server command with PolicyGate enforcement.
 * Intercepts JSON-RPC tools/call messages, enforces _meta.agent_grant,
 * strips sensitive tokens before forwarding upstream, and emits signed receipts.
 */
export function createStdioGate({
  proxy,
  command,
  args = [],
  env = process.env,
  cwd = process.cwd(),
  input = process.stdin,
  output = process.stdout,
  errOutput = process.stderr,
}) {
  const child = spawn(command, args, {
    cwd,
    env,
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  if (child.stderr && errOutput) {
    child.stderr.pipe(errOutput, { end: false });
  }

  const pendingCalls = new Map();
  const inFlight = new Set();
  let inputEnded = false;

  const maybeEndChildStdin = () => {
    if (inputEnded && inFlight.size === 0 && !child.stdin.destroyed) {
      child.stdin.end();
    }
  };

  const childOutRl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  childOutRl.on('line', (line) => {
    if (!line.trim()) return;
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      output.write(line + '\n');
      return;
    }

    if (
      msg &&
      typeof msg === 'object' &&
      !msg.method &&
      msg.id !== undefined &&
      msg.id !== null &&
      pendingCalls.has(msg.id)
    ) {
      const pending = pendingCalls.get(msg.id);
      pendingCalls.delete(msg.id);
      pending.resolve(msg);
      return;
    }

    output.write(JSON.stringify(msg) + '\n');
  });

  const handleIncomingMessage = async (msg) => {
    if (!msg || typeof msg !== 'object') return;

    if (msg.method !== 'tools/call') {
      const sanitized = stripSensitiveTokens(msg, proxy.stripMetaKeys);
      child.stdin.write(JSON.stringify(sanitized) + '\n');
      return;
    }

    const outcome = await proxy.interceptMessage(msg, (sanitized) => {
      if (sanitized.id === undefined || sanitized.id === null) {
        child.stdin.write(JSON.stringify(sanitized) + '\n');
        return Promise.resolve(null);
      }

      return new Promise((resolve, reject) => {
        pendingCalls.set(sanitized.id, { resolve, reject });
        child.stdin.write(JSON.stringify(sanitized) + '\n');
      });
    });

    if (outcome.response) {
      output.write(JSON.stringify(outcome.response) + '\n');
    }
  };

  const inputRl = readline.createInterface({ input, crlfDelay: Infinity });
  inputRl.on('line', (line) => {
    if (!line.trim()) return;
    let parsed;
    try {
      parsed = parseJsonStrict(line);
    } catch (err) {
      output.write(JSON.stringify(makeJsonRpcError(null, -32700, `Parse error: ${err.message}`)) + '\n');
      return;
    }

    const items = Array.isArray(parsed) ? parsed : [parsed];
    const work = Promise.all(items.map((item) => handleIncomingMessage(item))).catch((err) => {
      errOutput?.write(`[mcp-gate:stdio] error: ${err.message}\n`);
    });
    inFlight.add(work);
    work.finally(() => {
      inFlight.delete(work);
      maybeEndChildStdin();
    });
  });

  inputRl.on('close', () => {
    inputEnded = true;
    maybeEndChildStdin();
  });

  const closed = new Promise((resolve) => {
    child.on('close', (code, signal) => {
      for (const [, pending] of pendingCalls) {
        pending.reject(new Error(`Upstream MCP process exited (${code ?? signal})`));
      }
      pendingCalls.clear();
      resolve({ code, signal });
    });
  });

  return { child, closed };
}

function parseCliArgs(argv) {
  const dashIdx = argv.indexOf('--');
  const gateArgs = dashIdx === -1 ? argv : argv.slice(0, dashIdx);
  const upstream = dashIdx === -1 ? [] : argv.slice(dashIdx + 1);

  const getFlag = (name, fallback = undefined) => {
    const idx = gateArgs.indexOf(`--${name}`);
    if (idx === -1 || idx + 1 >= gateArgs.length) return fallback;
    return gateArgs[idx + 1];
  };

  return {
    help: gateArgs.includes('--help') || gateArgs.includes('-h'),
    configPath: getFlag('config'),
    keysPath: getFlag('keys'),
    gateKeyPath: getFlag('gate-key'),
    ledgerPath: getFlag('ledger'),
    aud: getFlag('aud'),
    command: upstream[0],
    commandArgs: upstream.slice(1),
  };
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const opts = parseCliArgs(process.argv.slice(2));
  if (opts.help || !opts.command) {
    console.error(
      'Usage: node packages/mcp-gate/stdio.mjs --config <config.json> --keys <keys.json> [--gate-key <gate.json>] [--ledger <receipts.jsonl>] [--aud <uri>] -- <command> [args...]'
    );
    process.exit(opts.help ? 0 : 1);
  }

  const runtime = loadGateRuntime(opts);
  const proxy = new McpPolicyProxy({
    config: runtime.config,
    policyGate: runtime.policyGate,
  });

  const { closed } = createStdioGate({
    proxy,
    command: opts.command,
    args: opts.commandArgs,
  });

  const { code } = await closed;
  process.exit(code ?? 0);
}
