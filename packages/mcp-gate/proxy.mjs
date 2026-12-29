import fs from 'node:fs';
import {
  generateKeyPair,
  PolicyGate,
  ReceiptLedger,
} from '../core/index.mjs';
import { loadPersistentGateKey } from '../broker/keys.mjs';
import { mapToolCall } from './mapper.mjs';

const DEFAULT_SENSITIVE_META_KEYS = new Set([
  'agent_grant',
  'approval_token',
  'authorization',
  'token',
  'access_token',
  'bearer',
  'api_key',
  'apikey',
  'secret',
]);

export const DEFAULT_SENSITIVE_HEADERS = new Set([
  'x-agent-grant',
  'authorization',
  'proxy-authorization',
]);

/**
 * Extract a delegated grant chain array from MCP _meta.agent_grant (or fallback).
 */
export function extractGrantChain(message, fallback = null) {
  const candidate =
    message?.params?._meta?.agent_grant ??
    message?._meta?.agent_grant ??
    message?.params?.arguments?._meta?.agent_grant ??
    fallback;

  if (Array.isArray(candidate)) {
    return candidate;
  }
  if (candidate && Array.isArray(candidate.chain)) {
    return candidate.chain;
  }
  return [];
}

function cleanMetaObject(container, metaProp, sensitiveKeys) {
  const meta = container?.[metaProp];
  if (!meta || typeof meta !== 'object' || Array.isArray(meta)) return;

  for (const key of Object.keys(meta)) {
    if (sensitiveKeys.has(key.toLowerCase())) {
      delete meta[key];
    }
  }
  if (Object.keys(meta).length === 0) {
    delete container[metaProp];
  }
}

/**
 * Return a deep clone of an MCP JSON-RPC message with _meta.agent_grant and
 * sensitive token fields stripped before forwarding to the upstream server.
 */
export function stripSensitiveTokens(message, extraSensitiveKeys = []) {
  const clone = structuredClone(message);
  if (!clone || typeof clone !== 'object') return clone;

  const sensitive = new Set(DEFAULT_SENSITIVE_META_KEYS);
  for (const k of extraSensitiveKeys) {
    sensitive.add(String(k).toLowerCase());
  }

  cleanMetaObject(clone, '_meta', sensitive);
  if (clone.params && typeof clone.params === 'object') {
    cleanMetaObject(clone.params, '_meta', sensitive);
    if (clone.params.arguments && typeof clone.params.arguments === 'object') {
      cleanMetaObject(clone.params.arguments, '_meta', sensitive);
    }
  }
  return clone;
}

export function makeJsonRpcError(id, code, message, data = undefined) {
  const error = { code, message };
  if (data !== undefined) {
    error.data = data;
  }
  return {
    jsonrpc: '2.0',
    id: id ?? null,
    error,
  };
}

/**
 * Load JSON config, trusted public keys, gate keypair, and ReceiptLedger from disk.
 */
export function loadGateRuntime({
  configPath,
  keysPath,
  gateKeyPath,
  ledgerPath,
  aud,
}) {
  const config = configPath
    ? JSON.parse(fs.readFileSync(configPath, 'utf8'))
    : {};
  const rawKeys = keysPath
    ? JSON.parse(fs.readFileSync(keysPath, 'utf8'))
    : {};
  const trustedKeys = rawKeys.publicKeys ?? rawKeys;
  const hasEnvGateKey =
    process.env.AGENT_GRANT_GATE_KEYS_JSON ||
    process.env.AGENT_GRANT_GATE_KEY_JSON ||
    process.env.AGENT_GRANT_GATE_KEY_FILE ||
    process.env.AGENT_GRANT_GATE_PRIVATE_KEY;

  const gateKeyPair = gateKeyPath || hasEnvGateKey
    ? loadPersistentGateKey({ keyPath: gateKeyPath })
    : generateKeyPair('mcp_gate');

  const ledger = new ReceiptLedger({
    filePath: ledgerPath || undefined,
    gateKeyPair,
  });

  const resolvedAud = aud || config.aud;
  if (!resolvedAud) {
    throw new Error('PolicyGate audience (aud) must be specified in config or --aud');
  }

  const policyGate = new PolicyGate({
    aud: resolvedAud,
    trustedKeys,
    ledger,
  });

  return { config, trustedKeys, gateKeyPair, ledger, policyGate };
}

/**
 * Shared MCP tools/call interceptor backed by PolicyGate.
 */
export class McpPolicyProxy {
  constructor({ config = {}, policyGate, stripMetaKeys = [] }) {
    this.config = config;
    this.policyGate = policyGate;
    this.stripMetaKeys = stripMetaKeys;
  }

  async interceptMessage(message, forwardFn, options = {}) {
    const sanitized = stripSensitiveTokens(message, this.stripMetaKeys);

    if (!message || typeof message !== 'object' || message.method !== 'tools/call') {
      const response = await forwardFn(sanitized);
      return { blocked: false, receipt: null, response };
    }

    const grantChain = extractGrantChain(message, options.fallbackGrantChain);
    const approvalToken =
      message?.params?._meta?.approval_token ??
      message?._meta?.approval_token ??
      null;
    const toolName = message.params?.name ?? '';
    const toolArgs = message.params?.arguments ?? {};
    const { action, params } = mapToolCall(this.config, toolName, toolArgs);

    const decision = await this.policyGate.execute({
      grantChain,
      action,
      params,
      approvalToken,
      handler: async () => forwardFn(sanitized),
    });

    if (!decision.allowed) {
      const response =
        message.id !== undefined && message.id !== null
          ? makeJsonRpcError(
              message.id,
              -32003,
              `PolicyGate denied tool call: ${decision.reason}`,
              {
                receipt_id: decision.receipt.receipt_id,
                decision: decision.receipt.decision,
                reason: decision.reason,
                action,
              }
            )
          : null;
      return { blocked: true, receipt: decision.receipt, response };
    }

    return {
      blocked: false,
      receipt: decision.receipt,
      response: decision.result,
    };
  }
}
