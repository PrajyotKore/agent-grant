#!/usr/bin/env node
import fs from 'node:fs';
import {
  generateKeyPair,
  mintGrant,
  attenuateGrant,
  verifyGrantChain,
  verifyLedgerChain,
  exportOcsf,
} from '../core/index.mjs';

const pkg = JSON.parse(
  fs.readFileSync(new URL('../../package.json', import.meta.url), 'utf8')
);
const [, , cmd, ...args] = process.argv;

function getFlag(name, fallback = undefined) {
  const idx = args.indexOf(`--${name}`);
  if (idx === -1 || idx + 1 >= args.length) return fallback;
  return args[idx + 1];
}

function usage() {
  console.log(`agent-grant v${pkg.version} — Delegated capability grants & signed receipts

Commands:
  keygen --kid <id> --out <keyfile.json>
  mint --key <key.json> --sub <user> --actor <agent> --role <role> --aud <uri> --allow <a,b> [--deny <x,y>] [--ttl <sec>] [--out <grant.json>]
  delegate --parent <chain.json> --key <key.json> --actor <agent> --role <role> [--allow <a,b>] [--deny <x,y>] [--out <chain.json>]
  verify-grant --chain <chain.json> --keys <trusted-keys.json> --aud <uri> [--revoked <ids.json>]
  verify-ledger --ledger <receipts.jsonl> --keys <gate-keys.json> [--ocsf <out.json>]
`);
}

if (!cmd || cmd === '--help' || cmd === '-h') {
  usage();
  process.exit(0);
}

try {
  if (cmd === 'keygen') {
    const kid = getFlag('kid', 'key_default');
    const out = getFlag('out', `${kid}.json`);
    const kp = generateKeyPair(kid);
    fs.writeFileSync(out, JSON.stringify(kp, null, 2), 'utf8');
    console.log(`Wrote Ed25519 key pair (${kid}) to ${out}`);
  } else if (cmd === 'mint') {
    const key = JSON.parse(fs.readFileSync(getFlag('key'), 'utf8'));
    const grant = mintGrant({
      sub: getFlag('sub'),
      actor: { id: getFlag('actor'), role: getFlag('role', 'agent') },
      aud: getFlag('aud'),
      allow: getFlag('allow', '').split(',').filter(Boolean),
      deny: getFlag('deny', '').split(',').filter(Boolean),
      constraints: getFlag('constraints') ? JSON.parse(getFlag('constraints')) : {},
      ttlSeconds: Number(getFlag('ttl', '900')),
      issuerKeyPair: key,
    });
    const out = getFlag('out');
    const payload = JSON.stringify([grant], null, 2);
    if (out) {
      fs.writeFileSync(out, payload, 'utf8');
      console.log(`Minted root grant ${grant.grant_id} -> ${out}`);
    } else {
      console.log(payload);
    }
  } else if (cmd === 'delegate') {
    const chain = JSON.parse(fs.readFileSync(getFlag('parent'), 'utf8'));
    const key = JSON.parse(fs.readFileSync(getFlag('key'), 'utf8'));
    const parentGrant = chain[chain.length - 1];
    const allowFlag = getFlag('allow');
    const child = attenuateGrant({
      parentGrant,
      delegateActor: { id: getFlag('actor'), role: getFlag('role', 'worker') },
      allow: allowFlag ? allowFlag.split(',').filter(Boolean) : undefined,
      deny: getFlag('deny', '').split(',').filter(Boolean),
      constraints: getFlag('constraints') ? JSON.parse(getFlag('constraints')) : undefined,
      issuerKeyPair: key,
    });
    const nextChain = [...chain, child];
    const out = getFlag('out');
    const payload = JSON.stringify(nextChain, null, 2);
    if (out) {
      fs.writeFileSync(out, payload, 'utf8');
      console.log(`Delegated attenuated grant ${child.grant_id} -> ${out}`);
    } else {
      console.log(payload);
    }
  } else if (cmd === 'verify-grant') {
    const chain = JSON.parse(fs.readFileSync(getFlag('chain'), 'utf8'));
    const trustedKeys = JSON.parse(fs.readFileSync(getFlag('keys'), 'utf8'));
    const revokedList = getFlag('revoked')
      ? JSON.parse(fs.readFileSync(getFlag('revoked'), 'utf8'))
      : [];
    const res = verifyGrantChain({
      chain,
      trustedKeys,
      expectedAud: getFlag('aud'),
      revokedGrantIds: new Set(revokedList),
    });
    console.log(JSON.stringify(res, null, 2));
    if (!res.valid) process.exit(1);
  } else if (cmd === 'verify-ledger') {
    const raw = fs.readFileSync(getFlag('ledger'), 'utf8').trim();
    const receipts = raw ? raw.split('\n').map((l) => JSON.parse(l)) : [];
    const trustedGateKeys = JSON.parse(fs.readFileSync(getFlag('keys'), 'utf8'));
    const res = verifyLedgerChain(receipts, trustedGateKeys);
    console.log(JSON.stringify(res, null, 2));
    const ocsfOut = getFlag('ocsf');
    if (res.valid && ocsfOut) {
      fs.writeFileSync(ocsfOut, JSON.stringify(exportOcsf(receipts), null, 2), 'utf8');
      console.log(`Exported OCSF events -> ${ocsfOut}`);
    }
    if (!res.valid) process.exit(1);
  } else {
    usage();
    process.exit(1);
  }
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exit(1);
}
