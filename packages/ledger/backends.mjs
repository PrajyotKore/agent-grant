import fs from 'node:fs';
import path from 'node:path';

/**
 * Portable JSONL ledger backend (file-backed or in-memory).
 */
export class JsonlLedgerBackend {
  constructor({ filePath = null } = {}) {
    this.filePath = filePath;
    this.inMemory = [];
    if (this.filePath) {
      fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
      if (!fs.existsSync(this.filePath)) {
        fs.writeFileSync(this.filePath, '', 'utf8');
      }
    }
  }

  readAll() {
    if (!this.filePath) return [...this.inMemory];
    const raw = fs.readFileSync(this.filePath, 'utf8').trim();
    if (!raw) return [];
    return raw.split('\n').map((line) => JSON.parse(line));
  }

  appendReceipt(receipt) {
    if (this.filePath) {
      fs.appendFileSync(this.filePath, JSON.stringify(receipt) + '\n', 'utf8');
    } else {
      this.inMemory.push(receipt);
    }
  }

  exportJsonl() {
    return this.readAll().map((rc) => JSON.stringify(rc)).join('\n') + (this.readAll().length ? '\n' : '');
  }

  importJsonl(jsonlText) {
    const lines = String(jsonlText)
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    for (const line of lines) {
      this.appendReceipt(JSON.parse(line));
    }
    return lines.length;
  }
}

export async function isSqliteSupported() {
  try {
    const mod = await import('node:sqlite');
    return typeof mod?.DatabaseSync === 'function';
  } catch {
    return false;
  }
}

/**
 * Optional SQLite ledger backend powered by Node 22+ built-in `node:sqlite` (DatabaseSync).
 * Preserves portable JSONL import/export while storing receipts transactionally in SQLite.
 */
export class SqliteLedgerBackend {
  constructor(db, filePath = ':memory:') {
    this.db = db;
    this.filePath = filePath;
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS receipts (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        receipt_id TEXT UNIQUE NOT NULL,
        prev_hash TEXT NOT NULL,
        decision TEXT NOT NULL,
        ts TEXT NOT NULL,
        json TEXT NOT NULL
      );
    `);
    this._selectAll = this.db.prepare('SELECT json FROM receipts ORDER BY seq ASC');
    this._insert = this.db.prepare(
      'INSERT INTO receipts (receipt_id, prev_hash, decision, ts, json) VALUES (?, ?, ?, ?, ?)'
    );
  }

  static async create({ filePath = ':memory:' } = {}) {
    let sqlite;
    try {
      sqlite = await import('node:sqlite');
    } catch {
      throw new Error('SqliteLedgerBackend requires Node.js >= 22.5 with built-in node:sqlite');
    }
    if (filePath !== ':memory:') {
      fs.mkdirSync(path.dirname(filePath), { recursive: true });
    }
    const db = new sqlite.DatabaseSync(filePath);
    return new SqliteLedgerBackend(db, filePath);
  }

  readAll() {
    return this._selectAll.all().map((row) => JSON.parse(row.json));
  }

  appendReceipt(receipt) {
    this._insert.run(
      receipt.receipt_id,
      receipt.prev_hash,
      receipt.decision,
      receipt.ts,
      JSON.stringify(receipt)
    );
  }

  exportJsonl() {
    const all = this.readAll();
    return all.map((rc) => JSON.stringify(rc)).join('\n') + (all.length ? '\n' : '');
  }

  importJsonl(jsonlText) {
    const lines = String(jsonlText)
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    for (const line of lines) {
      this.appendReceipt(JSON.parse(line));
    }
    return lines.length;
  }

  close() {
    this.db.close();
  }
}
