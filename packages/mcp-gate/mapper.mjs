/**
 * Map MCP tool names and JSON arguments to agent-grant actions and constraint params.
 */

const SQL_VERB_ACTIONS = {
  SELECT: 'select',
  INSERT: 'insert',
  UPDATE: 'update',
  DELETE: 'delete',
  DROP: 'drop',
  ALTER: 'alter',
  TRUNCATE: 'truncate',
  CREATE: 'create',
  REPLACE: 'replace',
  COPY: 'export',
  EXPORT: 'export',
};

function stripSqlComments(sql) {
  return sql
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/--[^\r\n]*/g, ' ');
}

function splitSqlStatements(sql) {
  return sql
    .split(';')
    .map((s) => s.trim())
    .filter(Boolean);
}

function normalizeIdentifier(raw) {
  if (!raw) return undefined;
  return raw.replace(/^[`"[]|[`"\]]$/g, '');
}

/**
 * Classify a SQL string into an action suffix and extract table / limit params.
 */
export function parseSqlToolArgs(sql, args = {}, actionPrefix = 'db.query') {
  const cleaned = stripSqlComments(String(sql ?? '')).trim();
  if (!cleaned) {
    return { action: `${actionPrefix}:unknown`, params: {} };
  }

  const statements = splitSqlStatements(cleaned);
  if (statements.length > 1) {
    return {
      action: `${actionPrefix}:multi`,
      params: buildFallbackParams(args),
    };
  }

  const stmt = statements[0];
  const verbMatch = stmt.match(/^([a-zA-Z]+)\b/);
  let verb = verbMatch ? verbMatch[1].toUpperCase() : 'UNKNOWN';

  // Handle CTEs ("WITH ... SELECT/INSERT/UPDATE/DELETE ...")
  if (verb === 'WITH') {
    if (/\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE)\b/i.test(stmt)) {
      const mutMatch = stmt.match(/\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE)\b/i);
      verb = mutMatch[1].toUpperCase();
    } else {
      verb = 'SELECT';
    }
  }

  const suffix = SQL_VERB_ACTIONS[verb] ?? verb.toLowerCase();
  const action = `${actionPrefix}:${suffix}`;

  const params = buildFallbackParams(args);

  const tableMatch =
    stmt.match(/\bFROM\s+([`"\[\]a-zA-Z0-9_.]+)/i) ||
    stmt.match(/\bINTO\s+([`"\[\]a-zA-Z0-9_.]+)/i) ||
    stmt.match(/\bUPDATE\s+([`"\[\]a-zA-Z0-9_.]+)/i) ||
    stmt.match(/\bTABLE\s+(?:IF\s+EXISTS\s+)?([`"\[\]a-zA-Z0-9_.]+)/i);
  if (tableMatch) {
    params.table = normalizeIdentifier(tableMatch[1]);
  }

  const limitMatch =
    stmt.match(/\bLIMIT\s+(\d+)\b/i) ||
    stmt.match(/\bTOP\s+(\d+)\b/i);
  if (limitMatch) {
    params.limit = Number(limitMatch[1]);
  }

  return { action, params };
}

function buildFallbackParams(args = {}, paramMap = null) {
  const params = {};
  const map = paramMap ?? {
    table: 'table',
    limit: 'limit',
    amount_usd: 'amount_usd',
    repo: 'repo',
  };
  for (const [constraintKey, argKey] of Object.entries(map)) {
    if (args[argKey] !== undefined) {
      params[constraintKey] = args[argKey];
    }
  }
  return params;
}

function matchesRule(rule, args = {}) {
  const val = args[rule.arg];
  if (rule.equals !== undefined) {
    return val === rule.equals;
  }
  if (rule.pattern !== undefined && val !== undefined) {
    const re = new RegExp(rule.pattern, rule.flags ?? '');
    return re.test(String(val));
  }
  return false;
}

/**
 * Resolve an MCP tools/call name + arguments into { action, params } using config.
 */
export function mapToolCall(config = {}, toolName, args = {}) {
  const toolCfg = config.tools?.[toolName];

  if (!toolCfg) {
    const template = config.defaultToolAction ?? 'mcp.tool:{{tool}}';
    return {
      action: template.replace('{{tool}}', toolName),
      params: buildFallbackParams(args),
    };
  }

  if (toolCfg.mode === 'sql') {
    const sqlArg = toolCfg.sqlArg ?? 'sql';
    const actionPrefix = toolCfg.actionPrefix ?? 'db.query';
    const parsed = parseSqlToolArgs(args[sqlArg], args, actionPrefix);
    if (toolCfg.paramMap) {
      Object.assign(parsed.params, buildFallbackParams(args, toolCfg.paramMap));
    }
    return parsed;
  }

  let action = toolCfg.action;
  if (Array.isArray(toolCfg.rules)) {
    const matched = toolCfg.rules.find((rule) => matchesRule(rule, args));
    if (matched?.action) {
      action = matched.action;
    }
  }

  if (!action) {
    const template = config.defaultToolAction ?? 'mcp.tool:{{tool}}';
    action = template.replace('{{tool}}', toolName);
  }

  const params = buildFallbackParams(args, toolCfg.paramMap);
  return { action, params };
}
