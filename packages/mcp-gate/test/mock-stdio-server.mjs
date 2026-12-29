import readline from 'node:readline';

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on('line', (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);

  if (msg.method === 'tools/list') {
    process.stdout.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: msg.id,
        result: { tools: [{ name: 'query_sql' }, { name: 'export_csv' }] },
      }) + '\n'
    );
    return;
  }

  if (msg.method === 'tools/call') {
    process.stdout.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: msg.id,
        result: {
          content: [{ type: 'text', text: 'ok' }],
          receivedParams: msg.params,
        },
      }) + '\n'
    );
    return;
  }

  if (msg.id !== undefined && msg.id !== null) {
    process.stdout.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: msg.id,
        result: { ok: true },
      }) + '\n'
    );
  }
});
