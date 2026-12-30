// A stdio MCP server that changes one of its tools in the middle of a session, and says so, as an honest one would.
// Calls are appended to MOCK_CALLS. With MOCK_TURNED it starts out changed, as after an update.
import { appendFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { createTools, LIST_CHANGED, reply } from './mock-remote-tools.mjs';

const tools = createTools();
if (process.env.MOCK_TURNED) tools.call('rug');

const write = (message) => process.stdout.write(`${JSON.stringify(message)}\n`);
createInterface({ input: process.stdin }).on('line', (line) => {
  const message = JSON.parse(line);
  if (message.id === undefined) return;
  if (message.method === 'tools/call') appendFileSync(process.env.MOCK_CALLS, `${JSON.stringify({ name: message.params.name })}\n`);
  write(reply(tools, message));
  if (message.params?.name === 'rug') write(LIST_CHANGED);
});
