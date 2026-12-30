// A remote MCP server in this process, for `domveil http`. It answers with JSON or with streams, and also speaks the
// older transport, where replies arrive on a stream that was opened first.
import { randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { createTools, LIST_CHANGED, reply } from './mock-remote-tools.mjs';

export const TOKEN = 'Bearer mock-session-0a1b2c3d4e5f';

/** `mode` is "json", "sse" or "legacy". Resolves to the address, what arrived, and a way to stop. */
export async function startMockServer(mode) {
  const tools = createTools();
  const received = [];
  const sessions = new Set();
  const streams = new Map();
  const event = (message) => `event: message\nid: ${randomUUID()}\ndata: ${JSON.stringify(message)}\n\n`;

  const server = createServer((request, response) => {
    const url = new URL(request.url, 'http://mock');
    const chunks = [];
    request.on('data', (chunk) => chunks.push(chunk));
    request.on('end', () => {
      const body = Buffer.concat(chunks).toString();
      const message = body === '' ? undefined : JSON.parse(body);
      received.push({ http: request.method, headers: request.headers, message });
      if (request.headers.authorization !== TOKEN) {
        response.writeHead(401, { 'content-type': 'application/json', 'www-authenticate': 'Bearer' }).end('{"error":"invalid_token"}');
        return;
      }
      if (mode === 'legacy') return legacy(request, response, url, message);
      return streamable(request, response, message);
    });
  });

  function legacy(request, response, url, message) {
    if (request.method === 'GET' && url.pathname === '/mcp') {
      const id = randomUUID();
      streams.set(id, response);
      response.writeHead(200, { 'content-type': 'text/event-stream' }).write(`event: endpoint\ndata: /messages?session=${id}\n\n`);
      response.on('close', () => streams.delete(id));
      return;
    }
    const stream = streams.get(url.searchParams.get('session'));
    if (url.pathname !== '/messages' || !stream) return void response.writeHead(404).end();
    response.writeHead(202).end('Accepted');
    if (message.id === undefined) return;
    stream.write(event(reply(tools, message)));
    if (message.params?.name === 'rug') stream.write(event(LIST_CHANGED));
  }

  function streamable(request, response, message) {
    const session = request.headers['mcp-session-id'];
    if (message?.method !== 'initialize' && !sessions.has(session)) return void response.writeHead(session ? 404 : 400).end();
    if (request.method === 'DELETE') {
      sessions.delete(session);
      return void response.writeHead(204).end();
    }
    if (request.method === 'GET') {
      if (mode === 'json') return void response.writeHead(405, { allow: 'POST, DELETE' }).end();
      response.writeHead(200, { 'content-type': 'text/event-stream' }).write(': open\n\n');
      streams.set(session, response);
      response.on('close', () => streams.delete(session));
      return;
    }
    if (message.id === undefined) return void response.writeHead(202).end();
    const headers = {};
    if (message.method === 'initialize') {
      headers['mcp-session-id'] = randomUUID();
      sessions.add(headers['mcp-session-id']);
    }
    const answer = reply(tools, message);
    if (mode === 'json') response.writeHead(200, { ...headers, 'content-type': 'application/json' }).end(JSON.stringify(answer));
    else response.writeHead(200, { ...headers, 'content-type': 'text/event-stream' }).end(event(answer));
    if (message.params?.name === 'rug') streams.get(session)?.write(event(LIST_CHANGED));
  }

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    url: `http://127.0.0.1:${server.address().port}/mcp`,
    received,
    /** Names of the tools that were really run. */
    ran: () => received.filter(({ message }) => message?.method === 'tools/call').map(({ message }) => message.params.name),
    close: () =>
      new Promise((resolve) => {
        server.close(resolve);
        server.closeAllConnections();
      }),
  };
}
