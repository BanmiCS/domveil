import { randomUUID } from 'node:crypto';
import { lstatSync, readFileSync, writeFileSync } from 'node:fs';
import { webmcpGuard, type ToolSchema, type ToolVerdict } from '@domveil/core';
import type { Audit } from './audit.js';
import { sanitizeText } from './sanitize.js';

type Json = Record<string, unknown>;

export interface FilterOptions {
  readonly audit: Audit;
  readonly toClient: (line: string) => void;
  readonly toServer: (line: string) => void;
  /** Exposes the tools in `UNSAFE_TOOLS`. */
  readonly allowUnsafeTools?: boolean;
}

/** Both take one line of newline-delimited JSON-RPC. */
export interface Filter {
  fromClient(line: string): void;
  fromServer(line: string): void;
}

interface PageTool extends ToolSchema {
  readonly annotations?: { readonly title?: string };
}

interface Call {
  readonly tool: string;
  readonly startedAt: number;
}

/** Tools that run code outside the page or register network routes ahead of the egress wall. */
export const UNSAFE_TOOLS: ReadonlySet<string> = new Set(['browser_run_code_unsafe', 'browser_route']);

const PAGE_TOOL_PREFIX = 'webmcp_';
/** Calls a page-provided tool by its original name. */
const PAGE_TOOL_CALLER = 'browser_webmcp_call';
/**
 * Linux stamps files from a clock that only advances on a kernel tick, so a file can look older than a call
 * that `Date.now()` timed just before it. This is the longest usual tick (100 Hz).
 */
const FILE_CLOCK_LAG_MS = 10;
const SNAPSHOT_LINK = /^- \[Snapshot\]\((.+)\)$/gm;

const isObject = (value: unknown): value is Json => typeof value === 'object' && value !== null && !Array.isArray(value);

function parse(line: string): Json | null {
  try {
    const message: unknown = JSON.parse(line);
    return isObject(message) ? message : null;
  } catch {
    return null;
  }
}

const isTool = (value: unknown): value is PageTool => isObject(value) && typeof value['name'] === 'string';

function vet(tool: PageTool): ToolVerdict {
  // Annotations hold the page's own tool name, so they are scanned along with the schema.
  const { name, description, inputSchema, annotations } = tool;
  return webmcpGuard({ name, ...(description === undefined ? {} : { description }), inputSchema: { inputSchema, annotations } });
}

export function createFilter({ audit, toClient, toServer, allowUnsafeTools = false }: FilterOptions): Filter {
  const calls = new Map<unknown, Call>();
  const ownRequests = new Map<unknown, (tools: readonly PageTool[]) => void>();

  const isBlocked = (tool: string): boolean => !allowUnsafeTools && UNSAFE_TOOLS.has(tool);

  function deny(id: unknown, tool: string, reason: string, message: string): void {
    audit('call-blocked', { tool, reason });
    const text = `### Error\ndomveil blocked "${tool}": ${message}`;
    toClient(JSON.stringify({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text }], isError: true } }));
  }

  function forwardCall(message: Json, tool: string): void {
    calls.set(message['id'], { tool, startedAt: Date.now() });
    toServer(JSON.stringify(message));
  }

  /** The page may have changed the tool since the client listed it, so its current schema is judged. */
  function vetThenForward(message: Json, tool: string, matches: (candidate: PageTool) => boolean): void {
    const id = `domveil-${randomUUID()}`;
    ownRequests.set(id, (tools) => {
      const candidates = tools.filter((candidate) => candidate.name.startsWith(PAGE_TOOL_PREFIX) && matches(candidate));
      if (candidates.length === 0) deny(message['id'], tool, 'unknown-tool', 'the page does not register this tool.');
      else if (candidates.some((candidate) => vet(candidate).quarantined)) {
        deny(message['id'], tool, 'quarantined', 'its page-provided schema contains instructions aimed at the agent.');
      } else forwardCall(message, tool);
    });
    toServer(JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/list' }));
  }

  function filterTools(tools: readonly PageTool[]): PageTool[] {
    return tools.filter((tool) => {
      if (isBlocked(tool.name)) return false;
      if (!tool.name.startsWith(PAGE_TOOL_PREFIX)) return true;
      const { quarantined, threats } = vet(tool);
      if (quarantined) audit('tool-quarantined', { tool: tool.name, reasons: [...new Set(threats.map(({ reason }) => reason))] });
      return !quarantined;
    });
  }

  function sanitizeResult(result: Json, call: Call | undefined): Json {
    let unicode = 0;
    let redacted = 0;
    const clean = (text: string): string => {
      const sanitized = sanitizeText(text);
      unicode += sanitized.unicode;
      redacted += sanitized.redacted;
      return sanitized.text;
    };

    /** Page text can forge a snapshot link, so only a regular file written during this call is rewritten. */
    const cleanFile = (path: string): void => {
      const stats = lstatSync(path, { throwIfNoEntry: false });
      if (!call || !stats?.isFile() || stats.mtimeMs < call.startedAt - FILE_CLOCK_LAG_MS) {
        audit('snapshot-file-skipped', { tool: call?.tool });
        return;
      }
      const original = readFileSync(path, 'utf8');
      const cleaned = clean(original);
      if (cleaned !== original) writeFileSync(path, cleaned);
    };

    const cleanValue = (value: unknown): unknown => {
      if (typeof value === 'string') return clean(value);
      if (Array.isArray(value)) return value.map(cleanValue);
      if (!isObject(value) || value['type'] === 'image' || value['type'] === 'audio') return value;
      return Object.fromEntries(Object.entries(value).map(([key, child]) => [key, cleanValue(child)]));
    };

    if (Array.isArray(result['content'])) {
      for (const item of result['content'] as unknown[]) {
        if (!isObject(item) || typeof item['text'] !== 'string') continue;
        for (const [, path] of item['text'].matchAll(SNAPSHOT_LINK)) cleanFile(path!);
      }
    }
    const cleaned = cleanValue(result) as Json;
    if (unicode + redacted > 0) audit('output-sanitized', { tool: call?.tool, unicode, redacted });
    return cleaned;
  }

  return {
    fromClient(line) {
      const message = parse(line);
      if (!message) {
        // Also covers batches, which upstream does not support and which could smuggle a blocked call.
        audit('invalid-client-message');
        toClient(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'domveil: expected one JSON-RPC object per line' } }));
        return;
      }
      const params = isObject(message['params']) ? message['params'] : {};
      const tool = params['name'];
      if (message['method'] !== 'tools/call' || typeof tool !== 'string') {
        toServer(JSON.stringify(message));
      } else if (isBlocked(tool)) {
        deny(message['id'], tool, 'unsafe-tool', 'it can bypass the firewall. Use the other browser tools instead.');
      } else if (tool.startsWith(PAGE_TOOL_PREFIX)) {
        vetThenForward(message, tool, (candidate) => candidate.name === tool);
      } else if (tool === PAGE_TOOL_CALLER) {
        const target = isObject(params['arguments']) ? params['arguments']['name'] : undefined;
        vetThenForward(message, tool, (candidate) => candidate.annotations?.title === target);
      } else {
        forwardCall(message, tool);
      }
    },

    fromServer(line) {
      const message = parse(line);
      if (!message) {
        // Unparseable output cannot be inspected, so it is never passed on.
        audit('invalid-server-message');
        return;
      }
      const { id, result, error } = message;
      if ('method' in message) {
        toClient(JSON.stringify(message));
        return;
      }
      // Entries that are not tools cannot be vetted, so they are dropped.
      const tools = isObject(result) && Array.isArray(result['tools']) ? result['tools'].filter(isTool) : undefined;
      const own = ownRequests.get(id);
      if (own) {
        ownRequests.delete(id);
        own(tools ?? []);
        return;
      }

      const call = calls.get(id);
      calls.delete(id);
      // Judged by shape rather than by request, so no response escapes inspection.
      const safe = { ...message };
      if (isObject(result)) {
        const vetted = tools ? { ...result, tools: filterTools(tools) } : result;
        safe['result'] = 'content' in result || 'structuredContent' in result ? sanitizeResult(vetted, call) : vetted;
      }
      if (isObject(error) && typeof error['message'] === 'string') {
        safe['error'] = { ...error, message: sanitizeText(error['message']).text };
      }
      if (call) {
        const failed = error !== undefined || (isObject(result) && result['isError'] === true);
        audit('call', { tool: call.tool, ms: Date.now() - call.startedAt, failed });
      }
      toClient(JSON.stringify(safe));
    },
  };
}
