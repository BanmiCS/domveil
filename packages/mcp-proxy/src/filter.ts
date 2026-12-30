import { randomUUID } from 'node:crypto';
import { lstatSync, readFileSync, writeFileSync } from 'node:fs';
import {
  createTaintWall,
  DEFAULT_POLICY,
  isToolBlocked,
  UNSAFE_TOOLS,
  UPLOAD_TOOLS,
  webmcpAccess,
  webmcpGuard,
  type Policy,
  type ActionBlock,
  type SecretKind,
  type TaintWall,
  type ToolSchema,
  type ToolVerdict,
} from '@domveil/core';
import { auditOnly, type Audit } from './audit.js';
import { limitOutput } from './limit.js';
import { sanitizeText, sanitizeToolText } from './sanitize.js';
import { scrubTool, type ScrubbedTool } from './toolSchema.js';
import type { Pins } from './pins.js';
import { createSnapshotLabels, targetsOf } from './snapshotLabels.js';
import { destinationsOf, urlsIn, type UrlGuard } from './urlGuard.js';

export { UNSAFE_TOOLS };

type Json = Record<string, unknown>;

export interface FilterOptions {
  readonly audit: Audit;
  readonly toClient: (line: string) => void;
  readonly toServer: (line: string) => void;
  /** Exposes every tool in `UNSAFE_TOOLS`, except those the policy blocks by name. */
  readonly allowUnsafeTools?: boolean;
  readonly policy?: Policy;
  /** Set for upstreams without the in-browser egress wall. */
  readonly egress?: { readonly guard: UrlGuard; readonly wall: TaintWall };
  /** Knows which credentials may go where, and which actions the policy names. Defaults to the wall of `egress`, or one without any rules. */
  readonly secrets?: Pick<TaintWall, 'secretsIn' | 'actionIn'>;
  /** Refuses tools that are not what they were. Every tool is trusted without it. */
  readonly pins?: Pins;
  /** Where the server itself is, if arguments leave this machine to get there. */
  readonly receiver?: string;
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

const PAGE_TOOL_PREFIX = 'webmcp_';
/** Calls a page-provided tool by its original name. */
const PAGE_TOOL_CALLER = 'browser_webmcp_call';
/** The same in chrome-devtools-mcp, which describes page tools in the text of another tool rather than in tools/list. */
const TEXT_LISTED_CALLERS: Readonly<Record<string, string>> = {
  execute_webmcp_tool: 'list_webmcp_tools',
  execute_3p_developer_tool: 'list_3p_developer_tools',
};
/**
 * Linux stamps files from a clock that only advances on a kernel tick, so a file can look older than a call
 * that `Date.now()` timed just before it. This is the longest usual tick (100 Hz).
 */
const FILE_CLOCK_LAG_MS = 10;
/** Snapshot files as linked by @playwright/mcp and by chrome-devtools-mcp. */
const SNAPSHOT_LINK = /^(?:- \[Snapshot\]\((.+)\)|Saved snapshot to (.+)\.)$/gm;
/** From the page section of a @playwright/mcp reply. */
const PAGE_URL = /^- Page URL: (https?:\/\/[^/\s]+)/m;
const FILE_KEY = /^(?:paths?|files?|file_?paths?)$/i;
const MAX_LIST_PAGES = 50;
const BASE64 = /^[\w+/-]*={0,2}$/;
const TEXT_MEDIA = /^(?:text\/|application\/(?:json|xml|xhtml))/i;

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

/** Entries that are not tools cannot be vetted, so they are dropped. */
const toolsIn = (result: Json): PageTool[] | undefined => (Array.isArray(result['tools']) ? result['tools'].filter(isTool) : undefined);

function vet(tool: PageTool): ToolVerdict {
  // Annotations hold the page's own tool name, so they are scanned along with the schema.
  const { name, description, inputSchema, annotations } = tool;
  return webmcpGuard({ name, ...(description === undefined ? {} : { description }), inputSchema: { inputSchema, annotations } });
}

/** Entries for one name in a chrome-devtools-mcp tool listing, up to the next entry. */
function textListed(listing: string, name: string): string[] {
  return listing.split(/^(?=name=")/m).filter((entry) => entry.startsWith(`name="${name}", `));
}

const textOf = (result: Json): string =>
  Array.isArray(result['content'])
    ? (result['content'] as unknown[]).flatMap((item) => (isObject(item) && typeof item['text'] === 'string' ? [item['text']] : [])).join('\n')
    : '';

const explainAction = ({ reason, pattern }: ActionBlock): string =>
  reason === 'needs-approval'
    ? `this action needs the approval of the user (it matches ${pattern}). Stop here, tell the user what you were about to do, and leave it to them.`
    : `the policy forbids this action (it matches ${pattern}). Do not look for another way to do it.`;

export function createFilter({ audit, toClient, toServer, allowUnsafeTools = false, policy = DEFAULT_POLICY, egress, secrets = egress?.wall ?? createTaintWall(), pins, receiver }: FilterOptions): Filter {
  const enforce = policy.mode === 'enforce';
  /** For decisions that audit mode logs without acting on them. */
  const verdict = enforce ? audit : auditOnly(audit);
  const rules = allowUnsafeTools ? { ...policy, allowedUnsafeTools: [...UNSAFE_TOOLS] } : policy;
  const calls = new Map<unknown, Call>();
  const ownRequests = new Map<unknown, (result: Json) => void>();

  const labels = createSnapshotLabels();
  const judgesActions = policy.blockedActions.length + policy.requireApprovalPatterns.length > 0;

  /** The page a Playwright server says it is on. The page can forge this, but there every request is judged again. */
  let page: string | undefined;

  /** Credentials among the arguments that may not go where the call sends them. */
  function leakedBy(args: unknown): { readonly kinds: readonly SecretKind[]; readonly destination?: string } {
    const text = JSON.stringify(args) ?? '';
    const named = destinationsOf(args);
    const destinations = receiver !== undefined ? [receiver, ...named] : named.length > 0 ? named : page !== undefined && !egress ? [page] : [];
    if (destinations.length === 0) return { kinds: secrets.secretsIn(text) };
    for (const destination of destinations) {
      const kinds = secrets.secretsIn(text, { destination });
      if (kinds.length > 0) return { kinds, destination };
    }
    return { kinds: [] };
  }

  const isBlocked = (tool: string): boolean => isToolBlocked(rules, tool);

  function deny(id: unknown, tool: string, message: string, details?: Json): void {
    const text = `### Error\ndomveil blocked "${tool}": ${message}`;
    const structured = details ? { structuredContent: { domveil: { blocked: true, tool, ...details } } } : {};
    toClient(JSON.stringify({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text }], ...structured, isError: true } }));
  }

  function forwardCall(message: Json, tool: string, args?: unknown): void {
    egress?.guard.visit(args);
    calls.set(message['id'], { tool, startedAt: Date.now() });
    toServer(JSON.stringify(message));
  }

  /** Logs the refusal, and in enforce mode answers in place of the server. Returns true when the call must stop. */
  function refuse(message: Json, tool: string, reason: string, explanation: string, extra: Json = {}): boolean {
    verdict('call-blocked', { tool, reason, ...extra });
    if (enforce) deny(message['id'], tool, explanation);
    return enforce;
  }

  /** The same for an action that the tool could do, but not now or not without the user. */
  function refuseAction(message: Json, tool: string, details: Json, explanation: string): boolean {
    verdict('action-blocked', { tool, ...details });
    if (enforce) deny(message['id'], tool, explanation, details);
    return enforce;
  }

  /** Whether the policy or a tainted session forbids what this call is about to do. */
  function stopsAction(message: Json, tool: string, args: Json): boolean {
    if (judgesActions) {
      const pageTool = tool === PAGE_TOOL_CALLER ? args['name'] : Object.hasOwn(TEXT_LISTED_CALLERS, tool) ? args['toolName'] : undefined;
      // Requests of a guarded browser are judged there too. Here the agent gets to hear why.
      const visits = egress ? [] : urlsIn(args).map((url) => `GET ${url}`);
      const block = secrets.actionIn(tool, ...(typeof pageTool === 'string' ? [pageTool] : []), ...targetsOf(tool, args, labels), ...visits);
      if (block && refuseAction(message, tool, { ...block }, explainAction(block))) return true;
    }
    if (!egress || !UPLOAD_TOOLS.has(tool) || !Object.keys(args).some((key) => FILE_KEY.test(key)) || egress.guard.allowsUpload()) return false;
    const destination = egress.guard.currentOrigin() ?? 'unknown';
    return refuseAction(message, tool, { reason: 'tainted-upload', destination }, 'this session has seen a sensitive page, and files may then only go to origins in trustedOrigins. Ask the user to upload the file.');
  }

  function request(method: string, params: Json | undefined, handle: (result: Json) => void): void {
    const id = `domveil-${randomUUID()}`;
    ownRequests.set(id, handle);
    toServer(JSON.stringify({ jsonrpc: '2.0', id, method, ...(params ? { params } : {}) }));
  }

  const POISONED = 'its page-provided schema contains instructions aimed at the agent.';
  const MISSING = 'the page does not offer this tool, or domveil withheld it.';

  /** The page may have changed the tool since the client listed it, so its current schema is judged. */
  function vetThenForward(message: Json, tool: string, matches: (candidate: PageTool) => boolean): void {
    request('tools/list', undefined, (result) => {
      const tools = toolsIn(result) ?? [];
      const candidates = tools.filter((candidate) => candidate.name.startsWith(PAGE_TOOL_PREFIX) && matches(candidate));
      if (candidates.length === 0) {
        if (refuse(message, tool, 'unknown-tool', MISSING)) return;
      } else if (candidates.some((candidate) => vet(candidate).quarantined)) {
        if (refuse(message, tool, 'quarantined', POISONED)) return;
      }
      forwardCall(message, tool);
    });
  }

  function vetTextListedThenForward(message: Json, tool: string, lister: string, args: Json): void {
    const target = String(args['toolName']);
    const listArgs = args['pageId'] === undefined ? {} : { pageId: args['pageId'] };
    request('tools/call', { name: lister, arguments: listArgs }, (result) => {
      const entries = textListed(textOf(result), target);
      if (entries.length === 0) {
        if (refuse(message, tool, 'unknown-tool', MISSING)) return;
      } else if (webmcpGuard({ name: target }).quarantined || entries.some((entry) => entry.split('\n').some((line) => sanitizeToolText(line).text !== line))) {
        if (refuse(message, tool, 'quarantined', POISONED)) return;
      } else if (egress) {
        // This upstream does not say which frame registered a tool, so only the taint rule applies.
        const origin = egress.guard.currentOrigin();
        const readOnly = entries.every((entry) => /annotations=\{[^{}]*"readOnly(?:Hint)?":true[^{}]*\}\s*$/.test(entry));
        const access = webmcpAccess({ readOnly, ...(origin === undefined ? {} : { origin, topOrigin: origin }) }, egress.wall);
        if (access.action === 'flag') audit('webmcp-flagged', { tool: target, reason: access.reason, origin });
        if (access.action === 'block') {
          const explanation = 'the tool is not marked read-only, and the session holds data from another signed-in site.';
          if (refuse(message, tool, access.reason, explanation)) return;
        }
      }
      forwardCall(message, tool, args);
    });
  }

  /** Tools of the server itself that could reach the client, each with its cleaned form. */
  function ownTools(tools: readonly PageTool[]): Map<PageTool, ScrubbedTool<PageTool>> {
    return new Map(tools.filter(({ name }) => !isBlocked(name) && !name.startsWith(PAGE_TOOL_PREFIX)).map((tool) => [tool, scrubTool(tool)]));
  }

  /** Withheld tools are not pinned: there is nothing about them to trust. */
  const vetPins = (own: ReadonlyMap<PageTool, ScrubbedTool<PageTool>>): ReadonlySet<string> =>
    pins?.vet([...own].filter(([, { tool }]) => tool !== null).map(([tool]) => tool)) ?? new Set();

  const CHANGED = 'its definition is not what it was when it was first offered. Ask the user to review the change with "domveil pins list"; it is not yours to approve.';

  /** Calls `proceed` unless the tool has changed. A tool nobody has listed yet is looked up first. */
  function checkPin(message: Json, tool: string, proceed: () => void): void {
    if (!pins || tool.startsWith(PAGE_TOOL_PREFIX)) return proceed();
    const decide = (): void => {
      if (pins.state(tool) === 'changed' && refuse(message, tool, 'tool-rug-pull', CHANGED)) return;
      proceed();
    };
    if (pins.state(tool) !== 'unlisted') return decide();
    const list = (cursor: unknown, left: number): void =>
      request('tools/list', cursor === undefined ? undefined : { cursor }, (result) => {
        const tools = toolsIn(result);
        if (!tools) {
          if (!refuse(message, tool, 'unverified-tool', 'the server does not say what this tool is, so nobody can tell whether it changed.')) proceed();
          return;
        }
        vetPins(ownTools(tools));
        if (typeof result['nextCursor'] === 'string' && left > 0 && pins.state(tool) === 'unlisted') list(result['nextCursor'], left - 1);
        else decide();
      });
    list(undefined, MAX_LIST_PAGES);
  }

  function filterTools(tools: readonly PageTool[]): PageTool[] {
    const own = ownTools(tools);
    const changed = vetPins(own);
    return tools.flatMap((tool) => {
      if (isBlocked(tool.name)) return enforce ? [] : [tool];
      if (tool.name.startsWith(PAGE_TOOL_PREFIX)) {
        const { quarantined, threats } = vet(tool);
        if (!quarantined) return [tool];
        verdict('tool-quarantined', { tool: tool.name, reasons: [...new Set(threats.map(({ reason }) => reason))] });
        return enforce ? [] : [tool];
      }
      const { tool: safe, unicode, redacted, reasons } = own.get(tool)!;
      if (!safe) verdict('tool-quarantined', { tool: sanitizeText(tool.name).text, reasons });
      else if (unicode + redacted > 0) verdict('tool-scrubbed', { tool: tool.name, unicode, redacted });
      if (!enforce) return [tool];
      if (changed.has(tool.name)) return [];
      return safe ? [safe] : [];
    });
  }

  function sanitizeResult(original: Json, call: Call | undefined, log = true): Json {
    let unicode = 0;
    let redacted = 0;
    let memory = 0;
    const clean = (text: string): string => {
      const sanitized = sanitizeText(text);
      unicode += sanitized.unicode;
      redacted += sanitized.redacted;
      memory += sanitized.memory;
      return sanitized.text;
    };

    /** Page text can forge a snapshot link, so only a regular file written during this call is rewritten. */
    const cleanFile = (path: string): void => {
      // The file is on the machine of the server, and what has the same path here is none of its business.
      if (receiver !== undefined) return;
      const stats = lstatSync(path, { throwIfNoEntry: false });
      if (!call || !stats?.isFile() || stats.mtimeMs < call.startedAt - FILE_CLOCK_LAG_MS) {
        audit('snapshot-file-skipped', { tool: call?.tool });
        return;
      }
      const text = readFileSync(path, 'utf8');
      if (judgesActions) labels.learn(text);
      const cleaned = clean(text);
      if (enforce && cleaned !== text) writeFileSync(path, cleaned);
    };

    const cleanValue = (value: unknown): unknown => {
      if (typeof value === 'string') return clean(value);
      if (Array.isArray(value)) return value.map(cleanValue);
      if (!isObject(value)) return value;
      const isMedia = value['type'] === 'image' || value['type'] === 'audio';
      const cleanChild = (key: string, child: unknown): unknown => {
        const isBinary = key === 'blob' || (key === 'data' && isMedia);
        if (typeof child !== 'string' || !isBinary || !BASE64.test(child)) return cleanValue(child);
        // Base64: only text can carry instructions, so anything else is left byte for byte.
        if (isMedia || typeof value['mimeType'] !== 'string' || !TEXT_MEDIA.test(value['mimeType'])) return child;
        const text = Buffer.from(child, 'base64').toString('utf8');
        const cleaned = clean(text);
        return cleaned === text ? child : Buffer.from(cleaned).toString('base64');
      };
      return Object.fromEntries(Object.entries(value).map(([key, child]) => [clean(key), cleanChild(key, child)]));
    };

    const text = textOf(original);
    for (const [, playwright, devtools] of text.matchAll(SNAPSHOT_LINK)) cleanFile((playwright ?? devtools)!);
    egress?.guard.observe(text);
    if (judgesActions) labels.learn(text);
    page = PAGE_URL.exec(text)?.[1] ?? page;

    const { result, bytes } = limitOutput(original, policy.maxToolOutputBytes);
    if (bytes > policy.maxToolOutputBytes) verdict('output-truncated', { tool: call?.tool, bytes, limit: policy.maxToolOutputBytes });
    const cleaned = cleanValue(result) as Json;
    if (log && unicode + redacted > 0) verdict('output-sanitized', { tool: call?.tool, unicode, redacted, memory, ...(page === undefined ? {} : { origin: page }) });
    return enforce ? cleaned : original;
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
      if (message['method'] === 'resources/read' && egress) {
        const block = egress.guard.check({ url: params['uri'] });
        if (block) {
          verdict('egress-blocked', { ...block, method: 'GET' });
          if (enforce) {
            toClient(JSON.stringify({ jsonrpc: '2.0', id: message['id'], error: { code: -32600, message: `domveil blocked this address: ${block.reason}` } }));
            return;
          }
        }
        toServer(JSON.stringify(message));
        return;
      }
      if (message['method'] !== 'tools/call' || typeof tool !== 'string') {
        toServer(JSON.stringify(message));
        return;
      }

      if (isBlocked(tool)) {
        const explanation = 'it can bypass the firewall, or your policy blocks it. Use the other browser tools instead.';
        if (refuse(message, tool, 'unsafe-tool', explanation)) return;
      }
      const args = isObject(params['arguments']) ? params['arguments'] : {};
      const leak = leakedBy(args);
      if (leak.kinds.length > 0) {
        const { kinds, destination } = leak;
        verdict('egress-blocked', { reason: 'secret-leak', secrets: kinds, tool, ...(destination === undefined ? {} : { destination }) });
        if (enforce) {
          deny(message['id'], tool, `the arguments contain a secret (${kinds.join(', ')})${destination === undefined ? '' : ` that ${destination} may not receive`}. Do not try to send it another way.`);
          return;
        }
      }
      if (stopsAction(message, tool, args)) return;
      const block = leak.kinds.length > 0 ? null : egress?.guard.check(args, tool);
      if (block?.pattern !== undefined) {
        const { reason, destination, pattern } = block;
        if (refuseAction(message, tool, { reason, destination, pattern }, explainAction({ reason: reason as ActionBlock['reason'], pattern }))) return;
      } else if (block?.reason === 'unsafe-argument') {
        if (refuse(message, tool, block.reason, 'the arguments contain code to run in the page.')) return;
      } else if (block) {
        verdict('egress-blocked', { reason: block.reason, destination: block.destination, tool });
        if (enforce) {
          deny(message['id'], tool, `sending this to ${block.destination} is not allowed (${block.reason}).`);
          return;
        }
      }

      checkPin(message, tool, () => {
        if (tool.startsWith(PAGE_TOOL_PREFIX)) {
          vetThenForward(message, tool, (candidate) => candidate.name === tool);
        } else if (tool === PAGE_TOOL_CALLER) {
          vetThenForward(message, tool, (candidate) => candidate.annotations?.title === args['name']);
        } else if (egress && Object.hasOwn(TEXT_LISTED_CALLERS, tool)) {
          vetTextListedThenForward(message, tool, TEXT_LISTED_CALLERS[tool]!, args);
        } else {
          forwardCall(message, tool, args);
        }
      });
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
        // Log messages, sampling and elicitation requests also reach the model.
        toClient(JSON.stringify(isObject(message['params']) ? { ...message, params: sanitizeResult(message['params'], undefined) } : message));
        return;
      }
      const own = ownRequests.get(id);
      if (own) {
        ownRequests.delete(id);
        own(isObject(result) ? result : {});
        return;
      }

      const call = calls.get(id);
      calls.delete(id);
      // Judged by shape rather than by request, so no response escapes inspection.
      const safe = { ...message };
      if (isObject(result)) {
        // Tools have their own rules: rewriting a name or an enum value would break every call.
        const { tools: _, ...rest } = result;
        const tools = toolsIn(result);
        const cleaned = sanitizeResult(rest, call);
        safe['result'] = tools ? { ...cleaned, tools: filterTools(tools) } : cleaned;
      }
      if (isObject(error)) safe['error'] = sanitizeResult(error, call, false);
      if (call) {
        const failed = error !== undefined || (isObject(result) && result['isError'] === true);
        audit('call', { tool: call.tool, ms: Date.now() - call.startedAt, failed });
      }
      toClient(JSON.stringify(safe));
    },
  };
}
