// Names what an audit event is about in the terms of the OWASP Top 10 for Agentic Applications 2026.

export const OWASP_AGENTIC = {
  ASI01: 'Agent Goal Hijack',
  ASI02: 'Tool Misuse & Exploitation',
  ASI03: 'Identity & Privilege Abuse',
  ASI04: 'Agentic Supply Chain Vulnerabilities',
  ASI05: 'Unexpected Code Execution',
  ASI06: 'Memory & Context Poisoning',
  ASI07: 'Insecure Inter-Agent Communication',
  ASI08: 'Cascading Failures',
  ASI09: 'Human-Agent Trust Exploitation',
  ASI10: 'Rogue Agents',
} as const;

export type OwaspCode = keyof typeof OWASP_AGENTIC;

type Fields = Readonly<Record<string, unknown>>;

const isObject = (value: unknown): value is Fields => typeof value === 'object' && value !== null && !Array.isArray(value);
const has = (value: unknown, key: string): boolean => (Array.isArray(value) ? value.includes(key) : isObject(value) && Object.hasOwn(value, key));

const HOOK: Readonly<Record<string, readonly OwaspCode[]>> = {
  'network-command': ['ASI02', 'ASI05'],
  'unreadable-command': ['ASI05'],
  'credential-file': ['ASI02', 'ASI03'],
  persistence: ['ASI05', 'ASI06'],
  'written-script': ['ASI05'],
  'package-install': ['ASI04', 'ASI05'],
  'secret-leak': ['ASI02', 'ASI03'],
  'query-leak': ['ASI02'],
  // Through the rights that the user gave the other server.
  'mcp-tool': ['ASI02', 'ASI03'],
};

/** Empty for events that are no sign of an attack, such as "start" or an ordinary "call". */
export function owaspCodes(event: string, fields: Fields = {}): readonly OwaspCode[] {
  const { reason } = fields;
  switch (event) {
    case 'dom-stripped':
      // Comments and leftovers that say nothing to an agent.
      if (fields['instructions'] === 0) return [];
      return has(fields['counts'], 'memory-poisoning') ? ['ASI01', 'ASI06'] : ['ASI01'];
    case 'output-sanitized':
    case 'injection-found':
      return Number(fields['memory']) > 0 ? ['ASI01', 'ASI06'] : ['ASI01'];
    // What a server says about its own tools reaches the agent before any page does.
    case 'tool-scrubbed':
    case 'tool-quarantined':
      return ['ASI01', 'ASI04'];
    case 'tool-rug-pull':
      return ['ASI04'];
    case 'webmcp-blocked':
    case 'webmcp-flagged':
      return reason === 'poisoned-schema' ? ['ASI01', 'ASI04'] : ['ASI02'];
    case 'egress-blocked':
    // From a program that uses `domveil egress`.
    case 'network-blocked':
      return reason === 'secret-leak' ? ['ASI02', 'ASI03'] : ['ASI02'];
    case 'action-blocked':
      return ['ASI02'];
    case 'call-blocked':
      return reason === 'blocked-tool' || reason === 'unsafe-tool' || reason === 'unsafe-argument' || reason === 'blocked-cdp-method' ? ['ASI02', 'ASI05'] : ['ASI02'];
    case 'hook-blocked':
      return HOOK[String(reason)] ?? ['ASI02'];
    default:
      return [];
  }
}
