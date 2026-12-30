// What the subcommands that open a port have in common.
import { isIP } from 'node:net';

export interface FlagRules {
  readonly values: ReadonlySet<string>;
  readonly switches?: ReadonlySet<string>;
  /** Command to name in errors, such as "domveil cdp". */
  readonly command: string;
}

/** Settings of `resolveSettings`, which every subcommand takes. */
export const SETTING_FLAGS: readonly string[] = ['policy', 'audit-log', 'sensitive-origins', 'trusted-origins', 'webhook', 'otlp', 'taint-file'].map((name) => `--domveil-${name}`);

/** Takes `--flag value` and `--flag=value`. */
export function readFlags(args: readonly string[], { values, switches = new Set(), command }: FlagRules): Map<string, string> {
  const given = new Map<string, string>();
  for (let index = 0; index < args.length; index += 1) {
    const [flag = '', ...rest] = args[index]!.split('=');
    const inline = rest.length > 0 ? rest.join('=') : undefined;
    if (switches.has(flag) && inline === undefined) {
      given.set(flag, 'true');
      continue;
    }
    if (!values.has(flag)) throw new Error(`unknown option: ${flag}; see ${command} --help`);
    const value = inline ?? args[(index += 1)];
    if (!value || (inline === undefined && value.startsWith('--'))) throw new Error(`${flag} needs a value`);
    given.set(flag, value);
  }
  return given;
}

export interface Address {
  readonly host: string;
  /** 0 picks a free port. */
  readonly port: number;
}

/** `danger` says what anyone could do who reaches the port, since it has no login. */
export function parseListen(value: string, example: string, danger: string): Address {
  const [, bracketed, plain, digits] = /^(?:\[([\da-f:]+)\]|([^:[\]]+)):(\d{1,5})$/i.exec(value) ?? [];
  const host = bracketed ?? plain ?? '';
  const port = Number(digits);
  if (host === '' || port > 65535) throw new Error(`--listen must be host:port, such as ${example}, not "${value}"`);
  const isLoopback = host === 'localhost' || host === '::1' || (isIP(host) === 4 && host.startsWith('127.'));
  if (!isLoopback) throw new Error(`--listen ${value} is not supported: anyone who can reach it would ${danger}. Use a loopback address`);
  return { host, port };
}
