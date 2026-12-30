// How pins tell servers apart: by what the user configured. The name a server gives itself is up to the server.
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { basename, isAbsolute, resolve } from 'node:path';
import { redactSecrets } from '@domveil/core';

/** Programs that run something else, which is what the server is really called. */
const RUNNER = /^(?:npx|npm|pnpm|pnpx|yarn|bun|bunx|deno|node|tsx|ts-node|uv|uvx|pipx|python[\d.]*|ruby|docker|podman|env)$/;
const SUBCOMMAND = /^(?:run|exec|dlx|x|tool)$/;
/** Options of those programs that take the next word along. A value left standing could be a token. */
const TAKES_VALUE =
  /^(?:-e|--env|--env-file|-v|--volume|--mount|--name|--network|-p|--publish|--package|--from|--with|--directory|--python|--project|-w|--workdir|--label|-l|--entrypoint|-u|--user|-r|--require|--import|--loader)$/;

const hash = (value: unknown): string => createHash('sha256').update(JSON.stringify(value)).digest('hex').slice(0, 8);

/** What a command runs, for people: "@playwright/mcp" for `npx -y @playwright/mcp@latest --headless`. */
export function programOf(command: readonly string[]): string {
  const runner = basename((command[0] ?? '').replaceAll('\\', '/')).replace(/\.(?:exe|cmd)$/i, '');
  let program = RUNNER.test(runner) ? undefined : runner;
  for (let index = 1; program === undefined && index < command.length; index += 1) {
    const word = command[index]!;
    if (TAKES_VALUE.test(word)) index += 1;
    else if (!word.startsWith('-') && !word.includes('=') && !SUBCOMMAND.test(word)) program = word;
  }
  const path = (program ?? runner).replaceAll('\\', '/');
  const installed = /.*\/node_modules\/((?:@[^/]+\/)?[^/]+)\//.exec(path)?.[1];
  const name = installed ?? (/^(?:[./~]|[a-z]:)/i.test(path) ? basename(path) : path);
  // Without the version or the image tag.
  return redactSecrets(name.replace(/(?<=.)[@:][^@:/]*$/, '')) || 'server';
}

/** Stable for as long as the command is. Changing it means running something else, which is pinned anew. */
export function commandId(command: readonly string[], cwd: string): string {
  const [program = '', ...args] = command;
  // The same relative path is another file elsewhere.
  const exact = args.map((arg) => (!isAbsolute(arg) && /[./]/.test(arg) && existsSync(resolve(cwd, arg)) ? resolve(cwd, arg) : redactSecrets(arg)));
  return `${programOf(command)}#${hash([basename(program), ...exact])}`;
}

/** Host only: some services put a token into the path or the query. */
export const urlId = ({ host, origin, pathname }: URL): string => `${host}#${hash(`${origin}${pathname}`)}`;
