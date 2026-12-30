// What a tool of another MCP server would do, going by its name: all that a hook gets to see of it. A server can name its
// tools as it likes, so this stops a misled agent from using honest servers, and not a server that lies.

export interface McpToolRules {
  /** Lets only those pass whose name says that they read. */
  readonly strict?: boolean;
  /** The call holds a command line that was found harmless. */
  readonly hasJudgedCommand?: boolean;
}

const words = (list: string): ReadonlySet<string> => new Set(list.split(' '));

const READS = words(
  'get list read search find query show describe view lookup look check count inspect explain resolve status fetch download browse scrape crawl extract preview summarize summarise analyze analyse compare diff validate verify ping help whoami',
);
/** Run something. Nothing more is asked of them if the command itself was looked at. */
const RUNS = words('run exec execute eval evaluate invoke');
/** Do to a local file what the rules for files already judge. */
const EDITS = words('write create edit update modify change replace insert append patch delete remove rename move copy save make');
const ACTS = words(
  'send reply respond forward share notify broadcast publish tweet dm add set put upsert upload push sync commit merge fork submit store remember drop clear archive close reopen approve reject assign transfer pay purchase buy trigger dispatch deploy launch start stop restart reboot shutdown kill terminate install uninstall enable disable grant revoke import export invite subscribe unsubscribe lock unlock react pin unpin star upvote register',
);
/** Verbs in "post_message", but just as often what a tool reads: they only count if no other word says what it does. */
const EITHER = words('post comment email mail message sms call request release order book schedule draft label');

const FILES = words('file files directory directories folder folders dir');
const FILE_KEYS = words('path paths file_path filepath filename content contents text edits dryrun dry_run source destination encoding overwrite append recursive old_string new_string oldtext newtext');

/** Of @playwright/mcp, server-puppeteer and pages. The proxy in front of a browser judges what these really send. */
const BROWSER = /^(?:browser|puppeteer|webmcp)_/;
/** The same of chrome-devtools-mcp, without those that could be anyone's, such as `upload_file`. */
const DEVTOOLS = words(
  'click close_page drag emulate fill fill_form handle_dialog hover lighthouse_audit navigate_page new_page performance_analyze_insight performance_start_trace performance_stop_trace press_key resize_page select_page take_memory_snapshot take_screenshot take_snapshot type_text wait_for',
);

/** Whether a tool belongs to a browser, where every request is judged on its own. */
export const isBrowserTool = (tool: string): boolean => BROWSER.test(tool) || DEVTOOLS.has(tool);

/** Whether a tainted agent should not use a tool of another MCP server, since it could send, change or run something. */
export function isRiskyMcpTool(tool: string, input: Readonly<Record<string, unknown>>, { strict = false, hasJudgedCommand = false }: McpToolRules = {}): boolean {
  if (isBrowserTool(tool)) return false;
  const all = tool
    .normalize('NFKC')
    .replace(/([a-z\d])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^\p{L}\d]+/u)
    .filter(Boolean);
  const keys = Object.keys(input).map((key) => key.toLowerCase());
  const isLocalFile = all.some((word) => FILES.has(word)) && keys.length > 0 && keys.every((key) => FILE_KEYS.has(key));

  /** The first verb decides: "get_post" reads, "create_list" does not. */
  const isRisky = (part: readonly string[]): boolean => {
    const verb = part.find((word) => READS.has(word) || RUNS.has(word) || EDITS.has(word) || ACTS.has(word));
    if (verb === undefined) return strict || part.some((word) => EITHER.has(word));
    if (READS.has(verb)) return false;
    if (EDITS.has(verb)) return !isLocalFile;
    return !(RUNS.has(verb) && hasJudgedCommand && !strict);
  };
  // "fetch_and_send" does both.
  const parts = all.reduce<string[][]>((found, word) => (/^(?:and|or|then)$/.test(word) ? [...found, []] : [...found.slice(0, -1), [...found.at(-1)!, word]]), [[]]);
  const told = parts.filter((part) => part.length > 0);
  return told.length === 0 ? strict : told.some(isRisky);
}
