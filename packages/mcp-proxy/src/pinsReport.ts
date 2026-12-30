import { diffPins, formatDiff } from './pinsDiff.js';
import { approvePins, changedParts, readPins, resetPins, type PinsCommand, type PinStore } from './pins.js';
import { formatTable, printable } from './table.js';

const MAX_NAME = 48;
const MAX_TEXT = 400;

export function formatPins(store: PinStore): string {
  const all = [...store].flatMap(([server, tools]) => [...tools].map(([tool, pin]) => ({ server, tool, pin })));
  if (all.length === 0) return 'No tools are pinned yet. That happens when a client first lists them through domveil.';
  const rows = all.map(({ server, tool, pin }) => [
    printable(server, MAX_NAME),
    printable(tool, MAX_NAME),
    pin.digest.slice(0, 12),
    pin.seenAt.slice(0, 10),
    pin.pending ? 'CHANGED' : 'ok',
  ]);
  const lines = [formatTable([['SERVER', 'TOOL', 'SHA-256', 'PINNED', 'STATUS'], ...rows])];
  for (const { server, tool, pin } of all) {
    if (!pin.pending) continue;
    lines.push('', `${printable(server)}  ${printable(tool)}  changed: ${changedParts(pin, pin.pending).join(', ')}`);
    lines.push(`  was  ${printable(pin.description || '(no description)', MAX_TEXT)}`, `  now  ${printable(pin.pending.description || '(no description)', MAX_TEXT)}`);
  }
  if (all.some(({ pin }) => pin.pending)) lines.push('', 'See exactly what changed: domveil pins diff', 'Changed tools stay blocked until you run: domveil pins approve <server> [tool]');
  return lines.join('\n');
}

export function runPins(command: PinsCommand): void {
  if (command.action === 'list') {
    const store = readPins(command.path);
    const servers = Object.fromEntries([...store].map(([server, tools]) => [server, Object.fromEntries(tools)]));
    console.log(command.json ? JSON.stringify({ path: command.path, servers }, null, 2) : formatPins(store));
  } else if (command.action === 'diff') {
    const changes = diffPins(readPins(command.path), command.server, command.tool);
    console.log(command.json ? JSON.stringify({ path: command.path, changes }, null, 2) : formatDiff(changes));
  } else if (command.action === 'approve') {
    const { server, tools } = approvePins(command.path, command.server, command.tool);
    console.log(`approved ${tools.map((tool) => printable(tool, MAX_NAME)).join(', ')} of ${server}. Have the client list its tools again, for example by restarting it.`);
  } else {
    const { server, tools } = resetPins(command.path, command.server);
    console.log(`forgot ${tools} ${tools === 1 ? 'tool' : 'tools'} of ${server}. What it offers next will be trusted.`);
  }
}
