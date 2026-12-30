#!/usr/bin/env node
// The hook as a file of its own. It runs before every tool call, so it must start fast and not depend on npx, whose
// cache may be emptied and which prefers whatever "domveil" a repository brings along.
import { runHook } from './hook.js';

runHook(process.argv.slice(2)).catch((error: unknown) => {
  // Any other code would let the call through.
  process.exitCode = 2;
  console.error(`domveil hook failed: ${error instanceof Error ? error.message : String(error)}`);
});
