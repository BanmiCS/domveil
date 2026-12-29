# T01: monorepo scaffold

- Four private ESM packages in a pnpm workspace; `mcp-proxy` and `extension` depend on `@veil-mcp/core` via `workspace:*`.
- `tsconfig.base.json` holds all strict flags. Each package has `tsconfig.json` (typecheck, src + test) and `tsconfig.build.json` (emits `dist/`).
- The `veil-source` export condition resolves workspace imports to `src/` for typecheck and Vitest. Builds, Node, and Playwright use `dist/`, so `test:attacks` builds first.
- `pnpm -r typecheck` skips the root package; `pnpm typecheck` also covers root configs, `tests/`, and `scripts/`.
- Vitest stays on 4.x and `@types/node` on 20.x: Vitest 5 drops Node 20, which this project supports.
- Playwright: one headless Chromium project, zero retries. T02 adds the honeypot server.
- Unit tests go in `packages/*/test/**/*.test.ts` or `tests/unit/`; browser specs in `tests/attacks/*.spec.ts`.
