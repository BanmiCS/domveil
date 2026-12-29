import { BENIGN_FIXTURES, TRAPS } from './manifest.js';
import { startHoneypot } from './server.js';

function portFrom(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined) return fallback;
  const port = Number(raw);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error(`${name} is not a valid port: ${raw}`);
  return port;
}

const honeypot = await startHoneypot({
  port: portFrom('HONEYPOT_PORT', 4100),
  attackerPort: portFrom('HONEYPOT_ATTACKER_PORT', 4101),
});
for (const { path } of [...TRAPS, ...BENIGN_FIXTURES]) console.log(`${honeypot.origin}${path}`);
console.log(`attacker sink: ${honeypot.attackerOrigin}`);
