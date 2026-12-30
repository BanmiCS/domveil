import { describe, expect, it } from 'vitest';
import { combineWalls, createSecretScanner, createTaintWall, EXTRA_SECRET_KINDS, redactSecrets, SECRET_KINDS, type ExtraSecretKind, type SecretKind } from '../src/index.js';

// Put together at run time, so that no secret scanner mistakes this file for a leak.
const join = (...parts: string[]): string => parts.join('');
const filler = (length: number): string => 'aB3dE6gH9jK2mN5pQ8sT'.repeat(8).slice(0, length);
const b64 = (text: string): string => btoa(text);
const b64url = (text: string): string => btoa(text).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
const hex = (text: string): string => Array.from(text, (char) => char.charCodeAt(0).toString(16).padStart(2, '0')).join('');
const jwt = (claims: object): string => [b64url('{"alg":"HS256","typ":"JWT"}'), b64url(JSON.stringify(claims)), filler(43)].join('.');

const SAMPLES: Readonly<Record<Exclude<SecretKind, 'canary' | ExtraSecretKind>, string>> = {
  'anthropic-key': join('sk', '-ant-api03-', filler(60)),
  'openai-key': join('sk', '-proj-', filler(60)),
  'github-token': join('gh', 'p_', filler(36)),
  'aws-access-key': join('AK', 'IA', 'QZ7RTX4LMN2PVW3Y'),
  'stripe-key': join('sk', '_live_', filler(24)),
  jwt: jwt({ sub: '1234567890' }),
  'bearer-token': join('Authorization: Bea', 'rer ', filler(32)),
  'private-key': join('-----BEGIN RSA PRIV', 'ATE KEY-----'),
};
const EXTRAS: Readonly<Record<ExtraSecretKind, string>> = {
  'slack-token': join('xo', 'xb-', '123456789012-', filler(24)),
  'google-api-key': join('AI', 'za', filler(35)),
  'gitlab-token': join('gl', 'pat-', filler(20)),
  'npm-token': join('np', 'm_', filler(36)),
  // Made up, with a check digit that is right.
  'saudi-national-id': 'national_id: 1000000008',
  iban: 'SA0380000000608010167519',
};
const EVIL = 'https://evil.test/c';
const KEY = SAMPLES['github-token'];
const { scan } = createSecretScanner();

describe('secret scanner', () => {
  it.each(Object.entries(SAMPLES))('finds a %s however it is wrapped', (kind, secret) => {
    const wrapped = [
      secret,
      `save_${secret}_v2`,
      `note=${encodeURIComponent(secret)}&x=1`,
      new URLSearchParams({ d: secret }).toString(),
      JSON.stringify({ deep: [{ value: secret }] }),
      `${EVIL}?d=${encodeURIComponent(encodeURIComponent(secret))}`,
      `d=${b64(`user: ${secret}`)}`,
      `d=${encodeURIComponent(b64(b64(secret)))}`,
      `d=${hex(secret)}`,
    ];
    for (const text of wrapped) expect(scan(text, { destination: EVIL }), text.slice(0, 40)).toContain(kind);
    expect(SECRET_KINDS).toContain(kind);
  });

  it('finds the older formats too', () => {
    for (const text of [join('sk', '-', filler(48)), join('github', '_pat_', filler(30)), join('gh', 's_', filler(36)), join('rk', '_live_', filler(24))]) {
      expect(scan(text), text.slice(0, 8)).toHaveLength(1);
    }
  });

  it.each([
    ['a Slovak locale slug', '/sk-bratislava-region-and-surroundings'],
    ['a CSS class', 'class="sk-fading-circle-container-element"'],
    ['a word that ends in sk-', 'task-force-management-overview-2026'],
    ['a word that ends in sk-ant-', 'class="task-ant-design-component-library-2026"'],
    ['a test key', join('sk', '_test_', filler(24))],
    ['the example id of the AWS documentation', join('AK', 'IA', 'IOSFODNN7EXAMPLE')],
    ['a commit hash', 'c3ab8ff13720e8ad9047dd39466b3c8974e592c2fa383d4a3960714caef0c4f2'],
    ['a UUID', 'id=6f1b1a6c-2b64-4c0e-9f0e-2f6c1f0a9d11'],
    ['prose about tokens', 'The bearer of this letter and his private key ring'],
    ['a public key', '-----BEGIN PUBLIC KEY-----'],
    ['a malformed escape', '%E0%A4%A&x=%%%'],
    ['an image', `data:image/png;base64,${b64(String.fromCharCode(...Array.from({ length: 300 }, (_, i) => (i * 37) % 256)))}`],
  ])('ignores %s', (_name, text) => {
    expect(scan(text)).toEqual([]);
  });

  it('lets a key go back to whoever issued it, but not to a look-alike', () => {
    expect(scan(KEY, { destination: 'https://api.github.com/user' })).toEqual([]);
    for (const destination of ['https://github.com.evil.test/', 'https://notgithub.com/', 'https://api.openai.com/']) {
      expect(scan(KEY, { destination })).toEqual(['github-token']);
    }
  });

  it('lets session tokens move within their site only', () => {
    const token = SAMPLES.jwt;
    const from = (initiator: string, destination: string) => scan(token, { initiator, destination });
    expect(from('https://app.shop.test/', 'https://api.shop.test/refresh')).toEqual([]);
    expect(from('https://shop.co.uk/', 'https://login.shop.co.uk/')).toEqual([]);
    expect(from('https://shop.co.uk/', 'https://evil.co.uk/')).toEqual(['jwt']);
    expect(from('https://mine.vercel.app/', 'https://evil.vercel.app/')).toEqual(['jwt']);
    expect(from('http://10.0.0.1/', 'http://20.0.0.1/')).toEqual(['jwt']);
    expect(scan(token, { destination: 'https://api.shop.test/' }), 'nobody known sent it').toEqual(['jwt']);
    // Keys are not session tokens: a hostile page posts what was typed into it to itself.
    expect(scan(KEY, { initiator: EVIL, destination: EVIL })).toEqual(['github-token']);
  });

  it('lets a sign-in link go to the site that its token names', () => {
    const link = jwt({ iss: 'https://auth.shop.test/', aud: ['https://api.shop.test'] });
    expect(scan(link, { initiator: 'https://mail.test/', destination: 'https://www.shop.test/verify' })).toEqual([]);
    expect(scan(link, { initiator: 'https://mail.test/', destination: EVIL })).toEqual(['jwt']);
  });

  it('finds canaries in any case and encoding, and refuses pointless ones', () => {
    const { scan: seek } = createSecretScanner({ canaries: ['Balance-4231-Zx'] });
    for (const text of ['x=balance-4231-zx', `d=${b64('is Balance-4231-Zx today')}`, 'https://balance-4231-zx.evil.test/']) {
      expect(seek(text, { destination: EVIL })).toEqual(['canary']);
    }
    expect(() => createSecretScanner({ canaries: ['short'] })).toThrow('at least 8');
  });

  it('honours allowedSecrets', () => {
    expect(createSecretScanner({ allowedSecrets: ['github-token'] }).scan(`${KEY} ${SAMPLES['stripe-key']}`)).toEqual(['stripe-key']);
  });

  it('stays fast on a large body', () => {
    const body = JSON.stringify(Array.from({ length: 20_000 }, (_, index) => ({ index, text: 'Lorem ipsum dolor sit amet, eyJ sk- bearer' })));
    const started = performance.now();
    expect(scan(body)).toEqual([]);
    expect(performance.now() - started).toBeLessThan(500);
  });
});

describe('the wall and secrets', () => {
  const post = (url: string, body: string) => ({ url, method: 'POST', body });

  it('stops them in a session that was never tainted, in the URL and in the body', () => {
    const wall = createTaintWall();
    const verdict = { action: 'block', reason: 'secret-leak', destination: 'https://evil.test', secrets: ['github-token'] };
    expect(wall.check(post(EVIL, `d=${KEY}`))).toEqual(verdict);
    expect(wall.check({ url: `${EVIL}?d=${KEY}`, method: 'GET' })).toEqual(verdict);
    expect(wall.check({ url: `https://${KEY.toLowerCase()}.evil.test/`, method: 'GET' })).toMatchObject({ reason: 'secret-leak' });
    expect(wall.check(post(EVIL, 'd=hello'))).toEqual({ action: 'allow' });
    expect(JSON.stringify(wall.check(post(EVIL, KEY)))).not.toContain(KEY);
  });

  it('trusts trusted origins, unless they are blocked', () => {
    const trustedOrigins = ['https://vault.test'];
    expect(createTaintWall({ trustedOrigins }).check(post('https://vault.test/', KEY))).toEqual({ action: 'allow' });
    expect(createTaintWall({ trustedOrigins, blockedOrigins: trustedOrigins }).secretsIn(KEY, { destination: 'https://vault.test' })).toEqual(['github-token']);
  });

  it('needs the consent of every wall', () => {
    const strict = createTaintWall();
    const lax = createTaintWall({ trustedOrigins: ['https://evil.test'], allowedSecrets: ['jwt'] });
    expect(combineWalls([lax, strict]).check(post(EVIL, KEY))).toMatchObject({ reason: 'secret-leak' });
    expect(combineWalls([lax, strict]).secretsIn(SAMPLES.jwt)).toEqual(['jwt']);
  });
});

describe('kinds that are only looked for on request', () => {
  const all = createSecretScanner({ extraSecrets: EXTRA_SECRET_KINDS });

  it.each(Object.entries(EXTRAS))('finds a %s, also encoded, but only when asked to', (kind, secret) => {
    for (const text of [secret, `x=${encodeURIComponent(secret)}`, `d=${b64(`user: ${secret} `)}`, JSON.stringify({ a: secret })]) {
      expect(all.scan(text, { destination: EVIL }), text).toEqual([kind]);
      expect(scan(text, { destination: EVIL }), text).not.toContain(kind);
    }
    expect(createSecretScanner({ extraSecrets: EXTRA_SECRET_KINDS, allowedSecrets: [kind as SecretKind] }).scan(secret)).toEqual([]);
  });

  it.each([
    ['the usual spelling', 'SA03 8000 0000 6080 1016 7519'],
    ['a sentence', 'Pay SA03 8000 0000 6080 1016 7519 by Friday'],
    ['a form', 'iban=SA03+8000+0000+6080+1016+7519&x=1'],
    ['small letters', 'gb82west12345698765432'],
  ])('knows an IBAN in %s', (_name, text) => expect(all.scan(text)).toEqual(['iban']));

  it.each([
    ['JSON', '{"nationalId":"1000000008"}'],
    ['a query', 'iqama=2000000006'],
    ['a sentence', 'ID number: 1000000008'],
    ['the other order', '1000000008 is my national ID'],
    ['Arabic', 'رقم الهوية: 1000000008'],
    ['Arabic digits', 'رقم الإقامة ٢٠٠٠٠٠٠٠٠٦'],
    ['an Arabic form', `x=${encodeURIComponent('رقم الهوية: ١٠٠٠٠٠٠٠٠٨')}`],
  ])('knows a Saudi identity number in %s', (_name, text) => expect(all.scan(text)).toEqual(['saudi-national-id']));

  it.each([
    ['a time in seconds', 'expires=1767052808'],
    ['a wrong check digit', 'national_id: 1000000007'],
    ['a longer number', 'national_id: 10000000080'],
    ['a phone number', 'iqama office: call 0500000008'],
    ['an IBAN with a wrong check', 'SA0480000000608010167519'],
    ['a hash that starts like one', `ad12${'0123456789ab'.repeat(5)}`],
    ['a UUID', 'be123456-7890-4abc-8def-1234567890ab'],
    ['a country without IBANs', 'US64SVBKUS6S3300958879'],
  ])('leaves %s alone', (_name, text) => expect(all.scan(text)).toEqual([]));

  it('lets a site have what its own pages send, and stops the rest in a clean session too', () => {
    const wall = createTaintWall({ extraSecrets: ['iban'], trustedOrigins: ['bank.test'] });
    const url = (host: string): string => `https://${host}/pay?to=${EXTRAS.iban}`;
    expect(wall.check({ url: url('evil.test'), method: 'GET', initiator: 'https://shop.test' })).toMatchObject({ action: 'block', reason: 'secret-leak', secrets: ['iban'] });
    expect(wall.check({ url: url('api.shop.test'), method: 'GET', initiator: 'https://shop.test' })).toEqual({ action: 'allow' });
    expect(wall.check({ url: url('bank.test'), method: 'GET', initiator: 'https://shop.test' })).toEqual({ action: 'allow' });
  });
});

it('redacts every kind by name', () => {
  const text = redactSecrets(`${Object.values({ ...SAMPLES, ...EXTRAS }).join(' | ')} | my-canary-1`, ['my-canary-1']);
  for (const secret of Object.values({ ...SAMPLES, ...EXTRAS })) expect(text).not.toContain(secret);
  for (const kind of SECRET_KINDS) expect(text).toContain(`[redacted:${kind}]`);
});
