import { describe, expect, it } from 'vitest';
import { combineWalls, compileActions, createTaintWall, DEFAULT_POLICY, parsePolicy, tightenPolicy, type EgressRequest } from '../src/index.js';

const BANK = 'https://bank.test';
const EVIL = 'https://evil.test';

describe('compileActions', () => {
  it.each([
    ['/delete|transfer|wire/i', 'button "Delete account"', true],
    ['/delete|transfer|wire/i', 'button "Save"', false],
    ['/^DELETE /', 'DELETE https://api.test/items/1', true],
    ['/^DELETE /', 'GET https://api.test/delete', false],
    ['export-keys', 'POST https://api.test/v1/Export-Keys', true],
    ['a.b', 'axb', false],
    ['/a/b', 'https://x.test/a/b', true],
  ])('%s against %s is %s', (pattern, subject, expected) => {
    const guard = compileActions({ blockedActions: [pattern] });
    expect(guard('something else', subject)).toEqual(expected ? { reason: 'blocked-action', pattern } : null);
    // A stateful expression would miss every other time.
    expect(guard(subject) !== null).toBe(expected);
  });

  it('puts a ban before a request for approval', () => {
    const guard = compileActions({ blockedActions: ['wire'], requireApprovalPatterns: ['wire', 'pay'] });
    expect(guard('wire')?.reason).toBe('blocked-action');
    expect(guard('pay')).toEqual({ reason: 'needs-approval', pattern: 'pay' });
  });

  it.each(['/(/', '/a/g', '/a/iy'])('refuses %s, naming the field', (pattern) => {
    expect(() => parsePolicy({ blockedActions: [pattern] })).toThrow('in blockedActions is not a valid pattern');
    expect(() => parsePolicy({ requireApprovalPatterns: [pattern] })).toThrow('in requireApprovalPatterns is not a valid pattern');
  });
});

describe('actions in the taint wall', () => {
  const wall = createTaintWall({ blockedActions: ['/delete|payout/i'], requireApprovalPatterns: ['/transfer/i'], trustedOrigins: [BANK] });

  it.each<[string, EgressRequest, string | null]>([
    ['a write', { url: `${BANK}/payout`, method: 'POST' }, 'blocked-action'],
    ['a write by its method', { url: `${BANK}/items/1`, method: 'DELETE' }, 'blocked-action'],
    ['a navigation', { url: `${BANK}/account?do=delete`, method: 'GET', navigation: true }, 'blocked-action'],
    ['an encoded path', { url: `${BANK}/%64elete`, method: 'POST' }, 'blocked-action'],
    ['an approval', { url: `${BANK}/transfer`, method: 'POST' }, 'needs-approval'],
    ['an image', { url: `${BANK}/icons/delete.svg`, method: 'GET' }, null],
    ['anything else', { url: `${BANK}/save`, method: 'POST' }, null],
  ])('judges %s, trusted or not and before any taint', (_name, request, reason) => {
    const verdict = wall.check(request);
    expect(verdict.action === 'block' ? verdict.reason : null).toBe(reason);
  });

  it('has nothing to say without a policy', () => {
    expect(createTaintWall().check({ url: `${EVIL}/delete`, method: 'DELETE' })).toEqual({ action: 'allow' });
  });

  it('stops state-changing requests to strangers once the session is tainted', () => {
    const tainted = createTaintWall({ trustedOrigins: ['https://partner.test'] });
    tainted.recordVisit({ url: BANK, authenticated: true });
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
      expect(tainted.check({ url: `${EVIL}/x`, method, initiator: BANK, navigation: true })).toMatchObject({ reason: 'cross-origin-write' });
      expect(tainted.check({ url: 'https://partner.test/x', method, initiator: BANK, navigation: true })).toEqual({ action: 'allow' });
      expect(tainted.check({ url: `${BANK}/x`, method, initiator: BANK, navigation: true })).toEqual({ action: 'allow' });
    }
  });
});

describe('uploads', () => {
  it('need an explicitly trusted origin once the session is tainted', () => {
    const wall = createTaintWall({ sensitiveOrigins: [BANK], trustedOrigins: ['https://drive.test', EVIL], blockedOrigins: [EVIL] });
    expect(wall.allowsUpload(EVIL)).toBe(true);
    expect(wall.allowsUpload(undefined)).toBe(true);
    wall.recordVisit({ url: BANK });
    expect(['https://drive.test', BANK, EVIL, undefined].map((origin) => wall.allowsUpload(origin))).toEqual([true, false, false, false]);
  });

  it('and all of several walls to agree', () => {
    const walls = [{ trustedOrigins: [BANK] }, {}].map(createTaintWall);
    const both = combineWalls(walls);
    both.recordVisit({ url: 'https://mail.test', authenticated: true });
    expect(walls[0]!.allowsUpload(BANK)).toBe(true);
    expect(both.allowsUpload(BANK)).toBe(false);
  });
});

it('a policy found by itself can add patterns and not remove any', () => {
  const base = parsePolicy({ blockedActions: ['wire'], requireApprovalPatterns: ['pay'] });
  const { policy, ignored } = tightenPolicy(base, parsePolicy({ blockedActions: ['delete'] }));
  expect(policy).toMatchObject({ blockedActions: ['wire', 'delete'], requireApprovalPatterns: ['pay'] });
  expect(ignored).toEqual([]);
  expect(tightenPolicy(base, DEFAULT_POLICY).policy).toEqual(base);
});
