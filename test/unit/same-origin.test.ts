import type { Request } from 'express';
import { describe, expect, it } from 'vitest';

import { isSameOriginPost } from '../../src/http/app.js';

const BASE = 'https://auth.example.test';

/** Just enough of an Express request: header lookup, case-insensitive like Express. */
function req(headers: Record<string, string>): Request {
  const lower = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  return { get: (name: string) => lower[name.toLowerCase()] } as unknown as Request;
}

describe('isSameOriginPost', () => {
  it('accepts our own origin', () => {
    expect(isSameOriginPost(req({ Origin: BASE }), BASE)).toBe(true);
    expect(isSameOriginPost(req({ Origin: BASE, 'Sec-Fetch-Site': 'same-origin' }), BASE)).toBe(
      true,
    );
  });

  it('accepts Origin "null" from our own page (Referrer-Policy: no-referrer)', () => {
    expect(isSameOriginPost(req({ Origin: 'null', 'Sec-Fetch-Site': 'same-origin' }), BASE)).toBe(
      true,
    );
  });

  it('rejects other origins, even when Fetch Metadata claims same-origin', () => {
    for (const origin of [
      'https://preview.example.test',
      'https://auth.example.test.evil.test',
      'http://auth.example.test',
      `${BASE}:443`,
    ]) {
      expect(isSameOriginPost(req({ Origin: origin, 'Sec-Fetch-Site': 'same-origin' }), BASE)).toBe(
        false,
      );
    }
  });

  it('rejects same-site, cross-site and requests without any origin information', () => {
    expect(isSameOriginPost(req({ Origin: 'null', 'Sec-Fetch-Site': 'same-site' }), BASE)).toBe(
      false,
    );
    expect(isSameOriginPost(req({ 'Sec-Fetch-Site': 'cross-site' }), BASE)).toBe(false);
    expect(isSameOriginPost(req({}), BASE)).toBe(false);
  });
});
