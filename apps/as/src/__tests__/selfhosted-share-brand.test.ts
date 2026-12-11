/**
 * The brand line in the share popup (ShareButton): hosted "Suveren.ai" unchanged, self-hosted "Suveren"
 * (approved 2026-12-10).
 *
 * The popup only renders after a tap, and these tests render on the server without a browser. So this file
 * starts every `useState(false)` as `true` — the one boolean state in ShareButton is "popup open". The
 * component itself is rendered unchanged.
 */
import { describe, it, expect, vi } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

vi.mock('react', async (importOriginal) => {
  const actual = await importOriginal<typeof import('react')>();
  return { ...actual, useState: (initial: unknown) => actual.useState(initial === false ? true : initial) };
});

describe('share popup brand line', () => {
  it('hosted twin: "Suveren.ai", unchanged', async () => {
    const { ShareButton } = await import('../shared/components/ShareButton');
    const html = renderToStaticMarkup(createElement(ShareButton));
    expect(html).toContain('<div class="share-brand">Suveren.ai</div>');
  });

  it('self-hosted: "Suveren"', async () => {
    const { ShareButton } = await import('../shared/components/ShareButton');
    const html = renderToStaticMarkup(createElement(ShareButton, { isSelfHosted: true }));
    expect(html).toContain('<div class="share-brand">Suveren</div>');
    expect(html).not.toContain('Suveren.ai');
  });
});
