import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { resolveProfile } from '@/lib/profiles-store';

export async function GET(_request: NextRequest, props: { params: Promise<{ id: string }> }) {
  const params = await props.params;
  await ensureInit();

  // Profile IDs may contain slashes (github.com/owner/repo/name@version)
  // Next.js will URL-encode them, so we decode
  const profileId = decodeURIComponent(params.id);
  const profile = await resolveProfile(profileId);

  if (!profile) {
    return NextResponse.json({ error: `Profile not found: ${profileId}` }, { status: 404 });
  }

  return NextResponse.json(profile);
}
