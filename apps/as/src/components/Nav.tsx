import { cookies } from 'next/headers';
import { NavView } from '@/shared/components/NavView';
import { getBrand } from '@/shared/brand';
import { validateSession } from '@/lib/session';
import { getUserById } from '@/lib/users';
import { isProductSite } from '@/lib/config';
import type { Lang } from '@/shared/i18n';

/**
 * AS nav — resolves the signed-in user's first name via the session/users
 * store, so the sign-out button can say "Sign out (Firstname)". Split-plan
 * §3: the web equivalent is `WebNav`, which only checks cookie presence.
 */
export async function Nav({
  lang = 'en',
  context = 'public',
}: { lang?: Lang; context?: 'public' | 'dashboard' } = {}) {
  const cookieStore = await cookies();
  const hasSession = cookieStore.has('hap-session');
  const brand = await getBrand();

  let firstName: string | null = null;
  if (hasSession) {
    const session = await validateSession(cookieStore.get('hap-session')!.value);
    if (session) {
      const user = await getUserById(session.userId);
      firstName = user?.name?.split(' ')[0] ?? null;
    }
  }

  return <NavView lang={lang} context={context} hasSession={hasSession} firstName={firstName} brand={brand} {...(!isProductSite ? { companySite: true } : {})} />;
}
