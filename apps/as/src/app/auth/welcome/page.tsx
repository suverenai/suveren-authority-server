import { redirect } from 'next/navigation';

export default async function WelcomePage(
  props: {
    searchParams: Promise<{ token?: string }>;
  }
) {
  const searchParams = await props.searchParams;
  // Delegate to the API route which can set cookies
  if (searchParams.token) {
    redirect(`/api/auth/welcome?token=${searchParams.token}`);
  }

  redirect('/login');
}
