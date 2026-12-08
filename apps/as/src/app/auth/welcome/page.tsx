import { redirect } from 'next/navigation';

export default function WelcomePage({
  searchParams,
}: {
  searchParams: { token?: string };
}) {
  // Delegate to the API route which can set cookies
  if (searchParams.token) {
    redirect(`/api/auth/welcome?token=${searchParams.token}`);
  }

  redirect('/login');
}
