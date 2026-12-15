'use client';

import { useState, type FormEvent } from 'react';
import { useRouter } from 'next/navigation';

export function LoginForm() {
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const router = useRouter();

  async function handleSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError('');
    setLoading(true);

    const form = new FormData(e.currentTarget);
    const apiKey = form.get('apiKey') as string;

    try {
      const res = await fetch('/api/auth/session', {
        method: 'POST',
        headers: { 'X-API-Key': apiKey },
      });

      if (!res.ok) {
        const data = await res.json();
        setError(data.error || 'Sign in failed');
        return;
      }

      // Session cookie was set by the server. An administrator without a passkey goes to the admin pages to register one.
      const data = await res.json().catch(() => ({}));
      router.push(data?.next === '/admin/users' ? '/admin/users' : '/dashboard');
      router.refresh();
    } catch {
      setError('Network error');
    } finally {
      setLoading(false);
    }
  }

  return (
    <form onSubmit={handleSubmit} className="card">
      {error && <div className="alert alert-danger">{error}</div>}
      <div className="form-group">
        <label htmlFor="apiKey">API Key</label>
        <input
          id="apiKey"
          name="apiKey"
          className="form-input"
          required
          placeholder="Enter your API key"
          style={{ fontFamily: 'ui-monospace, monospace' }}
        />
      </div>
      <button type="submit" className="btn btn-primary" disabled={loading}>
        {loading ? 'Signing in...' : 'Sign in'}
      </button>
    </form>
  );
}
