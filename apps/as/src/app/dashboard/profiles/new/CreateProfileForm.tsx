'use client';

import { useState, type FormEvent } from 'react';
import { useRouter } from 'next/navigation';

const TEMPLATE = JSON.stringify({
  id: 'my-profile@0.1',
  version: '0.1',
  description: 'My custom agent profile',
  boundsSchema: {
    keyOrder: ['profile'],
    fields: {
      profile: { type: 'string', required: true },
    },
  },
  scopeSchema: { keyOrder: [], fields: {} },
  executionContextSchema: { fields: {} },
  requiredGates: ['bounds', 'intent', 'commitment', 'mandate_owner'],
  ttl: { default: 3600, max: 86400 },
  retention_minimum: 7776000,
}, null, 2);

export function CreateProfileForm() {
  const [json, setJson] = useState(TEMPLATE);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const router = useRouter();

  async function handleSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError('');
    setLoading(true);

    let profile;
    try {
      profile = JSON.parse(json);
    } catch {
      setError('Invalid JSON');
      setLoading(false);
      return;
    }

    try {
      const res = await fetch('/api/profiles', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ profile }),
      });

      const data = await res.json();

      if (!res.ok) {
        setError(data.error || 'Failed to create profile');
        return;
      }

      router.push('/dashboard/profiles');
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
        <label htmlFor="profile-json">Profile JSON</label>
        <textarea
          id="profile-json"
          className="form-input"
          value={json}
          onChange={(e) => setJson(e.target.value)}
          rows={24}
        />
      </div>
      <p className="text-secondary text-sm mb-2">
        Your profile ID will be namespaced as <code className="mono">community/{'<your-id>'}/<wbr/>{'<name>'}@{'<version>'}</code>
      </p>
      <button type="submit" className="btn btn-primary" disabled={loading}>
        {loading ? 'Publishing...' : 'Publish Profile'}
      </button>
    </form>
  );
}
