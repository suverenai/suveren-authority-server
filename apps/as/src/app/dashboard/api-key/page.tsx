import { ensureInit } from '@/lib/init';

export const dynamic = 'force-dynamic';

export default async function ApiKeyPage() {
  await ensureInit();

  return (
    <>
      <div className="page-header">
        <h1>API Key</h1>
      </div>

      <div className="card">
        <p className="text-secondary text-sm mb-2">
          Your API key is hashed and cannot be displayed. Keep a safe copy of the key you received at setup.
        </p>
      </div>
    </>
  );
}
