export interface FooterProps {
  /**
   * The /terms, /privacy, /impressum links point at Suveren's own legal
   * pages (served by apps/web, master only) — a self-hosted install has its
   * own contract with its own customer, not Suveren's. Default `true` keeps
   * today's output for every existing caller (apps/web, and the master AS)
   * unchanged; the self-hosted AS layout is the one caller that passes
   * `false`.
   */
  showLegalLinks?: boolean;
}

export function Footer({ showLegalLinks = true }: FooterProps = {}) {
  return (
    <footer className="footer">
      <p>
        Built on the{' '}
        <a href="https://humanagencyprotocol.org" target="_blank" rel="noopener noreferrer">
          Human Agency Protocol
        </a>
      </p>
      {showLegalLinks && (
        <p>
          <a href="/terms">Terms of Service</a>
          {' | '}
          <a href="/privacy">Privacy Policy</a>
          {' | '}
          <a href="/impressum">Impressum</a>
        </p>
      )}
    </footer>
  );
}
