/**
 * Shared i18n — the subset of src/lib/i18n.ts's dictionary actually looked up
 * by components that live in src/shared/ (NavView via Nav/WebNav, RegisterForm).
 * Split from src/lib/i18n.ts.
 *
 * Deviation from the plan's literal key list: the plan names SHARED_T as
 * "nav.*, all form.*, reg.company, reg.phone, reg.size*, close.email,
 * close.name". RegisterForm also looks up reg.after_leader / reg.after_ai /
 * reg.btn_leader / reg.btn_ai (the v7 leader/ai door copy) — omitting them
 * would make t() fall back to returning the raw key on marketing pages using
 * RegisterForm, changing visible strings. Added here so "no string may
 * change" holds; the web dictionary still spreads {...SHARED_T, ...WEB_T}.
 *
 * No third-party i18n library needed — simple keyed lookup.
 */

export type Lang = 'en' | 'de';

export type BiLingual = { en: string; de: string };

export const SHARED_T: Record<string, BiLingual> = {
  /* Nav */
  'nav.protocol': { en: 'Protocol', de: 'Protokoll' },
  'nav.docs': { en: 'Docs', de: 'Doku' },
  'nav.signin': { en: 'Sign in', de: 'Anmelden' },
  'nav.lang_en': { en: 'EN', de: 'EN' },
  'nav.lang_de': { en: 'DE', de: 'DE' },

  /* Register form — company/size/phone fields, and the leader/ai door copy
   * RegisterForm resolves via `variant` (see deviation note above). */
  'reg.company': { en: 'Company', de: 'Unternehmen' },
  'reg.size': { en: 'Company size', de: 'Unternehmensgröße' },
  'reg.size_sel': { en: 'Select…', de: 'Bitte wählen…' },
  'reg.size_lt50': { en: 'Under 50 people', de: 'Unter 50 Mitarbeitende' },
  'reg.size_50': { en: '50 to 199 people', de: '50 bis 199 Mitarbeitende' },
  'reg.size_200': { en: '200 to 999 people', de: '200 bis 999 Mitarbeitende' },
  'reg.size_1000': { en: '1,000 people or more', de: '1.000 Mitarbeitende oder mehr' },
  'reg.phone': { en: 'Phone (optional), if you\'d like me to call you back', de: 'Telefon, falls ich Sie zurückrufen soll (optional)' },
  'reg.btn_leader': { en: 'Request the thirty minutes', de: 'Dreißig Minuten anfragen' },
  'reg.btn_ai': { en: 'Request the thirty minutes', de: 'Dreißig Minuten anfragen' },
  'reg.after_leader': { en: 'Confirm your email and I\'ll get in touch to arrange the thirty minutes.', de: 'Bestätigen Sie Ihre E-Mail, dann melde ich mich, um die dreißig Minuten zu vereinbaren.' },
  'reg.after_ai': { en: 'Confirm your email and I\'ll get in touch to arrange the thirty minutes.', de: 'Bestätigen Sie Ihre E-Mail, dann melde ich mich, um die dreißig Minuten zu vereinbaren.' },

  /* Form states (RegisterForm) */
  'form.invite_only_title': { en: 'Demos by invitation', de: 'Demos auf Einladung' },
  'form.invite_only_body': { en: 'Demo registration is currently by invitation.', de: 'Die Demo-Registrierung ist derzeit nur auf Einladung möglich.' },
  'form.check_email_title': { en: 'Check your email', de: 'E-Mail überprüfen' },
  'form.check_email_body': { en: "I've sent a verification link to your email.", de: 'Ich habe Ihnen einen Bestätigungslink per E-Mail geschickt.' },
  'form.check_email_waitlist': { en: 'Confirm your email to pick your demo slot.', de: 'Bestätigen Sie Ihre E-Mail, um Ihren Demo-Termin zu wählen.' },
  'form.terms': { en: 'By registering, you accept my', de: 'Mit der Anmeldung akzeptieren Sie meine' },
  'form.terms_and': { en: '. How I handle your data is in my', de: '. Wie ich mit Ihren Daten umgehe, steht in meiner' },
  'form.terms_link': { en: 'Terms', de: 'Nutzungsbedingungen' },
  'form.privacy_link': { en: 'Privacy Policy', de: 'Datenschutzerklärung' },
  'form.terms_suffix': { en: '.', de: '.' },
  'form.submitting': { en: 'Submitting...', de: 'Wird gesendet…' },
  'form.join_waitlist': { en: 'Register for a conversation', de: 'Für ein Gespräch registrieren' },
  /* Demo-registration purpose selector — keys are stored, labels are display-only */
  'form.purpose_label': { en: 'What brings you to Suveren?', de: 'Wofür möchten Sie Suveren nutzen?' },
  'form.purpose_placeholder': { en: 'Select…', de: 'Bitte wählen…' },
  'form.purpose.private': { en: 'Private use — my own agents', de: 'Privat — für meine eigenen Agenten' },
  'form.purpose.testing': { en: 'Just testing & exploring', de: 'Nur testen & ausprobieren' },
  'form.purpose.evaluating': { en: 'Evaluating for my company', de: 'Evaluierung für mein Unternehmen' },
  'form.purpose.organization': { en: 'Organisation — planning to deploy', de: 'Organisation — Einsatz geplant' },
  'form.purpose.institution': { en: 'Institution / public sector', de: 'Institution / öffentlicher Sektor' },
  'form.purpose.research': { en: 'Research & education', de: 'Forschung & Lehre' },
  'form.purpose_note_label': { en: 'Anything specific you want to see in the demo? (optional)', de: 'Gibt es etwas Bestimmtes, das Sie in der Demo sehen möchten? (optional)' },
  'form.create_account': { en: 'Create account', de: 'Konto erstellen' },
  'form.network_error': { en: 'Network error', de: 'Netzwerkfehler' },

  /* Close / register (RegisterForm labels) */
  'close.name': { en: 'Name', de: 'Name' },
  'close.email': { en: 'Email', de: 'E-Mail' },

  /* v7 register doors (homepage bottom split, /register) — RegisterDoors moved here from
   * apps/web so /register (apps/as) renders the same split as the homepage. */
  'reg.door_leader': { en: 'I run a company', de: 'Ich führe ein Unternehmen' },
  'reg.door_ai': { en: "I'm in charge of the AI implementation", de: 'Ich verantworte die KI‑Einführung' }, // non-breaking hyphen: the button must not break at "KI-"
  'reg.h_leader': { en: 'The thirty minutes', de: 'Die dreißig Minuten' },
  'reg.book_btn': { en: 'Book the thirty minutes', de: 'Dreißig Minuten buchen' },
  'reg.book_or': { en: 'or leave your details', de: 'oder Daten hinterlassen' },
  'reg.h_ai': { en: 'Request the thirty minutes', de: 'Fragen Sie die dreißig Minuten an' },
  'reg.sub_leader': { en: 'Pick a slot directly, or leave your details and I\'ll arrange it.', de: 'Buchen Sie direkt einen Termin, oder hinterlassen Sie Ihre Daten, und ich vereinbare ihn.' },
  'reg.sub_ai': { en: 'Tell me who you are, and I\'ll get in touch to arrange the thirty minutes.', de: 'Sagen Sie mir, wer Sie sind, und ich melde mich, um die dreißig Minuten zu vereinbaren.' },
  'reg.next_leader_h': { en: 'I\'ll arrange the thirty minutes', de: 'Ich vereinbare die dreißig Minuten' },
  'reg.next_leader_a': { en: 'If you booked a slot, that is it: the invitation is in your calendar. If you left your details: once you have confirmed your email, I\'ll get in touch ', de: 'Wenn Sie einen Termin gebucht haben, war es das: Die Einladung ist in Ihrem Kalender. Wenn Sie Ihre Daten hinterlassen haben, melde ich mich nach der Bestätigung Ihrer E-Mail ' },
  'reg.next_leader_email': { en: 'by email', de: 'per E-Mail' },
  'reg.next_leader_phone': { en: 'by phone', de: 'telefonisch' },
  'reg.next_leader_b': { en: ' and arrange the thirty minutes. The confirmation is there so nobody can register you without your knowledge.', de: ' und vereinbare die dreißig Minuten. Die Bestätigung schützt Sie: Niemand kann Sie ohne Ihr Wissen anmelden.' },
  'reg.npm_sub': { en: 'Needs Node 22 or newer', de: 'Braucht Node 22 oder neuer' },
  'reg.docker_sub': { en: 'Needs Docker Desktop', de: 'Braucht Docker Desktop' },
  /* Install panel (2026-10-07): Windows installer first, Mac coming soon, npm/Docker as other ways */
  'reg.install_h': { en: 'Install the Gateway', de: 'Gateway installieren' },
  'reg.install_b': { en: 'One installer puts the Gateway on the computer where your AI works.', de: 'Ein Installer richtet das Gateway auf dem Rechner ein, auf dem Ihre KI arbeitet.' },
  'reg.it_setup_pre': { en: 'Setting it up for a company? Your IT starts with the ', de: 'Für ein Unternehmen? Ihre IT beginnt mit der ' },
  'reg.it_setup_link': { en: 'setup for IT on GitHub', de: 'Einrichtung für die IT auf GitHub' },
  'reg.it_setup_post': { en: '.', de: '.' },
  'reg.install_more': { en: 'What the Gateway is and what it does →', de: 'Was das Gateway ist und was es tut →' },
  'reg.win_sub': { en: 'Installer (.msi). Your IT signs it before rollout.', de: 'Installer (.msi). Ihre IT signiert ihn vor dem Ausrollen.' },
  'reg.mac_soon': { en: 'The Mac installer is coming soon.', de: 'Der Mac-Installer kommt in Kürze.' },
  'reg.mac_ways': { en: 'You can already use Suveren on a Mac – with npm or Docker.', de: 'Auf dem Mac können Sie Suveren schon jetzt nutzen – mit npm oder Docker.' },
  'reg.other_ways': { en: 'Other ways to install (npm, Docker)', de: 'Andere Installationswege (npm, Docker)' },
  'reg.connect_h': { en: 'Sign in and connect your AI', de: 'Anmelden und KI verbinden' },
  'reg.connect_b': { en: 'The Gateway sits between the AI and your systems. Nothing runs without a mandate and a ticket.', de: 'Das Gateway sitzt zwischen der KI und Ihren Systemen. Ohne Mandat und Ticket läuft nichts.' },
  'close.foot': { en: 'Already have an account?', de: 'Schon registriert?' },
  'close.signin': { en: 'Sign in', de: 'Anmelden' },
};

/** Look up a translation key for a given language. Falls back to EN. */
export function t(key: string, lang: Lang): string {
  const entry = SHARED_T[key];
  if (!entry) return key;
  return entry[lang] ?? entry.en ?? key;
}

/** Convenience: return both languages for a key (useful for hreflang / metadata). */
export function tBoth(key: string): BiLingual {
  return SHARED_T[key] ?? { en: key, de: key };
}
