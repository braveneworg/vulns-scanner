import type { ComponentFinding, Finding } from '@/lib/scanner/types/Finding';

/**
 * True for a component Finding that rests on server software a Target
 * announced, rather than on code the scan read. Those are the only component
 * Findings that are Unconfirmed (ADR 0004), so Confidence is what tells the
 * two apart; this is the one place that says so.
 */
export const isServerSoftwareFinding = (finding: Finding): finding is ComponentFinding =>
  finding.kind === 'component' && finding.confidence === 'Unconfirmed';
