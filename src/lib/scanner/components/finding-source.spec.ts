import type { ComponentFinding, Finding } from '@/lib/scanner/types/Finding';

import { isServerSoftwareFinding } from './finding-source';

const component = (confidence: ComponentFinding['confidence']): ComponentFinding => ({
  kind: 'component',
  component: 'nginx',
  version: '1.18.0',
  severity: 'High',
  confidence,
  advisories: [],
  sightings: [],
});

const weakness: Finding = {
  kind: 'weakness',
  checkId: 'missing-hsts',
  area: 'Transport',
  title: 'Missing HSTS header',
  severity: 'Medium',
  confidence: 'Confirmed',
  explanation: '',
  remediation: '',
  sightings: [],
};

describe('isServerSoftwareFinding', () => {
  it('is true for a component the Target only announced', () => {
    expect(isServerSoftwareFinding(component('Unconfirmed'))).toBe(true);
  });

  it('is false for a component read from the code the Target served', () => {
    expect(isServerSoftwareFinding(component('Confirmed'))).toBe(false);
  });

  it('is false for a Weakness', () => {
    expect(isServerSoftwareFinding(weakness)).toBe(false);
  });
});
