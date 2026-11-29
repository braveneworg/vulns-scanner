/**
 * The two ways a Passive Scan identifies a Detected Component: from the code
 * the Target served, or from a version the Target reported about itself. The
 * second is a claim, not an observation: it may be patched without the number
 * changing, incomplete, or false.
 */
export const IDENTIFICATIONS = ['served-code', 'self-report'] as const;

export type Identification = (typeof IDENTIFICATIONS)[number];
