/**
 * What came back when the scan asked for the Target's robots.txt. `missing`
 * means the Target has none and asks nothing; `unavailable` means it could not
 * be read, so the scan cannot know what the Target asks.
 */
export type RobotsFile = { status: 'found'; text: string } | { status: 'missing' } | { status: 'unavailable' };
