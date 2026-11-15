import type { RobotsFile } from './RobotsFile';

/** `not-read` is for a scan that stopped before it reached the point of following links. */
export type RobotsFileStatus = RobotsFile['status'] | 'not-read';
