/** `2026-11-14T10:00:00.000Z` → `2026-11-14 10:00 UTC`. Fixed to UTC so a Report reads the same anywhere. */
export const formatScanTime = (isoTime: string): string => `${isoTime.slice(0, 10)} ${isoTime.slice(11, 16)} UTC`;
