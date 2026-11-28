import 'server-only';

/**
 * An NVD API key is optional: it only raises the rate limit, and a lookup must
 * work without one. When set it is a secret, so it lives in the environment
 * and is read only here.
 */
export const nvdApiKey = (): string | undefined => {
  const key = process.env.NVD_API_KEY?.trim();

  return key === undefined || key === '' ? undefined : key;
};
