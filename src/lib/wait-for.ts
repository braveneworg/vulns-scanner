/** Resolves after the given time. Services take it as a default so specs can pass a pause that does not wait. */
export const waitFor = (milliseconds: number): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, milliseconds);
  });
