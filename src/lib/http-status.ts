/** The HTTP status codes this app answers with or reads, by name. */
export const HTTP_STATUS = {
  ok: 200,
  noContent: 204,
  multipleChoices: 300,
  badRequest: 400,
  notFound: 404,
  internalServerError: 500,
} as const;

/** 2xx: the request was answered. */
export const isSuccessStatus = (status: number): boolean =>
  status >= HTTP_STATUS.ok && status < HTTP_STATUS.multipleChoices;

/** 3xx: the answer points somewhere else. */
export const isRedirectStatus = (status: number): boolean =>
  status >= HTTP_STATUS.multipleChoices && status < HTTP_STATUS.badRequest;

/** 4xx: the request was understood and declined. */
export const isClientErrorStatus = (status: number): boolean =>
  status >= HTTP_STATUS.badRequest && status < HTTP_STATUS.internalServerError;
