/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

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
