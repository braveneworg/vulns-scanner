/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

/**
 * Where each form submits to. It runs inside the Scanned Page, not in
 * this process, so it must stand alone: no imports, no outer variables.
 * A form's `action` property cannot be trusted for this: a field named
 * `action`, which many forms have, takes its place. The attribute is read
 * instead and resolved as the browser would; a form with none submits to the
 * page's own address.
 */
export const submitAddresses = (forms: (SVGElement | HTMLElement)[]): string[] =>
  forms.flatMap((form) => {
    const action = form.getAttribute('action') ?? '';

    return URL.canParse(action, form.baseURI) ? [new URL(action, form.baseURI).href] : [];
  });
