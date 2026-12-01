/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

/**
 * Reads the parts of a page's own HTML that a visitor does not read: every
 * tag with its attributes, every comment, and the text of every script written
 * into the page. That is where a credential or unsafe code hides — a comment
 * left in a template, a hidden field, a settings object in an attribute.
 *
 * The text a visitor does read is left out on purpose. A page that shows a
 * private key in a tutorial has not leaked one, and reporting it would bury
 * the real ones.
 *
 * It runs inside the Scanned Page, not in this process, so it must stand
 * alone: no imports, no outer variables. Attribute values are written as the
 * page holds them, not escaped for HTML, because the result is matched against
 * patterns and never shown as markup. What a `<template>` holds is not walked.
 *
 * Answers null when what it read is longer than `maxLength`, without building
 * the rest.
 */
export const readUnseenSource = (maxLength: number): string | null => {
  const walker = document.createTreeWalker(document, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_COMMENT);
  const parts: string[] = [];
  // Each part is followed by a line break, except the last.
  let length = -1;

  for (let node = walker.nextNode(); node !== null && length <= maxLength; node = walker.nextNode()) {
    const part =
      node instanceof Element
        ? `<${node.localName}${Array.from(node.attributes, ({ name, value }) => ` ${name}="${value}"`).join('')}>${
            node.localName === 'script' ? node.textContent : ''
          }`
        : `<!--${node.nodeValue}-->`;

    parts.push(part);
    length += part.length + 1;
  }

  return length > maxLength ? null : parts.join('\n');
};
