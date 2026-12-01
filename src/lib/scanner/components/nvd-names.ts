/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { DetectedComponent } from '@/lib/scanner/types/DetectedComponent';
import type { Identification } from '@/lib/scanner/types/Identification';

/**
 * The vendor and product the NVD files front-end software under, by the name
 * the Retire.js data detects it by. Each was read from the NVD's own entry for
 * a CVE the Retire.js data names: the newest one the NVD had analysed, on
 * 2026-11-28.
 *
 * - The NVD's names change over time (`dojotoolkit` to `linuxfoundation`,
 *   `zeit` to `vercel`, `angularjs:angularjs` to `angularjs:angular.js`), and
 *   only the one its newest entries use is asked. Entries filed under an
 *   older name are older, and the Retire.js data names most of those CVEs.
 * - A part of a product the NVD files as a whole is left out: jQuery UI's
 *   dialog and tooltip, and `react-dom`, whose version is always React's.
 *   Asking about a part would list every Advisory for the whole product
 *   against it, including those for parts the Target never loaded.
 * - Software the NVD files under per-module names (CKEditor 5) or under
 *   another product (pdf.js, as Firefox), or for which it had analysed no
 *   entry (Vue), has no entry here: there is no one name to ask by.
 */
export const NVD_PRODUCTS: ReadonlyMap<string, string> = new Map([
  ['@angular/core', 'angular:angular'],
  ['angularjs', 'angularjs:angular.js'],
  ['axios', 'axios:axios'],
  ['backbone.js', 'backbone_project:backbone'],
  ['blueimp-file-upload', 'jquery_file_upload_project:jquery_file_upload'],
  ['bootstrap', 'getbootstrap:bootstrap'],
  ['bootstrap-select', 'snapappointments:bootstrap-select'],
  ['chart.js', 'chartjs:chart.js'],
  ['ckeditor', 'ckeditor:ckeditor'],
  ['dojo', 'linuxfoundation:dojo'],
  ['dojox', 'linuxfoundation:dojox'],
  ['DOMPurify', 'cure53:dompurify'],
  ['DWR', 'directwebremoting:direct_web_remoting'],
  ['easyXDM', 'easyxdm:easyxdm'],
  ['echarts', 'apache:echarts'],
  ['ember', 'emberjs:ember.js'],
  ['ExtJS', 'sencha:ext_js'],
  ['froala', 'froala:froala_editor'],
  ['handlebars', 'handlebarsjs:handlebars'],
  ['highcharts', 'highcharts:highcharts'],
  ['highlightjs', 'highlightjs:highlight.js'],
  ['jPlayer', 'happyworm:jplayer'],
  ['jquery', 'jquery:jquery'],
  ['jquery-deparam', 'acemetrix:jquery-deparam'],
  ['jquery-ui', 'jqueryui:jquery_ui'],
  ['jquery-validation', 'jqueryvalidation:jquery_validation'],
  ['jquery.datatables', 'datatables:datatables.net'],
  ['jquery.prettyPhoto', 'no-margin-for-errors:prettyphoto'],
  ['jquery.terminal', 'jquery.terminal_project:jquery.terminal'],
  ['jszip', 'jszip_project:jszip'],
  ['knockout', 'knockoutjs:knockout'],
  ['lodash', 'lodash:lodash'],
  ['markdown-it', 'markdown-it_project:markdown-it'],
  ['marked', 'marked_project:marked'],
  ['mathjax', 'mathjax:mathjax'],
  ['moment.js', 'momentjs:moment'],
  ['mootools', 'mootools:mootools'],
  ['mustache.js', 'mustache.js_project:mustache.js'],
  ['nextjs', 'vercel:next.js'],
  ['plupload', 'tiny:plupload'],
  ['protobufjs', 'protobufjs_project:protobufjs'],
  ['prototypejs', 'prototypejs:prototype'],
  ['quill', 'slab:quill'],
  ['react', 'facebook:react'],
  ['select2', 'select2:select2'],
  ['svelte', 'svelte:svelte'],
  ['swiper', 'swiperjs:swiper'],
  ['tableexport.jquery.plugin', 'tableexport.jquery.plugin_project:tableexport.jquery.plugin'],
  ['threejs', 'three_project:three'],
  ['tinyMCE', 'tiny:tinymce'],
  ['ua-parser-js', 'ua-parser-js_project:ua-parser-js'],
  ['underscore.js', 'underscorejs:underscore'],
  ['video.js', 'videojs:video.js'],
  ['YUI', 'yahoo:yui'],
  ['zrender', 'baidu:zrender'],
]);

/**
 * The vendor and product the NVD files a component under when the Target
 * reported it about itself, by the name it is given then (`from-self-report.ts`).
 */
export const NVD_REPORTED_PRODUCTS: ReadonlyMap<string, string> = new Map([
  ['Apache HTTP Server', 'apache:http_server'],
  ['nginx', 'f5:nginx'],
  ['OpenResty', 'openresty:openresty'],
  ['Microsoft IIS', 'microsoft:internet_information_services'],
  ['PHP', 'php:php'],
  ['OpenSSL', 'openssl:openssl'],
  ['Python', 'python:python'],
]);

/** Real versions have three or four parts; one with more than eight is not worth sending. */
const MAX_VERSION_PARTS = 8;
const NUMBER = /^\d{1,9}$/;
/** The last part of a version a Target reports about itself may end in one letter, as OpenSSL's do (`1.1.1f`). */
const NUMBER_AND_LETTER = /^\d{1,9}[a-z]?$/;

/**
 * A version the NVD can be asked about by name: numbers and dots, and for a
 * version the Target reported, one letter at the end. A pre-release or build
 * suffix (`3.0.0-rc1`) is written differently in a CPE name, so such a
 * version is not asked about rather than asked about wrongly.
 */
const isPlainVersion = (version: string, identifiedFrom: Identification): boolean => {
  const parts = version.split('.');
  const lastPart = identifiedFrom === 'self-report' ? NUMBER_AND_LETTER : NUMBER;

  return (
    parts.length <= MAX_VERSION_PARTS &&
    parts.every((part, index) => (index === parts.length - 1 ? lastPart : NUMBER).test(part))
  );
};

/**
 * The CPE name the NVD files this component and version under, or null when
 * the scanner knows none. The version comes from the Target, or from a saved
 * result, so it is checked to be plain before it goes into the name.
 */
export const cpeNameOf = ({
  name,
  version,
  identifiedFrom,
}: Pick<DetectedComponent, 'name' | 'version' | 'identifiedFrom'>): string | null => {
  // Which table names a component depends on how it was identified: the two kinds of name never mix.
  const product = (identifiedFrom === 'self-report' ? NVD_REPORTED_PRODUCTS : NVD_PRODUCTS).get(name);

  return product === undefined || !isPlainVersion(version, identifiedFrom)
    ? null
    : `cpe:2.3:a:${product}:${version}:*:*:*:*:*:*:*`;
};
