# A field named `action` hides the form's own `action`

**Date:** 2026-11-27
**Category:** browser

## What happened

`readMarkup` recorded where each form submits to by reading its `action`
property inside the page:

```ts
forms.map((form) => (form as HTMLFormElement).action);
```

A form exposes its fields as properties of the same name, and those win over
its own. WordPress and many other forms carry
`<input type="hidden" name="action" value="…">`, so on such a form
`form.action` is that input. Playwright cannot hand a DOM node back, and
answered with the text `ref: <Node>`. Measured in the scan's Chromium:

```
form.action property : ["https://probe.test/login","ref: <Node>","https://probe.test/search"]
attribute, resolved  : ["https://probe.test/login","https://probe.test/wp-admin/admin-ajax.php", …]
```

Nothing failed. "Form submits over HTTP" simply never saw a form that had a
field named `action`, and had not since the Check was written.

## Why it stayed hidden

The spec's fake forms were `{ action: 'http://…' }`. The fake encoded the same
wrong belief as the code, so the two agreed. This is the case
`testing/mocked-browser-specs-need-a-real-run.md` describes, with one
difference: an ordinary real run would not have shown it either, because the
fixture has to contain the field.

## The rule

- Inside a page, read a form's `action`, `method`, `target`, `id` and `name`
  with `getAttribute`, never as properties. Resolve an address yourself:
  `new URL(form.getAttribute('action') ?? '', form.baseURI)`, guarded by
  `URL.canParse` so one malformed attribute cannot fail the page.
- When a spec fakes a DOM element, give the fake the awkward shape, not the
  convenient one. The fake form in `browser-session.spec.ts` now has a field
  where its `action` property would be, so reading the property fails the spec.
- A value that came back from the page is only an address once it parses as
  one. `ref: <Node>` is a string and passed every type check.
