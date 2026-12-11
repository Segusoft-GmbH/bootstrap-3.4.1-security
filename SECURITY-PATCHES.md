# Bootstrap 3.4.1-security

Bootstrap 3.4.1 with fixes for the CVEs known against it. Bootstrap 3 has been
end-of-life since 2019 and gets no upstream fixes, so these are applied here.

It is a drop-in replacement: the package is still called `bootstrap`, `main`,
`style` and `less` are unchanged, and so are the CSS, LESS, fonts and the
plugins' `VERSION` constants (`'3.4.1'`, for code that checks them). Only three
plugins change: `button.js`, `carousel.js`, `tooltip.js` (popovers use the
tooltip's sanitizer), plus `dist/js/bootstrap.js` and `bootstrap.min.js` built
from them.

The base is the npm tarball of `bootstrap@3.4.1`, integrity
`sha512-yN5oZVmRCwe5aKwzRj6736nSmKDX7pLYwsXiCj/EYmo16hODaBiT4En5btW/jhBF/seV+XMx3aYwukYC3A49DA==`
(its `js/*.js` are identical to the `v3.4.1` tag on GitHub).

## The CVEs

| CVE | Advisory | Plugin | Severity | Status |
|---|---|---|---|---|
| [CVE-2025-1647](https://nvd.nist.gov/vuln/detail/CVE-2025-1647) | [GHSA-q58r-hwc8-rm9j](https://github.com/advisories/GHSA-q58r-hwc8-rm9j) | tooltip, popover | medium (CVSS 3.1: 5.6) | fixed |
| [CVE-2024-6485](https://nvd.nist.gov/vuln/detail/CVE-2024-6485) | [GHSA-vxmc-5x29-h64v](https://github.com/advisories/GHSA-vxmc-5x29-h64v) | button | medium (CVSS 3.1: 6.4) | fixed |
| [CVE-2024-6484](https://nvd.nist.gov/vuln/detail/CVE-2024-6484) | [GHSA-9mvj-f7w8-pvh2](https://github.com/advisories/GHSA-9mvj-f7w8-pvh2) (withdrawn) | carousel | -- | CVE rejected in 2025; fixed anyway, since scanners still report it |

The older Bootstrap 3 CVEs (CVE-2018-14040, -14041, -14042, CVE-2018-20676,
-20677, CVE-2019-8331) were already fixed in 3.4.0/3.4.1.

### CVE-2025-1647: tooltip and popover sanitizer skipped through DOM clobbering

**What was wrong.** With `html: true`, the title (and a popover's content) is
sanitized in a document from `document.implementation.createHTMLDocument()`. A
named element anywhere in the page, such as `<img name="implementation">` or
`<form name="implementation">`, shadows `document.implementation`. 3.4.1 took
that to mean "old browser" and returned the markup **unsanitized**. Anyone able
to put such an element on the page (a sanitizer that allows `name`) and to
influence a tooltip's content got script execution.

**The fix** (`js/tooltip.js`, `sanitizeHtml()`):
- The inert document comes from `window.DOMParser`. It is an own property of
  `window`, which named elements cannot shadow.
- `document.implementation` is only a fallback, for browsers without text/html
  in DOMParser (IE 9), and only when it is a real `DOMImplementation`.
- If neither is available, sanitizing **throws** instead of passing the markup
  through. That happens in IE 8, or where `document.implementation` is shadowed
  and there is no DOMParser. A `sanitizeFn`, or `sanitize: false` for trusted
  markup, still works there.

**Behaviour change.** None in any browser with DOMParser text/html (all current
ones, IE 10+). In IE 8/9 with a shadowed `document.implementation`, a tooltip
that 3.4.1 would have left unsanitized now throws.

### CVE-2024-6485: button `data-loading-text` inserted as HTML

**What was wrong.** `$(btn).button('loading')`, and any other state, took the
text from the element's `data-loading-text` (`data-<state>-text`) attribute and
inserted it with `.html()`. Markup in that attribute ran as script.

**The fix** (`js/button.js`, `setState()`):
- State text from a `data-*-text` attribute is inserted with `.text()`, never
  parsed as HTML. That includes `data-reset-text`.
- `reset` still restores the button's own original markup as HTML (an icon in
  the button survives a loading state). The markup was taken from the element
  itself, so it is not new input.
- State text passed as a JavaScript option, e.g.
  `$(btn).button({ loadingText: '...' })`, is the page's own code and is
  still HTML.
- `<input>` buttons are unchanged: the text was always set as their value.

Debian's patch for this CVE escapes *every* state text, including the saved
original markup, so after `reset` a button with an icon shows its HTML as
text. This fix does not do that.

**Behaviour change / migration.** HTML in a `data-*-text` attribute now shows
as text. Pages that used it for a spinner, e.g.
`data-loading-text="<i class='fa fa-spin ...'></i> Saving"`, pass it as an
option instead:

```js
$('#save').button({ loadingText: '<i class="fa fa-spin fa-circle-o-notch"></i> Saving' })
$('#save').button('loading')
```

### CVE-2024-6484: carousel slide controls followed their `href`

**What was wrong.** A `data-slide` / `data-slide-to` control prevented its
default action only at the very end of the click handler. So the link's own
`href`, including a `javascript:` URL, was followed in three cases:
- the control pointed at no carousel;
- the `href` was no selector, so `$(document).find(href)` threw;
- the slide action threw.

The CVE was rejected, on the grounds that a `javascript:` link runs when
clicked anyway. It is fixed here because scanners still report it, and the fix
costs nothing.

**The fix** (`js/carousel.js`, the data-api click handler): `preventDefault()`
is the first thing the handler does. Debian's patch (`return false` when the
target is no carousel) misses the case of the throwing lookup. The tests here
cover all three cases.

**Behaviour change.** A `data-slide`/`data-slide-to` element that controls no
carousel no longer follows its `href`.

## Not changed, worth knowing

- **Modal `remote`** (deprecated since 3.3, removed in 4) is not a CVE and is
  unchanged. A `data-toggle="modal"` link whose `href` has no `#`, or a
  `data-remote` attribute, makes the modal `.load()` that URL, which runs the
  scripts in the response. Untrusted markup must not be able to carry
  `data-toggle`, `data-target` or `data-remote`. A sanitizer that allows no
  `data-*` attributes at all (DOMPurify: `ALLOW_DATA_ATTR: false`) rules it out.
- The tooltip sanitizer's whitelist and URL patterns are 3.4.1's.
- **Scanners.** Tools that match on the package name and a version below 4.0.0
  may still report these advisories for `3.4.1-security`, as they do for
  Debian's patched builds. Suppress them with the advisory IDs above once you
  have checked that this package is the one installed.

## Verifying

From the package root:

```sh
# the dist files are js/*.js concatenated and minified exactly as Bootstrap's
# Gruntfile does it; with uglify-js 3.4.9, the unpatched sources rebuild
# byte-identically to the original dist/js
npm install --no-save uglify-js@3.4.9
node security/build-dist-js.js --check     # or without --check to rebuild

# the tests, in headless Chromium, with jQuery 1.12.4 and 3.7.1
npm install --no-save playwright && npx playwright install chromium
npm pack bootstrap@3.4.1 && mkdir -p /tmp/bs-orig && tar xzf bootstrap-3.4.1.tgz -C /tmp/bs-orig
node security/test/run.js --original /tmp/bs-orig/package
```

`security/test/run.js` runs:
- `security/test/security.html`: an exploit test per CVE, plus compat tests
  for what must not change. The tests run against `js/*.js` and against
  `dist/js/bootstrap.min.js`.
- `security/test/upstream/`: Bootstrap v3.4.1's own QUnit suite, unchanged
  except for how it loads its scripts.

With `--original`, both also run against the unpatched 3.4.1:
- On the original, every CVE test must **fail** (the exploit runs) and every
  compat test must pass. This proves the tests detect what they claim to.
- The upstream suite passes in full (483 assertions) with jQuery 1.12.4, the
  version it was written for. With jQuery 3 it has 12 failing assertions
  (carousel, collapse, scrollspy) on the original as well. The patched plugins
  must fail exactly those and nothing else.

The vendored jQuery 1.12.4 and QUnit are test-only. They are not part of the
npm package (see `files` in package.json).

`security/bootstrap-3.4.1-security.patch` is the change to `js/*.js` as one
diff against the original, for review or for `patch-package`-style use.

## References

- HeroDevs, [CVE-2025-1647](https://www.herodevs.com/vulnerability-directory/cve-2025-1647),
  [CVE-2024-6485](https://www.herodevs.com/vulnerability-directory/cve-2024-6485),
  [CVE-2024-6484](https://www.herodevs.com/vulnerability-directory/cve-2024-6484)
- Debian's patches: [salsa.debian.org/js-team/twitter-bootstrap3](https://salsa.debian.org/js-team/twitter-bootstrap3/-/tree/master/debian/patches);
  Ubuntu [USN-7556-1](https://lists.ubuntu.com/archives/ubuntu-security-announce/2025-June/009436.html)
