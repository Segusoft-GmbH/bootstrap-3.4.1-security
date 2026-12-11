// The security fixes of 3.4.1-security, and what must not change around them.
//
// A test's name says what it is, and run.js holds each kind to it:
//   CVE-...:    the vulnerability -- passes here, fails on the original 3.4.1
//   compat:     behaviour the fixes must keep -- passes on both
//
// Every exploit sets window.__bsXss when it runs; a test that sees it set has
// watched the vulnerability work.
$(function () {
  'use strict';

  // An exploit's image has to fail to load and its javascript: URL has to be
  // navigated to before it can be seen to have run (or not)
  var SETTLE = 250

  function noXssAfter(assert, done) {
    setTimeout(function () {
      assert.strictEqual(window.__bsXss, undefined, 'no injected script ran')
      done()
    }, SETTLE)
  }

  // Clicks el natively, so that its href is followed unless a handler prevents
  // it; what the handlers throw is collected instead of failing the test
  function clickCatching(el) {
    var errors = []
    var onerror = window.onerror
    window.onerror = function (message) {
      errors.push(message)
      return true
    }
    try {
      el.click()
    } finally {
      window.onerror = onerror
    }
    return errors
  }

  var saved = {}

  var hooks = {
    beforeEach: function () {
      saved.DOMParser = window.DOMParser
      saved.transition = $.support.transition
      // slides synchronously
      $.support.transition = false
    },
    afterEach: function () {
      window.DOMParser = saved.DOMParser
      $.support.transition = saved.transition
      $('.tooltip, .popover').remove()
      delete window.__bsXss
    }
  }

  // ---------------------------------------------------------------------------
  QUnit.module('tooltip and popover sanitizer (CVE-2025-1647)', hooks)

  QUnit.test('CVE-2025-1647: a tooltip title is sanitized while <img name="implementation"> shadows document.implementation', function (assert) {
    assert.expect(4)
    var done = assert.async()

    $('<img name="implementation" alt="">').appendTo('#qunit-fixture')
    assert.ok(!(document.implementation instanceof DOMImplementation), 'document.implementation is shadowed')

    $('<a href="#">x</a>')
      .attr('title', '<b>bold</b><img src="x" onerror="window.__bsXss = 1">')
      .appendTo('#qunit-fixture')
      .tooltip({ html: true, animation: false })
      .tooltip('show')

    var $inner = $('.tooltip-inner')
    assert.strictEqual($inner.find('b').text(), 'bold', 'allowed markup is kept')
    assert.strictEqual($inner.find('[onerror]').length, 0, 'the event handler attribute is removed')
    noXssAfter(assert, done)
  })

  QUnit.test('CVE-2025-1647: popover content is sanitized while <form name="implementation"> shadows document.implementation', function (assert) {
    assert.expect(4)
    var done = assert.async()

    $('<form name="implementation"></form>').appendTo('#qunit-fixture')
    assert.ok(!(document.implementation instanceof DOMImplementation), 'document.implementation is shadowed')

    $('<a href="#" title="t">x</a>')
      .attr('data-content', '<i>it</i><img src="x" onerror="window.__bsXss = 2">')
      .appendTo('#qunit-fixture')
      .popover({ html: true, animation: false })
      .popover('show')

    var $content = $('.popover-content')
    assert.strictEqual($content.find('i').text(), 'it', 'allowed markup is kept')
    assert.strictEqual($content.find('[onerror]').length, 0, 'the event handler attribute is removed')
    noXssAfter(assert, done)
  })

  QUnit.test('CVE-2025-1647: with no DOMParser and a shadowed document.implementation nothing unsanitized goes in', function (assert) {
    assert.expect(3)
    var done = assert.async()

    window.DOMParser = undefined
    $('<img name="implementation" alt="">').appendTo('#qunit-fixture')

    var $a = $('<a href="#">x</a>')
      .attr('title', '<img src="x" onerror="window.__bsXss = 3">')
      .appendTo('#qunit-fixture')

    assert.throws(function () {
      $a.tooltip({ html: true, animation: false }).tooltip('show')
    }, /cannot sanitize/, 'the tooltip refuses')
    assert.strictEqual($('.tooltip img').length, 0, 'no element is created')
    noXssAfter(assert, done)
  })

  QUnit.test('compat: markup with a named element in it is sanitized as usual', function (assert) {
    assert.expect(3)

    $('<a href="#">x</a>')
      .attr('title', '<img name="body" alt=""><b onclick="window.__bsXss = 4">kept</b>')
      .appendTo('#qunit-fixture')
      .tooltip({ html: true, animation: false })
      .tooltip('show')

    var $inner = $('.tooltip-inner')
    assert.strictEqual($inner.find('b').text(), 'kept', 'the content is there')
    assert.strictEqual($inner.find('[onclick]').length, 0, 'and sanitized')
    assert.strictEqual($inner.find('img[name]').length, 0, 'name is not an allowed attribute')
  })

  QUnit.test('compat: with no DOMParser and a shadowed document.implementation a sanitizeFn still works', function (assert) {
    assert.expect(1)

    window.DOMParser = undefined
    $('<img name="implementation" alt="">').appendTo('#qunit-fixture')

    $('<a href="#">x</a>')
      .attr('title', 'plain')
      .appendTo('#qunit-fixture')
      .tooltip({ html: true, animation: false, sanitizeFn: function (html) { return html } })
      .tooltip('show')

    assert.strictEqual($('.tooltip-inner').text(), 'plain')
  })

  QUnit.test('compat: unsafe markup is removed and safe markup kept', function (assert) {
    assert.expect(6)
    var done = assert.async()

    $('<a href="#">x</a>')
      .attr('title', '<b>b</b><a href="javascript:void(window.__bsXss = 5)">l</a><a href="https://example.com/">ok</a>' +
        '<script>window.__bsXss = 5<\/script><img src="x" onerror="window.__bsXss = 5"><svg onload="window.__bsXss = 5"></svg>')
      .appendTo('#qunit-fixture')
      .tooltip({ html: true, animation: false })
      .tooltip('show')

    var $inner = $('.tooltip-inner')
    assert.strictEqual($inner.find('b').text(), 'b', 'allowed element kept')
    assert.strictEqual($inner.find('a:not([href])').text(), 'l', 'javascript: href removed')
    assert.strictEqual($inner.find('a[href="https://example.com/"]').text(), 'ok', 'safe href kept')
    assert.strictEqual($inner.find('script, svg').length, 0, 'disallowed elements removed')
    assert.strictEqual($inner.find('img').length === 1 && $inner.find('img[onerror]').length === 0, true, 'img kept without onerror')
    noXssAfter(assert, done)
  })

  QUnit.test('compat: without DOMParser the real document.implementation is used', function (assert) {
    assert.expect(3)
    var done = assert.async()

    window.DOMParser = undefined

    $('<a href="#">x</a>')
      .attr('title', '<b>b</b><img src="x" onerror="window.__bsXss = 6">')
      .appendTo('#qunit-fixture')
      .tooltip({ html: true, animation: false })
      .tooltip('show')

    var $inner = $('.tooltip-inner')
    assert.strictEqual($inner.find('b').text(), 'b', 'allowed markup is kept')
    assert.strictEqual($inner.find('[onerror]').length, 0, 'the event handler attribute is removed')
    noXssAfter(assert, done)
  })

  QUnit.test('compat: a custom sanitizeFn is used as before', function (assert) {
    assert.expect(1)

    $('<a href="#">x</a>')
      .attr('title', '<b>b</b>')
      .appendTo('#qunit-fixture')
      .tooltip({
        html: true,
        animation: false,
        sanitizeFn: function (html) { return html.replace(/b>/g, 'i>') }
      })
      .tooltip('show')

    assert.strictEqual($('.tooltip-inner i').text(), 'b')
  })

  QUnit.test('compat: popover content from a function returning elements is appended as it is', function (assert) {
    assert.expect(3)

    // a common pattern: the content is a rendered view's element
    var $view = $('<div class="user-status"><button class="btn" onclick="void 0">Status</button></div>')

    $('<a href="#">x</a>')
      .appendTo('#qunit-fixture')
      .popover({
        html: true,
        animation: false,
        title: 'Sender <b>info</b>',
        content: function () { return $view }
      })
      .popover('show')

    assert.strictEqual($('.popover-title b').text(), 'info', 'the title is sanitized HTML')
    assert.ok($('.popover-content .user-status')[0] === $view[0], 'the very element is in the popover')
    assert.strictEqual($view.find('[onclick]').length, 1, 'and left untouched')
  })

  QUnit.test('compat: a tooltip without html shows its title as text', function (assert) {
    assert.expect(1)

    $('<a href="#">x</a>')
      .attr('title', '<b>b</b>')
      .appendTo('#qunit-fixture')
      .tooltip({ animation: false })
      .tooltip('show')

    assert.strictEqual($('.tooltip-inner').text(), '<b>b</b>')
  })

  // ---------------------------------------------------------------------------
  QUnit.module('button state texts (CVE-2024-6485)', hooks)

  // setState() changes the text in a timeout of its own
  function afterState(fn) {
    setTimeout(fn, 0)
  }

  QUnit.test('CVE-2024-6485: data-loading-text is inserted as text, not HTML', function (assert) {
    assert.expect(3)
    var done = assert.async()
    var payload = '<img src="x" onerror="window.__bsXss = 10">'

    var $btn = $('<button class="btn">mdo</button>')
      .attr('data-loading-text', payload)
      .appendTo('#qunit-fixture')
      .button('loading')

    afterState(function () {
      assert.strictEqual($btn.find('img').length, 0, 'no element is created')
      assert.strictEqual($btn.text(), payload, 'the attribute shows as text')
      noXssAfter(assert, done)
    })
  })

  QUnit.test('CVE-2024-6485: a custom state\'s data-*-text is text too', function (assert) {
    assert.expect(2)
    var done = assert.async()

    var $btn = $('<button class="btn">mdo</button>')
      .attr('data-complete-text', '<img src="x" onerror="window.__bsXss = 11">')
      .appendTo('#qunit-fixture')
      .button('complete')

    afterState(function () {
      assert.strictEqual($btn.find('img').length, 0, 'no element is created')
      noXssAfter(assert, done)
    })
  })

  QUnit.test('CVE-2024-6485: a data-reset-text attribute is text too', function (assert) {
    assert.expect(2)
    var done = assert.async()

    var $btn = $('<button class="btn" data-loading-text="wait">mdo</button>')
      .attr('data-reset-text', '<img src="x" onerror="window.__bsXss = 12">')
      .appendTo('#qunit-fixture')
      .button('loading')

    afterState(function () {
      $btn.button('reset')
      afterState(function () {
        assert.strictEqual($btn.find('img').length, 0, 'no element is created')
        noXssAfter(assert, done)
      })
    })
  })

  QUnit.test('compat: reset puts the button\'s own markup back', function (assert) {
    assert.expect(4)
    var done = assert.async()

    var $btn = $('<button class="btn" data-loading-text="Saving"><span class="glyphicon glyphicon-ok"></span> Save</button>')
      .appendTo('#qunit-fixture')
      .button('loading')

    afterState(function () {
      assert.strictEqual($btn.text(), 'Saving', 'loading text')
      assert.ok($btn.prop('disabled'), 'disabled while loading')
      $btn.button('reset')
      afterState(function () {
        assert.strictEqual($btn.find('span.glyphicon-ok').length, 1, 'the icon is an element again')
        assert.ok(!$btn.prop('disabled'), 'enabled again')
        done()
      })
    })
  })

  QUnit.test('compat: loadingText from the JavaScript options may contain HTML', function (assert) {
    assert.expect(1)
    var done = assert.async()

    var $btn = $('<button class="btn">mdo</button>')
      .appendTo('#qunit-fixture')
      .button({ loadingText: '<i class="spinner"></i> wait' })
      .button('loading')

    afterState(function () {
      assert.strictEqual($btn.find('i.spinner').length, 1)
      done()
    })
  })

  QUnit.test('compat: an input button gets its state text as value', function (assert) {
    assert.expect(2)
    var done = assert.async()

    var $input = $('<input type="button" class="btn" value="Go">')
      .attr('data-loading-text', '<b>x</b>')
      .appendTo('#qunit-fixture')
      .button('loading')

    afterState(function () {
      assert.strictEqual($input.val(), '<b>x</b>', 'loading text as value')
      $input.button('reset')
      afterState(function () {
        assert.strictEqual($input.val(), 'Go', 'value restored')
        done()
      })
    })
  })

  // ---------------------------------------------------------------------------
  QUnit.module('carousel slide controls (CVE-2024-6484)', hooks)

  QUnit.test('CVE-2024-6484: a slide control whose href is a javascript: URL does not run it', function (assert) {
    assert.expect(1)
    var done = assert.async()

    var a = $('<a data-slide="next">next</a>')
      .attr('href', 'javascript:void(window.__bsXss = 20)')
      .appendTo('#qunit-fixture')[0]

    // $(document).find() throws on that href; in 3.4.1 the click then goes on to it
    clickCatching(a)
    noXssAfter(assert, done)
  })

  QUnit.test('CVE-2024-6484: a slide control that controls no carousel does not follow its href', function (assert) {
    assert.expect(1)
    var done = assert.async()

    var a = $('<a data-slide="next" data-target="#no-such-carousel">next</a>')
      .attr('href', 'javascript:void(window.__bsXss = 21)')
      .appendTo('#qunit-fixture')[0]

    clickCatching(a)
    noXssAfter(assert, done)
  })

  QUnit.test('CVE-2024-6484: a slide control does not follow its href when the slide action throws', function (assert) {
    assert.expect(2)
    var done = assert.async()

    $('<div id="cve-carousel" class="carousel"><div class="carousel-inner">' +
      '<div class="item active">a</div><div class="item">b</div></div></div>').appendTo('#qunit-fixture')
    var a = $('<a data-slide="no-such-action">x</a>')
      .attr('href', 'javascript:void(window.__bsXss = 22)//#cve-carousel')
      .appendTo('#qunit-fixture')[0]

    assert.ok(clickCatching(a).length > 0, 'the slide action threw')
    noXssAfter(assert, done)
  })

  QUnit.test('compat: slide controls still slide', function (assert) {
    assert.expect(3)

    var $carousel = $('<div id="compat-carousel" class="carousel"><div class="carousel-inner">' +
      '<div class="item active">a</div><div class="item">b</div><div class="item">c</div></div></div>')
      .appendTo('#qunit-fixture')
    var $next = $('<a href="#compat-carousel" data-slide="next">next</a>').appendTo('#qunit-fixture')
    var $to = $('<a data-target="#compat-carousel" data-slide-to="0">first</a>').appendTo('#qunit-fixture')

    var errors = clickCatching($next[0])
    assert.strictEqual($carousel.find('.item.active').text(), 'b', 'data-slide="next" moved on')
    errors = errors.concat(clickCatching($to[0]))
    assert.strictEqual($carousel.find('.item.active').text(), 'a', 'data-slide-to="0" went back')
    assert.deepEqual(errors, [], 'no errors')
    $carousel.carousel('pause')
  })
})
