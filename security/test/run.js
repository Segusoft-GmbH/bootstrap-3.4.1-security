#!/usr/bin/env node
// Runs the test pages in headless Chromium (Playwright), with jQuery 1.12.4 and 3.7.1:
//
//   security.html        the CVE fixes and the compat checks around them, against
//                        js/*.js and against dist/js/bootstrap.min.js
//   upstream/index.html  Bootstrap v3.4.1's own QUnit suite, unchanged, against js/*.js
//
//   node security/test/run.js [--original <dir>]
//
// --original <dir> is an unpatched bootstrap@3.4.1 (`npm pack bootstrap@3.4.1`,
// unpacked). security.html then also runs against it, where every CVE test must
// fail and every compat test pass: the proof that the tests catch what they are
// about. And the upstream suite runs against it too, as the baseline for jQuery 3
// (see below).
//
// Needs playwright with its Chromium (`npm install --no-save playwright` and
// `npx playwright install chromium`, or NODE_PATH pointing at an installation).

'use strict';

var fs = require('fs');
var http = require('http');
var path = require('path');

var root = path.resolve(__dirname, '..', '..');

var originalDir = null;
var at = process.argv.indexOf('--original');
if(at !== -1) {
    originalDir = process.argv[at + 1] && path.resolve(process.argv[at + 1]);
    if(!originalDir || !fs.existsSync(path.join(originalDir, 'js', 'tooltip.js'))) {
        console.error('--original needs the directory of an unpacked bootstrap@3.4.1');
        process.exit(2);
    }
}

var TYPES = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8'
};

// this package at /, the original at /original/
function serve(req, res) {
    var url = decodeURIComponent(req.url.split('?')[0]);
    var base = root;
    if(originalDir && url.indexOf('/original/') === 0) {
        base = originalDir;
        url = url.slice('/original'.length);
    }
    var file = path.join(base, path.normalize(url));
    if(file.indexOf(base + path.sep) !== 0 || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
        res.writeHead(404);
        res.end();
        return;
    }
    res.writeHead(200, { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream' });
    fs.createReadStream(file).pipe(res);
}

// Bootstrap 3.4.1's suite was written for jQuery 1.x, and some of it fails with
// jQuery 3 whatever the plugins. With --original those failures are the baseline:
// the patched plugins must fail nothing there that the original passes. Without
// it, the upstream suite must pass outright.
var runs = [];
['1.12.4', '3.7.1'].forEach(function(jquery) {
    if(originalDir)
        runs.push({ page: 'upstream/index.html', bootstrap: '/original/', build: 'src', jquery: jquery, expect: 'baseline' });
    runs.push({ page: 'upstream/index.html', bootstrap: '/', build: 'src', jquery: jquery, expect: originalDir ? 'as-original' : 'pass' });
    runs.push({ page: 'security.html', bootstrap: '/', build: 'src', jquery: jquery, expect: 'pass' });
    runs.push({ page: 'security.html', bootstrap: '/', build: 'dist', jquery: jquery, expect: 'pass' });
    if(originalDir)
        runs.push({ page: 'security.html', bootstrap: '/original/', build: 'src', jquery: jquery, expect: 'vulnerable' });
});

// jQuery version -> the names of the upstream tests that fail on the original
var baseline = {};

function label(run) {
    return run.page + ' [' + (run.bootstrap === '/' ? 'patched' : 'original') + ' ' + run.build +
        ', jQuery ' + run.jquery + ']';
}

// The failures in one run's results: security.html reports per test, upstream
// per failed assertion
function failures(results) {
    var out = [];
    results.tests.forEach(function(t) {
        if(t.failed)
            out.push({ name: t.name, text: 'failed: ' + t.name });
        else if(t.result === false)
            out.push({ name: t.name, text: 'failed: ' + t.name + ' -- ' + (t.actual === undefined && t.expected === undefined ?
                String(t.source || '').split('\n')[0] : 'expected ' + JSON.stringify(t.expected) + ', got ' + JSON.stringify(t.actual)) });
    });
    return out;
}

// [problems] for one run's results
function judge(run, results) {
    if(!results.total)
        return ['no tests ran'];

    if(run.expect === 'baseline') {
        baseline[run.jquery] = failures(results).map(function(f) { return f.name; });
        return [];
    }

    if(run.expect === 'as-original') {
        var known = baseline[run.jquery] || [];
        return failures(results).filter(function(f) {
            return known.indexOf(f.name) === -1;
        }).map(function(f) {
            return f.text + ' (passes on the original)';
        });
    }

    var problems = [];

    if(run.expect === 'pass') {
        problems = failures(results).map(function(f) { return f.text; });
        if(results.failed && !problems.length)
            problems.push(results.failed + ' assertion(s) failed');
        return problems;
    }


    // expect 'vulnerable': the original must show every vulnerability...
    results.tests.forEach(function(t) {
        var exploit = /^CVE-/.test(t.name);
        if(exploit && !t.failed)
            problems.push('not reproduced on the original: ' + t.name);
        if(!exploit && t.failed)
            problems.push('fails on the original too: ' + t.name);
    });
    // ...and there must be some to show
    if(!results.tests.some(function(t) { return /^CVE-/.test(t.name); }))
        problems.push('no CVE tests found');
    return problems;
}

async function main() {
    var playwright = require('playwright');
    var server = http.createServer(serve);
    await new Promise(function(resolve) { server.listen(0, '127.0.0.1', resolve); });
    var origin = 'http://127.0.0.1:' + server.address().port;

    var browser = await playwright.chromium.launch();
    var bad = 0;
    try {
        for(var i = 0; i < runs.length; i++) {
            var run = runs[i];
            var page = await browser.newPage();
            var url = origin + '/security/test/' + run.page + '?jquery=' + run.jquery +
                '&bootstrap=' + encodeURIComponent(run.bootstrap) + '&build=' + run.build;
            var problems;
            var results = null;
            try {
                await page.goto(url);
                await page.waitForFunction('window.global_test_results', null, { timeout: 120000 });
                results = await page.evaluate('window.global_test_results');
                problems = judge(run, results);
            } catch(e) {
                problems = [String(e && e.message || e).split('\n')[0]];
            }
            await page.close();

            var summary = results ? ' (' + results.total + ' assertions, ' + results.failed + ' failed)' : '';
            if(problems.length) {
                bad++;
                console.log('FAIL ' + label(run) + summary);
                problems.forEach(function(p) { console.log('     ' + p); });
            } else {
                var note = {
                    vulnerable: ' -- every CVE reproduced, compat intact',
                    baseline: ' -- the baseline',
                    'as-original': results && results.failed ? ' -- the same failures as the original' : ''
                }[run.expect] || '';
                console.log('ok   ' + label(run) + summary + note);
            }
        }
    } finally {
        await browser.close();
        server.close();
    }

    if(!originalDir)
        console.log('(without --original the tests were not shown to catch the unpatched 3.4.1)');
    process.exit(bad ? 1 : 0);
}

main().catch(function(e) {
    console.error(e);
    process.exit(1);
});
