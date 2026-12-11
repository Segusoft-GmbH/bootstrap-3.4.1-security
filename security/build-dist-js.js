#!/usr/bin/env node
// Rebuilds dist/js/bootstrap.js and dist/js/bootstrap.min.js from js/*.js, the
// way Bootstrap's own Gruntfile does (concat + uglify, same order, same options),
// without the docs/jekyll/karma tool chain that Gruntfile needs.
//
//   node security/build-dist-js.js            write both files
//   node security/build-dist-js.js --check    exit 1 if they are not up to date
//
// Run from the package root. Needs uglify-js 3.4.9 (`npm install --no-save
// uglify-js@3.4.9`, or NODE_PATH pointing at one): it is the release 3.4.1 was
// built with, and with it a rebuild of the unpatched sources is byte-identical to
// the original dist/js -- so the only differences in ours are the patches. A later
// uglify-js works too, it just minifies differently.

'use strict';

var fs = require('fs');
var path = require('path');

var root = path.resolve(__dirname, '..');
var pkg = require(path.join(root, 'package.json'));
var configBridge = require(path.join(root, 'grunt', 'configBridge.json'));

// Gruntfile.js, concat.core.src -- the order is the dependency order
var SOURCES = [
    'js/transition.js',
    'js/alert.js',
    'js/button.js',
    'js/carousel.js',
    'js/collapse.js',
    'js/dropdown.js',
    'js/modal.js',
    'js/tooltip.js',
    'js/popover.js',
    'js/scrollspy.js',
    'js/tab.js',
    'js/affix.js'
];

// The CVEs patched in js/*.js, named in the banner so that a built file says what
// it is. Keep in step with SECURITY-PATCHES.md.
var PATCHED = ['CVE-2024-6484', 'CVE-2024-6485', 'CVE-2025-1647'];

// Gruntfile.js, banner, plus the patch line. The year is the one 3.4.1 was
// released with, not today's, so that a rebuild of unchanged sources (and
// PATCHED emptied) is byte-identical to the original.
var banner = '/*!\n' +
    ' * Bootstrap v' + pkg.version + ' (' + pkg.homepage + ')\n' +
    ' * Copyright 2011-2019 ' + pkg.author + '\n' +
    ' * Licensed under the ' + pkg.license + ' license\n' +
    (PATCHED.length ? ' * Security patches: ' + PATCHED.join(', ') + ' (SECURITY-PATCHES.md)\n' : '') +
    ' */\n';

function concat() {
    // grunt-contrib-concat: banner, then the sources joined with the default
    // separator (grunt.util.linefeed)
    var head = banner + '\n' +
        configBridge.config.jqueryCheck.join('\n') + '\n' +
        configBridge.config.jqueryVersionCheck.join('\n');
    return head + SOURCES.map(function(file) {
        return fs.readFileSync(path.join(root, file), 'utf8');
    }).join('\n');
}

function minify(code) {
    var UglifyJS = require('uglify-js');
    // Gruntfile.js, uglify.options
    var result = UglifyJS.minify(code, {
        compress: true,
        mangle: true,
        ie8: true,
        output: {
            comments: /^!|@preserve|@license|@cc_on/i
        }
    });
    if(result.error)
        throw result.error;
    return result.code;
}

var outputs = {};
outputs['dist/js/bootstrap.js'] = concat();
outputs['dist/js/bootstrap.min.js'] = minify(outputs['dist/js/bootstrap.js']);

var check = process.argv.indexOf('--check') !== -1;
var stale = [];

Object.keys(outputs).forEach(function(file) {
    var target = path.join(root, file);
    var current = fs.existsSync(target) ? fs.readFileSync(target, 'utf8') : null;
    if(current === outputs[file])
        return;
    stale.push(file);
    if(!check)
        fs.writeFileSync(target, outputs[file]);
});

if(check && stale.length) {
    console.error('out of date: ' + stale.join(', ') + ' -- run node security/build-dist-js.js');
    process.exit(1);
}
console.log(check ? 'dist/js is up to date' : (stale.length ? 'wrote ' + stale.join(', ') : 'nothing to do'));
