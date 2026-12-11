// Loads what a test page runs against, as chosen by its query string -- in order,
// and before the rest of the page runs (document.write from a classic script):
//
//   jquery=1.12.4|3.7.1   the jQuery in vendor/ (default 3.7.1)
//   bootstrap=<path>      the package root to take Bootstrap from: run.js serves
//                         this package at / and an unpatched 3.4.1 at /original/
//   build=src|dist        js/<plugin>.js one by one (default), or dist/js/bootstrap.min.js
+function () {
  'use strict';

  var params = {}
  location.search.replace(/[?&]([^=&]+)=([^&]*)/g, function (match, key, value) {
    params[key] = decodeURIComponent(value)
  })

  var here = document.currentScript.src.replace(/[^/]*$/, '')
  var root = (params.bootstrap || '/').replace(/\/?$/, '/')

  function write(src) {
    document.write('<script src="' + src.replace(/"/g, '&quot;') + '"><\/script>')
  }

  window.testLoad = {
    params: params,

    jquery: function () {
      write(here + 'vendor/jquery-' + (params.jquery || '3.7.1') + '.min.js')
    },

    bootstrap: function (plugins) {
      if (params.build === 'dist') {
        write(root + 'dist/js/bootstrap.min.js')
        return
      }
      for (var i = 0; i < plugins.length; i++) {
        write(root + 'js/' + plugins[i] + '.js')
      }
    }
  }
}();
