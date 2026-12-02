// veho Web UI (.specs/veho-webui.md §5; from ligo): attaches the session's CSRF token to every htmx
// request and shows a banner for server errors, which htmx does not swap.
// DOM APIs and textContent only, never an HTML sink.
(function () {
  'use strict';

  function csrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute('content') : '';
  }

  function showError(message) {
    var banner = document.getElementById('error-banner');
    if (!banner) {
      return;
    }
    banner.textContent = message;
    banner.hidden = false;
  }

  document.addEventListener('htmx:config:request', function (evt) {
    var token = csrfToken();
    if (token) {
      evt.detail.ctx.request.headers['X-CSRF-Token'] = token;
    }
    // a polled part sends the ETag it shows: 304 when nothing changed (veho-webui.md §3)
    var source = evt.detail.ctx.sourceElement;
    if (source && source.dataset && source.dataset.etag) {
      evt.detail.ctx.request.headers['If-None-Match'] = source.dataset.etag;
    }
  });

  document.addEventListener('htmx:response:error', function (evt) {
    var response = evt.detail.ctx.response;
    if (!response || response.status < 500) {
      return; // 4xx fragments are swapped into the form's or the page's error container
    }
    var id = response.headers.get('X-Request-Id') || 'unknown';
    showError('The server could not complete the request (' + response.status + '). Request ID: ' + id + '.');
  });

  // The user menu closes on a click outside it and on Escape.
  function closeMenus(except) {
    document.querySelectorAll('details.user-menu[open]').forEach(function (menu) {
      if (menu !== except) {
        menu.removeAttribute('open');
      }
    });
  }
  document.addEventListener('click', function (evt) {
    closeMenus(evt.target.closest('details.user-menu'));
  });
  document.addEventListener('keydown', function (evt) {
    if (evt.key === 'Escape') {
      closeMenus(null);
    }
  });

  // The theme: System (no cookie, the system's), Light or Dark, kept in this
  // browser's veho_theme cookie, from which the server renders the page's
  // data-theme (veho-webui.md §4).
  function setTheme(choice) {
    var root = document.documentElement;
    if (choice === 'light' || choice === 'dark') {
      root.setAttribute('data-theme', choice);
      document.cookie = 'veho_theme=' + choice + '; Path=/ui/; Max-Age=31536000; SameSite=Strict; Secure';
    } else {
      choice = 'system';
      root.removeAttribute('data-theme');
      document.cookie = 'veho_theme=; Path=/ui/; Max-Age=0; SameSite=Strict; Secure';
    }
    document.querySelectorAll('[data-theme-choice]').forEach(function (button) {
      var on = button.dataset.themeChoice === choice;
      button.setAttribute('aria-checked', on ? 'true' : 'false');
      button.tabIndex = on ? 0 : -1;
    });
  }
  document.addEventListener('click', function (evt) {
    var button = evt.target.closest('[data-theme-choice]');
    if (button) {
      setTheme(button.dataset.themeChoice);
    }
  });
  // a radio group: the arrows move the choice and the focus
  document.addEventListener('keydown', function (evt) {
    var step = { ArrowLeft: -1, ArrowUp: -1, ArrowRight: 1, ArrowDown: 1 }[evt.key];
    var button = step && evt.target.closest ? evt.target.closest('[data-theme-choice]') : null;
    if (!button) {
      return;
    }
    evt.preventDefault();
    var all = Array.prototype.slice.call(button.parentNode.querySelectorAll('[data-theme-choice]'));
    var next = all[(all.indexOf(button) + step + all.length) % all.length];
    setTheme(next.dataset.themeChoice);
    next.focus();
  });

  // "Copy" buttons copy the text of the element their data-copy names.
  document.addEventListener('click', function (evt) {
    var button = evt.target.closest('button[data-copy]');
    if (!button) {
      return;
    }
    var source = document.getElementById(button.dataset.copy);
    if (!source || !navigator.clipboard) {
      return;
    }
    navigator.clipboard.writeText(source.textContent).then(function () {
      button.textContent = 'Copied';
    }, function () {
      button.textContent = 'Copy failed: select the text';
    });
  });

  document.addEventListener('htmx:error', function () {
    showError('The request could not be sent. Check the connection and try again.');
  });
})();
