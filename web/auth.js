// CloudDesk console — access-token handling (vanilla JS, no build step).
//
// Once CLOUDDESK_API_TOKEN is configured the management plane requires
// `Authorization: Bearer <token>` on every /api route, and the signaling
// server requires the same secret in the register message. The operator types
// it once; it is kept in localStorage (never a cookie, never logged) and
// attached to outgoing requests by app.js.
(function () {
  const STORAGE_KEY = 'clouddesk.accessToken';
  const LABELS = {
    unknown: ['pending', '鉴权状态未知'],
    enabled: ['enabled', '已启用鉴权'],
    rejected: ['rejected', '鉴权失败：请检查访问令牌'],
    disabled: ['disabled', '未启用鉴权（开发模式）'],
  };
  let rejected = false;

  function token() {
    try {
      return (localStorage.getItem(STORAGE_KEY) || '').trim();
    } catch (error) {
      return ''; // storage blocked (private mode): stay in-memory only
    }
  }

  function store(value) {
    try {
      localStorage.setItem(STORAGE_KEY, value);
    } catch (error) {
      // Ignore: the token still works for this page session.
    }
  }

  // headers merges the bearer credential into a fetch header object.
  function headers(base) {
    const merged = Object.assign({}, base || {});
    const value = token();
    if (value) {
      merged.Authorization = 'Bearer ' + value;
    }
    return merged;
  }

  function setStatus(kind) {
    const box = document.getElementById('auth-status');
    if (!box) {
      return;
    }
    const label = LABELS[kind] || LABELS.unknown;
    box.className = 'auth-status ' + label[0];
    box.textContent = label[1];
  }

  // markAccepted is called after any 2xx API reply: the token (or its absence)
  // is good enough for the server, so the footer can state the real mode.
  function markAccepted() {
    rejected = false;
    setStatus(token() ? 'enabled' : 'disabled');
  }

  // markRejected is called on 401 so the operator is told to paste a token
  // instead of seeing a generic "request failed".
  function markRejected() {
    rejected = true;
    setStatus('rejected');
  }

  function init() {
    const input = document.getElementById('api-token');
    if (!input) {
      return;
    }
    input.value = token();
    input.addEventListener('change', function () {
      store(input.value.trim());
      setStatus('unknown');
    });
    setStatus(token() ? 'enabled' : 'disabled');
  }

  window.CloudDeskAuth = {
    token: token,
    headers: headers,
    init: init,
    markAccepted: markAccepted,
    markRejected: markRejected,
    isRejected: function () {
      return rejected;
    },
  };
})();
