'use strict';

(function () {
  const PROBE_CODECS = [
    'hvc1.1.6.L120.90',
    'avc1.640028',
    'av01.0.08M.08',
    'vp09.00.10.08'
  ];

  const canvas = document.getElementById('hive-display-canvas');
  const hud = document.getElementById('hive-display-hud');
  const csrfMeta = document.querySelector('meta[name="hive-csrf"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute('content') || '' : '';

  const clientId = 'web-' + Math.random().toString(16).slice(2, 10);
  const state = {
    codec: 'canvas-2d-fallback',
    webtransport: typeof window.WebTransport === 'function',
    registered: false,
    widthPx: 1280,
    heightPx: 720,
    dpiScaleMilli: 1000,
    lastInput: 'none'
  };

  function renderHud() {
    if (!hud) {
      return;
    }
    while (hud.firstChild) {
      hud.removeChild(hud.firstChild);
    }

    const title = document.createElement('strong');
    title.textContent = 'Hive WebCodecs Display';
    hud.appendChild(title);

    const details = document.createElement('span');
    details.textContent = ' | client=' + clientId
      + ' | codec=' + state.codec
      + ' | ' + state.widthPx + 'x' + state.heightPx
      + ' | wt=' + (state.webtransport ? 'yes' : 'no')
      + ' | status=' + (state.registered ? 'registered' : 'standby');
    hud.appendChild(details);
  }

  function drawStandbyCanvas() {
    if (!canvas) {
      return;
    }
    const dpr = Math.max(0.5, Math.min(4.0, window.devicePixelRatio || 1.0));
    const widthPx = Math.max(320, Math.min(7680, Math.floor((window.innerWidth || 1280) * dpr)));
    const heightPx = Math.max(240, Math.min(4320, Math.floor((window.innerHeight || 720) * dpr)));
    state.widthPx = widthPx & ~1;
    state.heightPx = heightPx & ~1;
    state.dpiScaleMilli = Math.round(dpr * 1000);

    canvas.width = state.widthPx;
    canvas.height = state.heightPx;

    const ctx = canvas.getContext('2d');
    if (!ctx) {
      return;
    }
    ctx.fillStyle = '#0f172a';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = '#e2e8f0';
    ctx.font = '600 20px system-ui, sans-serif';
    ctx.fillText('Hive Fabric — Zero-Install WebCodecs Display', 32, 48);
    ctx.font = '14px monospace';
    ctx.fillStyle = '#94a3b8';
    ctx.fillText(
      'Codec: ' + state.codec + ' | ' + state.widthPx + 'x' + state.heightPx + ' | Last input: ' + state.lastInput,
      32,
      80
    );
  }

  async function detectBestCodec() {
    if (typeof window.VideoDecoder !== 'function' || typeof window.VideoDecoder.isConfigSupported !== 'function') {
      return 'canvas-2d-fallback';
    }
    for (const codec of PROBE_CODECS) {
      try {
        const res = await window.VideoDecoder.isConfigSupported({
          codec: codec,
          codedWidth: state.widthPx,
          codedHeight: state.heightPx
        });
        if (res && res.supported) {
          return codec;
        }
      } catch (_err) {
        /* try next codec */
      }
    }
    return 'canvas-2d-fallback';
  }

  async function registerDisplay() {
    const payload = {
      client_id: clientId,
      node_id: '0000000000000001',
      display_name: 'Browser WebCodecs Sink',
      width_px: state.widthPx,
      height_px: state.heightPx,
      dpi_scale_milli: state.dpiScaleMilli,
      refresh_hz: 60,
      codec: state.codec,
      webtransport_supported: state.webtransport,
      dry_run: true
    };
    const resp = await fetch('/api/webdisplay/register', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Hive-CSRF': csrfToken
      },
      body: JSON.stringify(payload)
    });
    if (resp.ok) {
      state.registered = true;
    }
  }

  function unregisterDisplay() {
    if (!state.registered) {
      return;
    }
    fetch('/api/webdisplay/unregister', {
      method: 'POST',
      keepalive: true,
      headers: {
        'Content-Type': 'application/json',
        'X-Hive-CSRF': csrfToken
      },
      body: JSON.stringify({ client_id: clientId })
    }).catch(function () {});
  }

  function attachInputListeners() {
    if (!canvas) {
      return;
    }
    canvas.addEventListener('pointermove', function (ev) {
      const rect = canvas.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) {
        return;
      }
      const nx = Math.max(0, Math.min(1, (ev.clientX - rect.left) / rect.width));
      const ny = Math.max(0, Math.min(1, (ev.clientY - rect.top) / rect.height));
      state.lastInput = nx.toFixed(3) + ',' + ny.toFixed(3);
      drawStandbyCanvas();
    });
    canvas.addEventListener('wheel', function (ev) {
      ev.preventDefault();
      state.lastInput = 'wheel(' + Math.round(ev.deltaX) + ',' + Math.round(ev.deltaY) + ')';
      drawStandbyCanvas();
    }, { passive: false });
  }

  async function init() {
    drawStandbyCanvas();
    state.codec = await detectBestCodec();
    try {
      await registerDisplay();
    } catch (_err) {
      state.registered = false;
    }
    drawStandbyCanvas();
    renderHud();
    attachInputListeners();
  }

  window.addEventListener('resize', function () {
    drawStandbyCanvas();
    renderHud();
  });
  window.addEventListener('pagehide', unregisterDisplay);
  window.addEventListener('DOMContentLoaded', init);
})();
