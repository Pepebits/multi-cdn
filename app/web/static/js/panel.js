// Diálogos, confirmaciones escritas, tema y refresco del registro de tareas.
// El foco inicial lo decide `autofocus` en cada diálogo (Cancelar o el campo de confirmación).
document.querySelectorAll('[data-open]').forEach(b => b.addEventListener('click', () => {
  document.getElementById(b.dataset.open).showModal();
}));
document.querySelectorAll('dialog [data-close]').forEach(b => b.addEventListener('click', () => b.closest('dialog').close()));
document.querySelectorAll('input[data-expected]').forEach(i => i.addEventListener('input', () => {
  // Sin distinguir mayúsculas: el teclado del móvil puede poner la primera en mayúscula.
  i.form.querySelector('[data-submit]').disabled = i.value.trim().toLowerCase() !== i.dataset.expected.toLowerCase();
}));
(() => {
  const buttons = document.querySelectorAll('[data-theme-choice]');
  if (!buttons.length) return;
  const render = (current) => buttons.forEach(b => b.setAttribute('aria-pressed', String(b.dataset.themeChoice === current)));
  buttons.forEach(b => b.addEventListener('click', () => {
    const choice = b.dataset.themeChoice;
    if (choice === 'auto') delete document.documentElement.dataset.theme; else document.documentElement.dataset.theme = choice;
    try { choice === 'auto' ? localStorage.removeItem('multicdn-theme') : localStorage.setItem('multicdn-theme', choice); } catch (e) {}
    render(choice);
  }));
  render(document.documentElement.dataset.theme || 'auto');
  // Otra pestaña cambió el tema: aplicarlo también aquí.
  window.addEventListener('storage', (e) => {
    if (e.key !== 'multicdn-theme') return;
    const t = e.newValue === 'light' || e.newValue === 'dark' ? e.newValue : null;
    if (t) document.documentElement.dataset.theme = t; else delete document.documentElement.dataset.theme;
    render(t || 'auto');
  });
})();
// Ver la contraseña: el botón solo aparece si hay JavaScript para hacerlo funcionar.
document.querySelectorAll('[data-reveal]').forEach(b => {
  const input = document.getElementById(b.dataset.reveal);
  b.hidden = false;
  const set = (show) => { input.type = show ? 'text' : 'password'; b.textContent = show ? b.dataset.hide : b.dataset.show; };
  b.addEventListener('click', () => set(input.type === 'password'));
  // Al enviar vuelve a ocultarse: el navegador no guarda la contraseña como texto en el historial.
  input.form && input.form.addEventListener('submit', () => set(false));
});

// Focuses now and again once loaded: with an anchor in the address the browser drops the focus then.
const focusOnLoad = (focus) => {
  focus();
  if (document.readyState !== 'complete') {
    window.addEventListener('load', () => setTimeout(() => { if (document.activeElement === document.body) focus(); }));
  }
};

// The panel reloads by itself when there is new data. The place is kept: scroll, open <details> and
// the focused control (found again by its text, without the figures that may have changed).
const reloadInPlace = (() => {
  const KEY = 'multicdn-place';
  const text = (el) => (el.getAttribute('aria-label') || el.textContent).replace(/\d+/g, '').replace(/\s+/g, ' ').trim();
  const alike = (el) => [...(el.parentElement.closest('[id]') || document.body).querySelectorAll(el.tagName)].filter(e => text(e) === text(el));
  const describe = (el) => el.id ? { id: el.id }
    : { root: el.parentElement.closest('[id]')?.id, tag: el.tagName, text: text(el), n: alike(el).indexOf(el) };
  const find = (d) => {
    if (d.id) return document.getElementById(d.id);
    const root = d.root ? document.getElementById(d.root) : document.body;
    return root && [...root.querySelectorAll(d.tag)].filter(e => text(e) === d.text)[d.n];
  };
  const summaries = () => [...document.querySelectorAll('details > summary')];
  try {
    const place = JSON.parse(sessionStorage.getItem(KEY) || 'null');
    sessionStorage.removeItem(KEY);
    if (place && place.path === location.pathname) {
      place.details.forEach(([d, open]) => { const s = find(d); if (s) s.parentElement.open = open; });
      const el = place.focus && find(place.focus);
      focusOnLoad(() => {
        if (el) el.focus({ preventScroll: true, focusVisible: place.ring });
        window.scrollTo(0, place.y);
      });
    }
  } catch (e) {}
  return () => {
    const el = document.activeElement;
    const focus = el && el !== document.body && el.id !== 'contenido' ? el : null;
    try {
      sessionStorage.setItem(KEY, JSON.stringify({
        path: location.pathname, y: window.scrollY, focus: focus && describe(focus), ring: !!focus && focus.matches(':focus-visible'),
        details: summaries().map(s => [describe(s), s.parentElement.open]),
      }));
    } catch (e) {}
    location.reload();
  };
})();
if (document.querySelector('.joblog[data-running]')) setTimeout(reloadInPlace, 3000);

// The message of what was just saved: a page that loads with it does not announce it, so it takes
// the focus. It leaves the address, or every reload would show it (and take the focus) again.
(() => {
  const message = document.querySelector('[data-flash]');
  if (!message) return;
  message.tabIndex = -1;
  focusOnLoad(() => {
    message.focus({ preventScroll: true });
    const r = message.getBoundingClientRect();
    if (r.top < 0 || r.bottom > window.innerHeight - 72) message.scrollIntoView({ block: 'center' });
  });
  const url = new URL(location.href);
  ['ok', 'error', 'card'].forEach(k => url.searchParams.delete(k));
  history.replaceState(history.state, '', url);
})();

// A frame that scrolls sideways has to be reachable with the keyboard; one that fits is not a stop.
(() => {
  const frames = document.querySelectorAll('.table-wrap[tabindex], .viz__frame[tabindex]');
  const sync = (f) => {
    if (f.scrollWidth > f.clientWidth + 1) f.tabIndex = 0;
    else if (f !== document.activeElement) f.removeAttribute('tabindex');
  };
  const watch = new ResizeObserver(entries => entries.forEach(e => sync(e.target)));
  frames.forEach(f => watch.observe(f));
})();

// Actualización automática: consulta /api/estado cada 5 s y recarga solo si hay cambios.
(() => {
  const body = document.body;
  const current = body.dataset.stateVersion;
  const toggle = document.getElementById('autorefresh');
  const toast = document.getElementById('update-toast');
  if (!current || !toggle) return;
  const KEY = 'multicdn-autorefresh';
  let enabled = true;
  try { enabled = localStorage.getItem(KEY) !== 'off'; } catch (e) {}
  const render = () => toggle.setAttribute('aria-pressed', String(enabled));
  toggle.addEventListener('click', () => {
    enabled = !enabled;
    try { localStorage.setItem(KEY, enabled ? 'on' : 'off'); } catch (e) {}
    render();
  });
  render();
  document.getElementById('update-now').addEventListener('click', reloadInPlace);
  const busy = () => document.querySelector('dialog[open]') ||
    (document.activeElement && document.activeElement.matches('input, select, textarea'));
  setInterval(async () => {
    if (!enabled || document.hidden) return;
    try {
      const r = await fetch('/api/estado', { headers: { Accept: 'application/json' }, cache: 'no-store' });
      if (r.status === 401) { location.href = '/login?next=' + encodeURIComponent(location.pathname); return; }
      const data = await r.json();
      if (data.version === current) return;
      if (busy()) { toast.hidden = false; } else { reloadInPlace(); }
    } catch (e) { /* sin red: se reintenta en el siguiente ciclo */ }
  }, 5000);
})();

// Añadir credencial: el ejemplo de nombre y las ayudas dependen del proveedor elegido.
(() => {
  const select = document.getElementById('provider');
  const label = document.getElementById('label');
  if (!select || !label || !document.querySelector('[data-provider-help]')) return;
  const render = () => {
    const option = select.selectedOptions[0];
    label.placeholder = option.dataset.placeholder || '';
    document.querySelectorAll('[data-provider-help]').forEach(el => { el.hidden = el.dataset.providerHelp !== select.value; });
  };
  select.addEventListener('change', render);
  render();  // el navegador puede restaurar la selección al volver atrás
})();

// Gráficas: tooltip al pasar el ratón o al enfocar con el teclado; línea vertical en las series.
(() => {
  const tip = document.querySelector('.chart-tip');
  if (!tip) return;
  const show = (el, x, y) => {
    tip.textContent = el.dataset.tip;  // texto, nunca HTML
    tip.hidden = false;
    const r = tip.getBoundingClientRect();
    const left = Math.min(x + 14, window.innerWidth - r.width - 8);
    const top = y - r.height - 12 < 8 ? y + 18 : y - r.height - 12;
    tip.style.left = `${Math.max(8, left)}px`;
    tip.style.top = `${top}px`;
    const svg = el.ownerSVGElement;
    const cross = svg && svg.querySelector('.c-cross');
    if (cross && el.dataset.cx) {
      cross.setAttribute('x1', el.dataset.cx); cross.setAttribute('x2', el.dataset.cx); cross.classList.add('is-on');
    }
  };
  const hide = (el) => {
    tip.hidden = true;
    const cross = el.ownerSVGElement && el.ownerSVGElement.querySelector('.c-cross');
    if (cross) cross.classList.remove('is-on');
  };
  document.querySelectorAll('[data-chart] [data-tip]').forEach(el => {
    el.addEventListener('pointermove', e => show(el, e.clientX, e.clientY));
    el.addEventListener('pointerleave', () => hide(el));
    el.addEventListener('focus', () => { const r = el.getBoundingClientRect(); show(el, r.left + r.width / 2, r.top); });
    el.addEventListener('blur', () => hide(el));
  });
})();

// En pantallas estrechas las gráficas se desplazan dentro de su tarjeta: empezar por lo más reciente.
// Los nombres de fila y los valores del eje acompañan al desplazamiento.
document.querySelectorAll('.viz__frame').forEach(f => {
  const svg = f.querySelector('svg'), stick = f.querySelectorAll('.c-stick');
  const follow = () => {
    const x = f.scrollLeft * svg.viewBox.baseVal.width / svg.clientWidth;
    stick.forEach(t => {
      // A row name moves only once it reaches the edge; an axis value keeps its margin.
      const dx = t.classList.contains('c-row') ? Math.max(0, x + 2 - t.getAttribute('x')) : x;
      t.setAttribute('transform', `translate(${dx} 0)`);
    });
  };
  f.addEventListener('scroll', follow, { passive: true });
  window.addEventListener('resize', follow);
  f.scrollLeft = f.scrollWidth;
  follow();
});

// Horas del panel (en UTC): cuánto falta o cuánto hace y la hora local del navegador.
// - <time class="rel" hidden> vacío (cuentas atrás): se rellena, p. ej. "· in 52 min (02:48 local)".
// - <time class="rel" data-abs> (filtro `when`): el texto en UTC se queda; lo relativo va en el title.
// Si no hay JavaScript queda el texto en UTC.
(() => {
  const times = document.querySelectorAll('time.rel[datetime]');
  if (!times.length || !window.Intl || !Intl.RelativeTimeFormat) return;
  const lang = document.documentElement.lang || 'en';
  const rel = new Intl.RelativeTimeFormat(lang, { numeric: 'auto', style: 'short' });
  const local = lang.startsWith('es') ? 'hora local' : 'local';
  const render = () => times.forEach(t => {
    const when = new Date(t.getAttribute('datetime'));
    if (isNaN(when)) return;
    const mins = Math.round((when - Date.now()) / 60000);
    const span = Math.abs(mins) >= 2880 ? rel.format(Math.round(mins / 1440), 'day')
      : Math.abs(mins) >= 120 ? rel.format(Math.round(mins / 60), 'hour') : rel.format(mins, 'minute');
    const clock = Math.abs(mins) >= 1200
      ? when.toLocaleString(lang, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })
      : when.toLocaleTimeString(lang, { hour: '2-digit', minute: '2-digit' });
    if (t.hasAttribute('data-abs')) {
      // El title solo se ve con el ratón: el mismo texto va oculto dentro, para lectores de pantalla.
      t.title = `${span} (${clock} ${local})`;
      let extra = t.querySelector('.visually-hidden');
      if (!extra) { extra = document.createElement('span'); extra.className = 'visually-hidden'; t.append(extra); }
      extra.textContent = ` (${span}, ${clock} ${local})`;
      return;
    }
    t.textContent = `· ${span} (${clock} ${local})`;
    t.hidden = false;
  });
  render();
  setInterval(render, 30000);
})();

// The open settings tab is always in view.
const openTab = document.querySelector('.tabs a[aria-current="page"]');
if (openTab) { const ul = openTab.closest('ul'); ul.scrollLeft = openTab.parentElement.offsetLeft - ul.offsetLeft - 24; }
