(() => {
  'use strict';

  const API = '/api/v1';
  const TERMINAL = new Set(['succeeded', 'failed', 'cancelled']);
  const state = {
    me: null,
    methods: null,
    publicInfo: null,
    pendingPlan: null,
    agents: null,
    agentDetail: null,
    selectedJob: null,
    jobPoll: null,
    view: 'overview',
  };

  // -- DOM helpers ------------------------------------------------------
  const $ = (id) => document.getElementById(id);

  function h(tag, props, ...children) {
    const node = document.createElement(tag);
    if (props) {
      for (const [key, value] of Object.entries(props)) {
        if (value === null || value === undefined || value === false) continue;
        if (key === 'class') node.className = value;
        else if (key === 'text') node.textContent = value;
        else if (key === 'on') {
          for (const [event, handler] of Object.entries(value)) {
            node.addEventListener(event, handler);
          }
        } else if (key === 'attrs') {
          for (const [name, attr] of Object.entries(value)) {
            if (attr !== null && attr !== undefined && attr !== false) node.setAttribute(name, attr);
          }
        } else if (key === 'dataset') {
          for (const [name, dataValue] of Object.entries(value)) {
            if (dataValue !== null && dataValue !== undefined) node.dataset[name] = String(dataValue);
          }
        } else if (key in node && key !== 'list') node[key] = value;
        else node.setAttribute(key, value);
      }
    }
    for (const child of children.flat(Infinity)) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function dl(pairs) {
    const list = h('dl', { class: 'kv' });
    for (const [label, value] of pairs) {
      list.append(h('dt', { text: label }), h('dd', { text: value === null || value === undefined || value === '' ? '—' : String(value) }));
    }
    return list;
  }

  const STATUS_LABELS = {
    active: 'Activo',
    active_external: 'Externo activo',
    allow: 'Permitido',
    approved: 'Aprobado',
    available: 'Disponible',
    blocked: 'Bloqueado',
    cancelled: 'Cancelado',
    consumed: 'Aprobado',
    denied: 'Denegado',
    deny: 'Denegado',
    expired: 'Expirado',
    failed: 'Fallido',
    mutating: 'Modifica datos',
    none: 'No',
    pending: 'Pendiente',
    pending_approval: 'Pendiente de aprobación',
    queued: 'En cola',
    read_only: 'Solo lectura',
    rejected: 'Rechazado',
    revoked: 'Revocado',
    running: 'En ejecución',
    succeeded: 'Completado',
    unknown: 'Desconocido',
  };

  const ROLE_LABELS = {
    owner: 'Propietario',
    admin: 'Administrador',
    member: 'Miembro',
  };

  const DOMAIN_LABELS = {
    cybersecurity: 'Ciberseguridad',
    software_engineering: 'Ingeniería de software',
    web: 'Web',
    general: 'General',
  };

  const TRUST_LABELS = {
    standard: 'Estándar',
    restricted: 'Restringido',
  };

  const TOOL_ACCESS_LABELS = {
    read_only_proposals: 'Propuestas de solo lectura',
    controlled: 'Ejecución controlada',
    contract: 'Contrato',
  };

  const PLATFORM_LABELS = {
    other: 'Otro',
    linux: 'Linux',
    macos: 'macOS',
    windows: 'Windows',
    android: 'Android',
    ios: 'iOS',
    web: 'Web',
  };

  function humanize(value) {
    const text = String(value || '').replace(/[_-]+/g, ' ').trim();
    if (!text) return '—';
    return text.replace(/\b[a-z]/g, (letter) => letter.toUpperCase());
  }

  function statusLabel(status) {
    return STATUS_LABELS[status] || humanize(status);
  }

  function badge(status, label) {
    return h('span', { class: `badge ${status || ''}`, text: label || statusLabel(status) || 'Desconocido' });
  }

  function formatDate(value) {
    if (!value) return '—';
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString('es-ES');
  }

  function formatBytes(value) {
    const size = Number(value || 0);
    const decimal = new Intl.NumberFormat('es-ES', { maximumFractionDigits: 1 });
    if (size < 1024) return `${formatCount(size)} B`;
    if (size < 1024 * 1024) return `${decimal.format(size / 1024)} KiB`;
    if (size < 1024 * 1024 * 1024) return `${decimal.format(size / (1024 * 1024))} MiB`;
    return `${decimal.format(size / (1024 * 1024 * 1024))} GiB`;
  }

  function formatCount(value) {
    const number = Number(value || 0);
    return Number.isFinite(number) ? number.toLocaleString('es-ES') : String(value);
  }

  function metric(label, valueText, value, max) {
    const limit = Number(max) > 0 ? Number(max) : 1;
    const used = Math.min(Math.max(Number(value) || 0, 0), limit);
    return h('div', { class: 'metric' },
      h('div', { class: 'metric-head' },
        h('span', { text: label }),
        h('strong', { text: valueText })),
      h('progress', { attrs: { max: String(limit), value: String(used), 'aria-label': label } }));
  }

  function planFeatures(plan) {
    if (!plan || plan.contract_limits || plan.plan_id === 'enterprise') {
      return ['Límites y agentes a medida', 'Acceso a herramientas según contrato', 'Acompañamiento y auditoría empresarial'];
    }
    const limits = plan.provisional_defaults || {};
    const features = [];
    if (limits.concurrent_jobs != null) {
      features.push(`${formatCount(limits.concurrent_jobs)} ${limits.concurrent_jobs === 1 ? 'trabajo simultáneo' : 'trabajos simultáneos'}`);
    }
    if (limits.executions_per_month != null) features.push(`${formatCount(limits.executions_per_month)} ejecuciones al mes`);
    if (limits.enabled_agents != null) features.push(`${formatCount(limits.enabled_agents)} agentes habilitados`);
    if (limits.artifact_storage_bytes != null) features.push(`${formatBytes(limits.artifact_storage_bytes)} de almacenamiento`);
    if (limits.audit_retention_days != null) features.push(`${formatCount(limits.audit_retention_days)} días de auditoría`);
    return features;
  }

  function renderPlanCard(plan) {
    const priceText = plan.price_label || (plan.plan_id === 'enterprise' ? 'Bajo consulta' : 'Próximamente');
    return h('article', { class: 'plan-card' },
      h('div', { class: 'plan-card-head' },
        h('h3', { text: plan.name || humanize(plan.plan_id) }),
        h('p', { class: `plan-price${plan.price_label ? '' : ' muted'}`, text: priceText })),
      h('ul', { class: 'plan-features' }, planFeatures(plan).map((item) => h('li', { text: item }))),
      plan.purchasable
        ? h('button', { type: 'button', text: 'Elegir plan', dataset: { action: 'choose-plan', plan: plan.plan_id } })
        : null);
  }

  function renderHomePlans() {
    const info = state.publicInfo || {};
    const plans = info.plans || [];
    const container = $('home-plans');
    if (!container) return;
    clear(container);
    if (!plans.length) {
      container.append(h('p', { class: 'empty-state', text: 'Los planes estarán disponibles pronto.' }));
    } else {
      plans.forEach((plan) => container.append(renderPlanCard(plan)));
    }
    const billingEnabled = Boolean(info.billing && info.billing.enabled);
    const note = $('billing-note');
    if (!note) return;
    if (!billingEnabled) {
      note.textContent = 'El pago online aún no está configurado en este despliegue. Puedes crear tu cuenta y el administrador activará tu plan.';
      note.hidden = false;
    } else {
      note.textContent = '';
      note.hidden = true;
    }
  }

  function applyPublicInfo() {
    const info = state.publicInfo || {};
    const auth = info.auth || {};
    const signup = Boolean(auth.signup);
    const localAuth = Boolean(auth.local);
    const registerTab = $('register-tab');
    if (registerTab) registerTab.hidden = !signup;
    const headerSignup = $('home-signup-button');
    if (headerSignup) headerSignup.hidden = !signup;
    const primary = $('home-primary-cta');
    if (primary) {
      primary.hidden = false;
      if (signup) {
        primary.dataset.action = 'show-register';
        primary.textContent = 'Crear cuenta';
      } else {
        primary.dataset.action = 'show-login';
        primary.textContent = 'Iniciar sesión';
      }
    }
    const note = $('home-signup-note');
    if (note) {
      note.textContent = signup
        ? 'Crea tu cuenta y elige el plan que mejor encaje contigo.'
        : 'Este despliegue usa cuentas creadas por el administrador.';
    }
    const registerHint = $('login-register-hint');
    if (registerHint) registerHint.hidden = !signup;
    const unavailable = $('login-unavailable');
    if (unavailable) unavailable.hidden = localAuth;
    renderHomePlans();
  }

  async function loadPublicInfo() {
    try {
      state.publicInfo = await api('GET', '/public/info', { retry: false });
    } catch (_) {
      state.publicInfo = {
        product: 'Cyber Core',
        auth: { local: true, platform: false, signup: false },
        billing: { enabled: false, provider: null },
        plans: [],
      };
    }
    state.methods = state.publicInfo.auth || { local: true, platform: false, signup: false };
    applyPublicInfo();
    return state.publicInfo;
  }

  let toastTimer = null;
  function toast(message, kind = 'info') {
    const node = $('toast');
    node.textContent = message;
    node.className = `toast ${kind === 'error' ? 'error' : ''}`;
    node.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { node.hidden = true; }, 6000);
  }

  function banner(message, kind = 'error') {
    const node = $('banner');
    if (!message) { node.hidden = true; node.textContent = ''; return; }
    node.textContent = message;
    node.className = kind === 'info' ? 'banner info' : 'banner';
    node.hidden = false;
  }

  function clientId() {
    if (window.crypto && typeof window.crypto.randomUUID === 'function') {
      return window.crypto.randomUUID();
    }
    const random = new Uint8Array(16);
    window.crypto.getRandomValues(random);
    return Array.from(random, (byte) => byte.toString(16).padStart(2, '0')).join('');
  }

  const ERROR_MESSAGES = {
    'invalid-credentials': 'El correo electrónico o la contraseña no son correctos.',
    'invalid-platform': 'Este tipo de dispositivo no es compatible para iniciar sesión.',
    'email-invalid': 'Introduce un correo electrónico válido.',
    'email-already-registered': 'Ya existe una cuenta con ese correo electrónico.',
    'password-too-weak': 'La contraseña debe tener entre 10 y 200 caracteres.',
    'display-name-invalid': 'El nombre no es válido.',
    'organization-name-invalid': 'El nombre de la organización debe tener entre 2 y 120 caracteres.',
    'public-signup-disabled': 'El registro público no está habilitado en este despliegue.',
    'billing-not-configured': 'El pago online aún no está configurado. Contacta con el administrador.',
    'plan-not-purchasable': 'Ese plan no está disponible para compra en este momento.',
    'billing-provider-error': 'No se pudo iniciar el pago. Inténtalo de nuevo en unos instantes.',
    'rate-limit-exceeded': 'Demasiadas solicitudes. Espera un momento e inténtalo de nuevo.',
    'authentication-required': 'Inicia sesión para continuar.',
    'csrf-token-invalid': 'Tu sesión ha caducado. Actualiza la página e inténtalo de nuevo.',
    'active-paid-subscription-required': 'Este espacio de trabajo necesita una suscripción de pago activa.',
    'agent-not-entitled': 'Este agente no está incluido en tu plan actual.',
    'agent-not-found': 'Ese agente no está disponible.',
    'agent-has-no-read-only-analysis-skill': 'Este agente no tiene ninguna habilidad de análisis de solo lectura disponible.',
    'execution-mode-not-supported': 'Aquí solo se admiten análisis de solo lectura.',
    'project-artifact-not-found': 'No se encontró el proyecto subido. Vuelve a subirlo.',
    'invalid-target': 'La ruta debe ser una carpeta dentro del proyecto subido.',
    'invalid-project-archive': 'No se pudo abrir el archivo del proyecto. Usa un archivo .zip, .tar.gz o .tgz.',
    'unsupported-media-type': 'Usa un archivo de proyecto .zip, .tar.gz o .tgz.',
    'upload-too-large': 'El archivo supera el límite de subida.',
    'artifact-storage-quota-exceeded': 'Se ha llenado el límite de almacenamiento del espacio de trabajo.',
    'job-not-found': 'Esa ejecución ya no existe.',
    'approval-not-found': 'Esa aprobación ya no existe.',
    'not-found': 'No se encontró el elemento solicitado.',
    'service-unavailable': 'El servicio no está disponible temporalmente. Inténtalo de nuevo en unos minutos.',
    'database-unavailable': 'El servicio no está disponible temporalmente. Inténtalo de nuevo en unos minutos.',
  };

  function describeError(error) {
    if (!error) return 'error desconocido';
    if (error.name === 'TypeError') return 'Error de red. Comprueba tu conexión e inténtalo de nuevo.';
    if (error.code && ERROR_MESSAGES[error.code]) return ERROR_MESSAGES[error.code];
    if (!error.code && error.message) return error.message;
    const code = error.code ? `${error.code}` : 'solicitud-fallida';
    const message = error.message && error.message !== error.code ? `: ${error.message}` : '';
    return code === 'solicitud-fallida'
      ? `No se pudo completar la solicitud${message}`
      : `${code}${message}`;
  }

  function fail(error) {
    banner(describeError(error));
    toast(describeError(error), 'error');
  }

  // -- API --------------------------------------------------------------
  function csrfToken() {
    const match = document.cookie.match(/(?:^|; )axyron_csrf=([^;]*)/);
    return match ? decodeURIComponent(match[1]) : '';
  }

  async function refreshSession() {
    const response = await fetch(`${API}/auth/refresh`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'X-CSRF-Token': csrfToken() },
    });
    return response.ok;
  }

  async function api(method, path, options = {}) {
    const { body, headers = {}, retry = true, binary = false } = options;
    const requestHeaders = { ...headers };
    let payload = body;
    if (body !== undefined && body !== null && !(body instanceof Blob)
        && !(body instanceof ArrayBuffer) && typeof body !== 'string') {
      requestHeaders['Content-Type'] = 'application/json';
      payload = JSON.stringify(body);
    }
    if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
      const token = csrfToken();
      if (token) requestHeaders['X-CSRF-Token'] = token;
    }
    const response = await fetch(`${API}${path}`, {
      method,
      credentials: 'same-origin',
      headers: requestHeaders,
      body: payload,
    });
    if (response.status === 401 && retry && path !== '/auth/refresh' && path !== '/auth/login') {
      if (await refreshSession()) return api(method, path, { body, headers, retry: false });
    }
    if (!response.ok) {
      let code = `http-${response.status}`;
      let message = '';
      try {
        const data = await response.json();
        if (data && data.error) {
          code = data.error.code || code;
          message = data.error.message || '';
        }
      } catch (_) { /* non-JSON error body */ }
      const error = new Error(message || code);
      error.code = code;
      error.status = response.status;
      throw error;
    }
    if (response.status === 204) return null;
    if (binary) return response.blob();
    const type = response.headers.get('content-type') || '';
    return type.includes('application/json') ? response.json() : response.blob();
  }

  // -- public home and session -----------------------------------------
  function showHome(message = '') {
    stopJobPoll();
    state.me = null;
    state.pendingPlan = null;
    hideBoot();
    $('app-view').hidden = true;
    $('login-view').hidden = true;
    $('session-box').hidden = true;
    $('home-view').hidden = false;
    banner(message || '');
    if (state.publicInfo) applyPublicInfo();
    else loadPublicInfo().then(applyPublicInfo).catch(() => {});
    try { window.scrollTo({ top: 0, behavior: 'auto' }); } catch (_) { /* ignore */ }
  }

  function updatePlanNote(mode) {
    const note = $('register-plan-note');
    if (!note) return;
    const plan = state.pendingPlan
      ? (state.publicInfo && state.publicInfo.plans || []).find((item) => item.plan_id === state.pendingPlan)
      : null;
    if (!plan) {
      note.hidden = true;
      note.textContent = '';
      return;
    }
    const verb = mode === 'login' ? 'Al iniciar sesión' : 'Al crear la cuenta';
    note.textContent = `${verb} te llevaremos al pago del plan ${plan.name}${plan.price_label ? ` (${plan.price_label})` : ''}.`;
    note.hidden = false;
  }

  function showAuth(mode = 'login', message = '') {
    stopJobPoll();
    state.me = null;
    hideBoot();
    $('app-view').hidden = true;
    $('session-box').hidden = true;
    $('home-view').hidden = true;
    $('login-view').hidden = false;
    banner(message || '');
    const info = state.publicInfo || {};
    const auth = info.auth || {};
    const localAuth = Boolean(auth.local);
    const signup = Boolean(auth.signup);
    const target = mode === 'register' && signup ? 'register' : 'login';
    $('login-form').hidden = !localAuth || target !== 'login';
    $('register-form').hidden = !localAuth || target !== 'register';
    $('login-unavailable').hidden = localAuth;
    document.querySelectorAll('.auth-tab').forEach((tab) => {
      const active = tab.dataset.authTab === target;
      tab.classList.toggle('active', active);
      tab.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    updatePlanNote(target);
    if (!localAuth) return;
    if (target === 'register') $('register-organization').focus();
    else $('login-email').focus();
  }

  function showLogin(message) {
    showAuth('login', message);
  }

  function hideBoot() {
    const boot = $('boot');
    if (boot) boot.hidden = true;
  }

  function showApp() {
    hideBoot();
    $('home-view').hidden = true;
    $('login-view').hidden = true;
    $('app-view').hidden = false;
    $('session-box').hidden = false;
    banner('');
  }

  async function enter(me) {
    state.me = me;
    const account = me.account || {};
    $('session-email').textContent = account.email || '';
    $('session-avatar').textContent = String(account.email || '?').trim().charAt(0).toUpperCase() || '?';
    showApp();
    switchView('overview', { force: true });
  }

  async function startCheckout(planId) {
    const plan = (state.publicInfo && state.publicInfo.plans || []).find((item) => item.plan_id === planId);
    try {
      toast(`Redirigiendo al pago de ${plan ? plan.name : planId}…`);
      const result = await api('POST', '/billing/checkout', { body: { plan_id: planId } });
      if (!result || typeof result.checkout_url !== 'string') {
        const error = new Error('billing-provider-error');
        error.code = 'billing-provider-error';
        throw error;
      }
      window.location.assign(result.checkout_url);
    } catch (error) {
      state.pendingPlan = null;
      fail(error);
    }
  }

  async function completeAuth() {
    await enter(await api('GET', '/me', { retry: false }));
    const plan = state.pendingPlan;
    state.pendingPlan = null;
    if (plan) await startCheckout(plan);
  }

  function handlePaymentReturn(payment) {
    if (!payment) return;
    try { window.history.replaceState({}, '', window.location.pathname); } catch (_) { /* ignore */ }
    if (payment === 'cancelado') {
      toast('Pago cancelado');
      return;
    }
    if (payment !== 'exito') return;
    toast('Pago completado. Actualizando tu suscripción…');
    let attempts = 0;
    const check = async () => {
      attempts += 1;
      try {
        const next = await api('GET', '/me');
        if (next.subscription && next.subscription.status === 'active') {
          state.me = next;
          renderOverview(next);
          toast('Plan activado. Ya puedes ejecutar análisis.');
          return true;
        }
      } catch (_) { /* keep waiting for the signed webhook */ }
      return false;
    };
    check().then((ready) => {
      if (ready) return;
      const timer = setInterval(async () => {
        if (await check()) { clearInterval(timer); return; }
        if (attempts >= 10) {
          clearInterval(timer);
          toast('El pago se está procesando. Actualiza la página en unos instantes.', 'error');
        }
      }, 1500);
    });
  }

  async function boot() {
    await loadPublicInfo();
    const payment = new URLSearchParams(window.location.search).get('pago');
    try {
      const me = await api('GET', '/me', { retry: false });
      await enter(me);
      handlePaymentReturn(payment);
      return;
    } catch (error) {
      if (error.status === 401 && await refreshSession().catch(() => false)) {
        try {
          await enter(await api('GET', '/me', { retry: false }));
          handlePaymentReturn(payment);
          return;
        } catch (_) { /* fall through to the public home */ }
      }
      showHome(error.status === 401 ? '' : describeError(error));
      if (payment === 'cancelado') toast('Pago cancelado');
    }
  }

  function choosePlan(planId) {
    const plan = (state.publicInfo && state.publicInfo.plans || []).find((item) => item.plan_id === planId);
    if (!plan || !plan.purchasable) return;
    if (state.me) {
      startCheckout(planId);
      return;
    }
    state.pendingPlan = planId;
    const signup = Boolean(state.publicInfo && state.publicInfo.auth && state.publicInfo.auth.signup);
    showAuth(signup ? 'register' : 'login');
  }

  async function logout() {
    try {
      await api('POST', '/auth/logout', { retry: false });
    } catch (error) {
      toast(`No se pudo revocar la sesión en el servidor: ${describeError(error)}`, 'error');
    }
    showHome();
    toast('Sesión cerrada');
  }

  // -- tabs -------------------------------------------------------------
  function switchView(view, options = {}) {
    if (view !== 'runs') stopJobPoll();
    state.view = view;
    document.querySelectorAll('.tab').forEach((tab) => {
      const active = tab.dataset.view === view;
      tab.classList.toggle('active', active);
      if (active) tab.setAttribute('aria-current', 'page');
      else tab.removeAttribute('aria-current');
    });
    document.querySelectorAll('.view').forEach((section) => {
      section.hidden = section.id !== `view-${view}`;
    });
    banner('');
    const loader = {
      overview: () => loadOverview(),
      agents: () => loadAgents(),
      tools: () => loadTools(),
      runs: () => loadRuns(options),
      approvals: () => loadApprovals(),
      audit: () => loadAudit(),
      devices: () => loadDevices(),
    }[view];
    if (loader) return loader(options).catch(fail);
    return Promise.resolve();
  }

  // -- overview ---------------------------------------------------------
  function renderOverview(me) {
    const account = me.account || {};
    const tenant = me.tenant || {};
    const subscription = me.subscription;
    const actions = $('overview-actions');
    if (actions) actions.hidden = !subscription;
    const accountBox = $('overview-account');
    clear(accountBox);
    const initial = String(account.email || tenant.name || '?').trim().charAt(0).toUpperCase() || '?';
    accountBox.append(h('div', { class: 'card' },
      h('div', { class: 'profile-head' },
        h('div', { class: 'avatar', attrs: { 'aria-hidden': 'true' }, text: initial }),
        h('div', {},
          h('h2', { text: tenant.name || 'Cuenta' }),
          h('p', { class: 'muted small', text: account.email || '—' }))),
      dl([
        ['Rol', ROLE_LABELS[account.role] || humanize(account.role)],
        ['ID de la organización', account.tenant_id],
        ['ID del dispositivo', account.device_id],
        ['ID de la sesión', account.session_id],
      ])));
    if (subscription) accountBox.append(h('div', { class: 'card' },
      h('h2', { text: 'Inicia un análisis' }),
      h('ol', { class: 'steps' },
        h('li', {}, h('strong', { text: 'Elige un agente y una habilidad' }),
          h('span', { text: 'Usa solo los agentes habilitados por tu plan.' })),
        h('li', {}, h('strong', { text: 'Sube un archivo del proyecto' }),
          h('span', { text: 'Envía un archivo .zip, .tar.gz o .tgz a tu espacio privado.' })),
        h('li', {}, h('strong', { text: 'Sigue el progreso y recoge los resultados' }),
          h('span', { text: 'Abre Ejecuciones para ver el estado, los eventos y los artefactos descargables.' }))),
      h('div', { class: 'run-actions' },
        h('button', { type: 'button', text: 'Nuevo análisis', on: { click: () => switchView('runs') } }))));

    const planBox = $('overview-plan');
    clear(planBox);
    if (!subscription) {
      const purchasable = (state.publicInfo && state.publicInfo.plans || []).filter((plan) => plan.purchasable);
      const billingEnabled = Boolean(state.publicInfo && state.publicInfo.billing && state.publicInfo.billing.enabled);
      const card = h('div', { class: 'card' },
        h('h2', { text: 'Activa tu plan' }),
        h('p', { text: 'Tu cuenta aún no tiene una suscripción activa. Elige un plan para empezar a ejecutar análisis.' }));
      if (purchasable.length) {
        card.append(h('div', { class: 'plans-grid plans-grid-compact' },
          purchasable.map((plan) => renderPlanCard(plan))));
      } else {
        card.append(h('p', {
          class: 'muted small',
          text: billingEnabled
            ? 'No hay planes disponibles para compra en este momento.'
            : 'El pago online aún no está configurado. Contacta con el administrador para activar tu plan.',
        }));
      }
      planBox.append(card);
      return;
    }
    const limits = subscription.limits || {};
    planBox.append(h('div', { class: 'card' },
      h('div', { class: 'plan-head' },
        h('div', {},
          h('p', { class: 'plan-name', text: humanize(subscription.plan_id) }),
          h('p', { class: 'muted small', text: `Finaliza el ${formatDate(subscription.period_end)}` })),
        badge(subscription.status, statusLabel(subscription.status))),
      dl([
        ['Periodo', `${formatDate(subscription.period_start)} – ${formatDate(subscription.period_end)}`],
        ['Ejecuciones / mes', formatCount(limits.executions_per_month)],
        ['Trabajos concurrentes', formatCount(limits.concurrent_jobs)],
        ['Agentes habilitados', formatCount(limits.enabled_agents)],
        ['Límite de almacenamiento', formatBytes(limits.artifact_storage_bytes)],
        ['Acceso a herramientas', TOOL_ACCESS_LABELS[subscription.tool_access] || humanize(subscription.tool_access)],
      ])));
    const quota = me.quota;
    if (quota) {
      const execLimit = Number(limits.executions_per_month) || 0;
      const execUsed = Number(quota.executions_used) || 0;
      const storageLimit = Number(limits.artifact_storage_bytes) || 0;
      const storageUsed = Number(quota.storage_bytes_used) || 0;
      planBox.append(h('div', { class: 'card' },
        h('h2', { text: 'Consumo de este periodo' }),
        h('div', { class: 'metrics' },
          metric('Ejecuciones', `${formatCount(execUsed)} de ${formatCount(execLimit)}`, execUsed, execLimit),
          metric('Almacenamiento de artefactos', `${formatBytes(storageUsed)} de ${formatBytes(storageLimit)}`, storageUsed, storageLimit)),
        dl([
          ['Reservadas', formatCount(quota.executions_reserved)],
          ['Iniciadas', formatCount(quota.executions_started)],
          ['Liberadas', formatCount(quota.executions_released)],
          ['En curso', formatCount(quota.executions_in_flight)],
          ['Fin del periodo', formatDate(quota.period_end)],
          ['Gestión de créditos', quota.credits_authority === 'platform' ? 'Cyber Core' : humanize(quota.credits_authority)],
        ])));
    }
  }

  async function loadOverview() {
    const me = await api('GET', '/me');
    state.me = me;
    renderOverview(me);
  }

  // -- agents -----------------------------------------------------------
  async function ensureAgents() {
    if (state.agents) return state.agents;
    const data = await api('GET', '/agents');
    state.agents = data.agents || [];
    return state.agents;
  }

  async function loadAgents(options = {}) {
    const agents = await ensureAgents();
    const list = $('agents-list');
    clear(list);
    if (!agents.length) {
      list.append(h('p', { class: 'empty-state', text: 'No hay agentes habilitados para este plan.' }));
      clear($('agent-detail'));
      $('agent-detail').append(h('p', { class: 'muted', text: 'Tu plan actual no incluye agentes del catálogo. Activa o mejora tu plan para verlos.' }));
      return;
    }
    for (const agent of agents) {
      const selected = state.agentDetail && state.agentDetail.agent_id === agent.agent_id;
      list.append(h('button', {
        type: 'button',
        class: `item item-button${selected ? ' selected' : ''}`,
        dataset: { agentId: agent.agent_id },
        on: { click: () => selectAgent(agent.agent_id).catch(fail) },
      },
      h('span', { class: 'meta' },
        h('strong', { text: agent.name || agent.agent_id }),
        h('span', { class: 'muted small', text: agent.agent_id }),
        h('span', { class: 'chip', text: DOMAIN_LABELS[agent.domain] || humanize(agent.domain || 'general') })),
      h('span', { class: 'item-side', text: 'Ver detalles' })));
    }
    const targetId = options.agentId || (state.agentDetail && state.agentDetail.agent_id)
      || (agents[0] && agents[0].agent_id);
    if (targetId) await selectAgent(targetId);
  }

  async function selectAgent(agentId) {
    const detail = await api('GET', `/agents/${encodeURIComponent(agentId)}`);
    state.agentDetail = detail;
    document.querySelectorAll('#agents-list .item').forEach((item) => {
      item.classList.toggle('selected', item.dataset.agentId === agentId);
    });
    renderAgentDetail(detail);
  }

  function renderAgentDetail(detail) {
    const box = $('agent-detail');
    clear(box);
    const skills = detail.skills || [];
    const skillTable = h('div', { class: 'table-wrap' },
      h('table', { class: 'skills-table' },
        h('thead', {}, h('tr', {},
          h('th', { text: 'Habilidad' }), h('th', { text: 'Analizar' }), h('th', { text: 'Herramientas de solo lectura' }))),
        h('tbody', {},
          skills.map((skill) => h('tr', {},
            h('td', { class: 'mono', text: skill.skill_id }),
            h('td', {}, badge(skill.analyze_available ? 'succeeded' : 'blocked', skill.analyze_available ? 'Disponible' : 'Bloqueada')),
            h('td', { text: (skill.read_only_tools || []).join(', ') || '—' }))))));
    box.append(
      h('h2', { text: detail.name || detail.agent_id }),
      h('p', { class: 'muted', text: detail.description || '' }),
      dl([
        ['ID del agente', detail.agent_id],
        ['Dominio', DOMAIN_LABELS[detail.domain] || humanize(detail.domain)],
        ['Nivel de confianza', TRUST_LABELS[detail.trust_level] || humanize(detail.trust_level)],
        ['Modos', (detail.execution_profiles || []).join(', ')],
        ['Herramientas permitidas', (detail.allowed_tools || []).join(', ')],
      ]),
      h('h3', { text: 'Habilidades' }),
      skillTable,
      h('div', { class: 'run-actions' },
        h('button', {
          type: 'button', text: 'Crear una ejecución con este agente',
          on: { click: () => switchView('runs', { agentId: detail.agent_id }) },
        })));
  }

  // -- tools ------------------------------------------------------------
  async function loadTools() {
    const data = await api('GET', '/tools');
    const tools = data.tools || [];
    const wrap = $('tools-list');
    clear(wrap);
    if (!tools.length) {
      wrap.append(h('p', { class: 'empty-state', text: 'No hay herramientas disponibles para este plan.' }));
      return;
    }
    const table = h('table', {},
      h('thead', {}, h('tr', {},
        h('th', { text: 'Herramienta' }), h('th', { text: 'Nombre' }), h('th', { text: 'Riesgo' }),
        h('th', { text: 'Ejecución en servidor' }), h('th', { text: 'Aprobación' }), h('th', { text: 'Controlador' }))),
      h('tbody', {}, tools.map((tool) => h('tr', {},
        h('td', { class: 'mono', text: tool.tool_id }),
        h('td', { text: tool.name || '—' }),
        h('td', {}, badge(tool.risk || 'unknown', statusLabel(tool.risk || 'unknown'))),
        h('td', {}, badge(tool.executable_on_server ? 'read_only' : 'blocked', tool.executable_on_server ? 'Solo lectura' : 'No ejecutable')),
        h('td', {}, badge(tool.requires_approval ? 'pending' : 'none', tool.requires_approval ? 'Requerida' : 'No requerida')),
        h('td', { text: tool.handler_attached ? 'Conectado' : 'Sin conectar' })))));
    wrap.append(table);
  }

  // -- runs -------------------------------------------------------------
  async function ensureAgentOptions() {
    const agents = await ensureAgents();
    const select = $('run-agent');
    const current = select.value;
    clear(select);
    for (const agent of agents) {
      select.append(h('option', { value: agent.agent_id, text: `${agent.name || agent.agent_id} (${agent.agent_id})` }));
    }
    if (current && agents.some((agent) => agent.agent_id === current)) select.value = current;
  }

  async function fillSkills(agentId) {
    const detail = await api('GET', `/agents/${encodeURIComponent(agentId)}`);
    state.agentDetail = detail;
    const select = $('run-skill');
    clear(select);
    const usable = (detail.skills || []).filter((skill) => skill.analyze_available);
    for (const skill of usable) {
      select.append(h('option', { value: skill.skill_id, text: skill.name || skill.skill_id }));
    }
    if (!usable.length) {
      select.append(h('option', { value: '', text: 'Este agente no tiene ninguna habilidad de análisis de solo lectura' }));
    }
  }

  async function loadRuns(options = {}) {
    await ensureAgentOptions();
    const select = $('run-agent');
    if (options.agentId) select.value = options.agentId;
    if (select.value) await fillSkills(select.value);
    const jobs = await loadJobs();
    if (state.selectedJob && jobs.some((job) => job.id === state.selectedJob)) {
      await selectJob(state.selectedJob);
    } else if (jobs.length) {
      await selectJob(jobs[0].id);
    } else {
      state.selectedJob = null;
      renderJobEmpty();
    }
  }

  async function loadJobs() {
    const data = await api('GET', '/jobs?limit=50');
    const jobs = data.jobs || [];
    const list = $('jobs-list');
    clear(list);
    if (!jobs.length) {
      list.append(h('p', { class: 'empty-state', text: 'Aún no hay ejecuciones. Sube un proyecto arriba para iniciar tu primer análisis.' }));
      return jobs;
    }
    for (const job of jobs) {
      list.append(h('button', {
        type: 'button',
        class: `item item-button${state.selectedJob === job.id ? ' selected' : ''}`,
        dataset: { jobId: job.id },
        on: { click: () => selectJob(job.id).catch(fail) },
      },
      h('span', { class: 'meta' },
        h('strong', { text: job.agent_id }),
        h('span', { class: 'muted small', text: `${job.id} · ${formatDate(job.created_at)}` })),
      badge(job.status, statusLabel(job.status))));
    }
    return jobs;
  }

  function renderJobEmpty() {
    const box = $('job-detail');
    clear(box);
    box.append(h('h2', { text: 'Detalle de la ejecución' }),
      h('p', { class: 'empty-state', text: 'Selecciona una ejecución para ver su estado, eventos y artefactos.' }));
  }

  function stopJobPoll() {
    if (state.jobPoll) {
      clearInterval(state.jobPoll);
      state.jobPoll = null;
    }
  }

  async function selectJob(jobId) {
    stopJobPoll();
    state.selectedJob = jobId;
    const data = await api('GET', `/jobs/${encodeURIComponent(jobId)}`);
    renderJob(data);
    document.querySelectorAll('#jobs-list .item').forEach((item) => {
      item.classList.toggle('selected', item.dataset.jobId === state.selectedJob);
    });
    const job = data.job || {};
    if (!TERMINAL.has(job.status)) {
      state.jobPoll = setInterval(async () => {
        if (state.view !== 'runs' || state.selectedJob !== jobId) { stopJobPoll(); return; }
        try {
          const next = await api('GET', `/jobs/${encodeURIComponent(jobId)}`);
          renderJob(next);
          if (TERMINAL.has((next.job || {}).status)) {
            stopJobPoll();
            await loadJobs();
          }
        } catch (error) {
          stopJobPoll();
          fail(error);
        }
      }, 3000);
    }
  }

  function renderJob(data) {
    const job = data.job || {};
    const box = $('job-detail');
    clear(box);
    const actions = h('div', { class: 'run-actions' },
      h('button', {
        type: 'button', class: 'secondary', text: 'Actualizar',
        on: { click: () => selectJob(job.id).catch(fail) },
      }));
    if (!TERMINAL.has(job.status)) {
      actions.append(h('button', {
        type: 'button', class: 'danger', text: 'Cancelar ejecución',
        on: {
          click: async () => {
            if (!confirm(`¿Cancelar la ejecución ${job.id}?`)) return;
            try {
              await api('POST', `/jobs/${encodeURIComponent(job.id)}/cancel`);
              await selectJob(job.id);
              await loadJobs();
            } catch (error) { fail(error); }
          },
        },
      }));
    }
    box.append(
      h('div', { class: 'row-between' },
        h('h2', { text: 'Detalle de la ejecución' }),
        badge(job.status, statusLabel(job.status))),
      dl([
        ['ID', job.id],
        ['Agente', job.agent_id],
        ['Habilidad', job.skill_id],
        ['Objetivo', job.target],
        ['Intentos', job.attempts],
        ['Creada', formatDate(job.created_at)],
        ['Iniciada', formatDate(job.started_at)],
        ['Finalizada', formatDate(job.finished_at)],
        ['Error', job.error_code ? `${job.error_code}: ${job.error_detail || ''}` : '—'],
      ]),
      actions);

    const events = data.events || [];
    box.append(h('h3', { text: 'Eventos' }),
      events.length
        ? h('div', { class: 'list' }, events.map((event) => h('div', { class: 'item' },
          h('div', { class: 'meta' },
            h('strong', { text: event.event_type }),
            h('span', { class: 'muted small', text: formatDate(event.created_at) })))))
        : h('p', { class: 'empty-state', text: 'No hay eventos registrados.' }));

    const artifacts = data.artifacts || [];
    box.append(h('h3', { text: 'Artefactos' }));
    if (!artifacts.length) {
      box.append(h('p', { class: 'empty-state', text: 'Aún no se han generado artefactos.' }));
      return;
    }
    const list = h('div', { class: 'list' });
    for (const artifact of artifacts) {
      const row = h('div', { class: 'item' },
        h('div', { class: 'meta' },
          h('strong', { text: `${artifact.kind}: ${artifact.filename}` }),
          h('span', { class: 'muted small', text: `${formatBytes(artifact.size_bytes)} · sha256 ${artifact.sha256}` })),
        h('div', { class: 'run-actions' },
          h('a', {
            class: 'button secondary small-button', href: `${API}/artifacts/${encodeURIComponent(artifact.id)}/download`,
            attrs: { download: artifact.filename }, text: 'Descargar',
          }),
          artifact.kind === 'result'
            ? h('button', {
              type: 'button', class: 'secondary', text: 'Ver resultado',
              on: {
                click: async () => {
                  try {
                    const blob = await api('GET', `/artifacts/${encodeURIComponent(artifact.id)}/download`, { binary: true });
                    const text = await blob.text();
                    let rendered = text;
                    try { rendered = JSON.stringify(JSON.parse(text), null, 2); } catch (_) { /* raw */ }
                    clear(box);
                    box.append(h('h2', { text: 'Resultado' }), h('pre', { text: rendered }),
                      h('button', {
                        type: 'button', class: 'secondary', text: 'Volver a la ejecución',
                        on: { click: () => selectJob(job.id).catch(fail) },
                      }));
                  } catch (error) { fail(error); }
                },
              },
            })
            : null));
      list.append(row);
    }
    box.append(list);
  }

  async function submitRun(event) {
    event.preventDefault();
    const button = $('run-submit');
    const agentId = $('run-agent').value;
    const skillId = $('run-skill').value;
    const target = $('run-target').value.trim();
    const file = $('run-file').files[0];
    if (!agentId || !skillId) { banner('Elige un agente y una habilidad de análisis.'); return; }
    if (!target) { banner('La ruta es obligatoria.'); return; }
    if (!file) { banner('Elige un archivo del proyecto para subir.'); return; }
    button.disabled = true;
    button.textContent = 'Subiendo…';
    try {
      const artifact = await api('POST', '/artifacts', {
        body: file,
        headers: {
          'Content-Type': 'application/octet-stream',
          'X-File-Name': file.name,
        },
      });
      button.textContent = 'Enviando…';
      const created = await api('POST', '/jobs', {
        body: {
          agent_id: agentId,
          skill_id: skillId,
          mode: 'analyze',
          target,
          params: {},
          input_artifact_id: artifact.artifact.id,
          idempotency_key: clientId(),
        },
      });
      state.selectedJob = created.job.id;
      $('run-file').value = '';
      toast(`Ejecución ${created.job.id}: ${statusLabel(created.job.status)}`);
      await loadJobs();
      await selectJob(created.job.id);
    } catch (error) {
      fail(error);
    } finally {
      button.disabled = false;
      button.textContent = 'Subir y ejecutar análisis';
    }
  }

  // -- approvals --------------------------------------------------------
  async function loadApprovals() {
    const status = $('approval-status').value;
    const query = status ? `?status=${encodeURIComponent(status)}` : '';
    const data = await api('GET', `/approvals${query}`);
    const approvals = data.approvals || [];
    const list = $('approvals-list');
    clear(list);
    if (!approvals.length) {
      list.append(h('p', { class: 'empty-state', text: 'No hay aprobaciones para este filtro.' }));
      return;
    }
    for (const approval of approvals) {
      const meta = h('div', { class: 'meta' },
        h('strong', { text: `${approval.action} · ${approval.resource}` }),
        h('span', { class: 'muted small', text: `${approval.id} · riesgo ${statusLabel(approval.risk_level)} · vence ${formatDate(approval.expires_at)}` }),
        approval.reason ? h('span', { class: 'muted small', text: approval.reason }) : null);
      const item = h('div', { class: 'item approval-item' },
        h('div', { class: 'item-row' }, meta, badge(approval.status)));
      if (approval.status === 'pending') {
        const reason = h('input', {
          type: 'text', placeholder: 'Añade un motivo breve (mínimo 3 caracteres)', maxLength: 500,
          attrs: { 'aria-label': 'Motivo de la decisión' },
        });
        const decide = async (approved) => {
          if (reason.value.trim().length < 3) { toast('Se necesita un motivo de al menos 3 caracteres.', 'error'); reason.focus(); return; }
          try {
            await api('POST', `/approvals/${encodeURIComponent(approval.id)}/decision`, {
              body: { approved, reason: reason.value.trim() },
            });
            toast(approved ? 'Aprobación concedida' : 'Aprobación rechazada');
            await loadApprovals();
          } catch (error) { fail(error); }
        };
        item.append(
          h('div', { class: 'decision-panel' },
            reason,
            h('div', { class: 'run-actions' },
              h('button', { type: 'button', text: 'Aprobar', on: { click: () => decide(true) } }),
              h('button', { type: 'button', class: 'danger', text: 'Rechazar', on: { click: () => decide(false) } }))));
      }
      list.append(item);
    }
  }

  // -- audit ------------------------------------------------------------
  async function loadAudit() {
    const wrap = $('audit-list');
    clear(wrap);
    let data;
    try {
      data = await api('GET', '/audit?limit=100');
    } catch (error) {
      if (error.status === 403) {
        wrap.append(h('p', { class: 'muted', text: 'El historial de auditoría solo está disponible para propietarios y administradores.' }));
        return;
      }
      throw error;
    }
    const events = data.events || [];
    if (!events.length) {
      wrap.append(h('p', { class: 'empty-state', text: 'No hay eventos de auditoría para esta organización.' }));
      return;
    }
    wrap.append(h('table', {},
      h('thead', {}, h('tr', {},
        h('th', { text: 'Fecha' }), h('th', { text: 'Acción' }), h('th', { text: 'Decisión' }),
        h('th', { text: 'Recurso' }), h('th', { text: 'Actor' }), h('th', { text: 'Motivo' }))),
      h('tbody', {}, events.map((event) => h('tr', {},
        h('td', { text: formatDate(event.created_at) }),
        h('td', { text: event.action }),
        h('td', {}, badge(event.decision)),
        h('td', { text: event.resource }),
        h('td', { text: `${event.actor_type}:${event.actor_user_id || '—'}` }),
        h('td', { text: event.reason || '—' }))))));
  }

  // -- devices and sessions --------------------------------------------
  async function revoke(kind, id) {
    const what = kind === 'device' ? 'este dispositivo' : 'esta sesión';
    if (!confirm(`¿Revocar ${what}? Los tokens activos dejarán de funcionar de inmediato.`)) return;
    try {
      await api('DELETE', `/${kind}s/${encodeURIComponent(id)}`);
      toast(kind === 'device' ? 'Dispositivo revocado' : 'Sesión revocada');
      if (kind === 'session' && state.me && (state.me.account || {}).session_id === id) {
        showLogin('Tu sesión fue revocada.');
        return;
      }
      await loadDevices();
    } catch (error) { fail(error); }
  }

  async function loadDevices() {
    const devicesData = await api('GET', '/devices');
    const sessionsData = await api('GET', '/sessions');
    const me = state.me && state.me.account ? state.me.account : {};
    const devices = $('devices-list');
    const sessions = $('sessions-list');
    clear(devices);
    clear(sessions);
    const deviceRows = devicesData.devices || [];
    if (!deviceRows.length) devices.append(h('p', { class: 'empty-state', text: 'No hay dispositivos.' }));
    for (const device of deviceRows) {
      devices.append(h('div', { class: 'item' },
        h('div', { class: 'meta' },
          h('strong', { text: `${device.name}${device.id === me.device_id ? ' (este dispositivo)' : ''}` }),
          h('span', { class: 'chip', text: PLATFORM_LABELS[device.platform] || humanize(device.platform) }),
          h('span', { class: 'muted small', text: `Dispositivo ${device.id}` }),
          h('span', { class: 'muted small', text: `Último acceso: ${formatDate(device.last_seen_at)}` })),
        device.revoked_at
          ? badge('revoked')
          : h('button', { type: 'button', class: 'danger small-button', text: 'Revocar', on: { click: () => revoke('device', device.id) } })));
    }
    const sessionRows = sessionsData.sessions || [];
    if (!sessionRows.length) sessions.append(h('p', { class: 'empty-state', text: 'No hay sesiones.' }));
    for (const session of sessionRows) {
      sessions.append(h('div', { class: 'item' },
        h('div', { class: 'meta' },
          h('strong', { text: `${session.id}${session.id === me.session_id ? ' (actual)' : ''}` }),
          h('span', { class: 'muted small', text: `Dispositivo ${session.device_id}` }),
          h('span', { class: 'muted small', text: `Creada: ${formatDate(session.created_at)} · Último uso: ${formatDate(session.last_seen_at)}` })),
        session.revoked_at
          ? badge('revoked')
          : h('button', { type: 'button', class: 'danger small-button', text: 'Revocar', on: { click: () => revoke('session', session.id) } })));
    }
  }

  // -- events -----------------------------------------------------------
  function bindEvents() {
    $('login-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      const submit = $('login-submit');
      submit.disabled = true;
      try {
        await api('POST', '/auth/login', {
          retry: false,
          body: {
            email: $('login-email').value.trim(),
            password: $('login-password').value,
            device_name: 'Panel web de Cyber Core',
            platform: 'other',
          },
        });
        $('login-password').value = '';
        await completeAuth();
      } catch (error) {
        banner(describeError(error));
      } finally {
        submit.disabled = false;
      }
    });

    $('register-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      const submit = $('register-submit');
      const password = $('register-password').value;
      if (password.length < 10) {
        banner('La contraseña debe tener al menos 10 caracteres.');
        $('register-password').focus();
        return;
      }
      submit.disabled = true;
      try {
        await api('POST', '/auth/register', {
          retry: false,
          body: {
            organization_name: $('register-organization').value.trim(),
            display_name: $('register-name').value.trim(),
            email: $('register-email').value.trim(),
            password,
          },
        });
        $('register-password').value = '';
        await completeAuth();
      } catch (error) {
        banner(describeError(error));
      } finally {
        submit.disabled = false;
      }
    });

    document.querySelectorAll('.tab').forEach((tab) => {
      tab.addEventListener('click', () => switchView(tab.dataset.view));
    });

    document.addEventListener('click', (event) => {
      const target = event.target instanceof Element ? event.target.closest('[data-action]') : null;
      if (!target) return;
      const action = target.dataset.action;
      if (action === 'logout') logout();
      if (action === 'go-runs') switchView('runs');
      if (action === 'refresh-jobs') loadJobs().catch(fail);
      if (action === 'go-home') {
        if (target instanceof HTMLAnchorElement) event.preventDefault();
        showHome();
      }
      if (action === 'show-login') showAuth('login');
      if (action === 'show-register') {
        const signup = Boolean(state.publicInfo && state.publicInfo.auth && state.publicInfo.auth.signup);
        showAuth(signup ? 'register' : 'login');
      }
      if (action === 'choose-plan') choosePlan(target.dataset.plan);
    });

    document.querySelectorAll('.auth-tab').forEach((tab) => {
      tab.addEventListener('click', () => showAuth(tab.dataset.authTab));
    });

    $('run-agent').addEventListener('change', (event) => {
      fillSkills(event.target.value).catch(fail);
    });
    $('run-form').addEventListener('submit', submitRun);
    $('approval-status').addEventListener('change', () => loadApprovals().catch(fail));
  }

  bindEvents();
  boot();
})();
