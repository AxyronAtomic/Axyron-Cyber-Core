(() => {
  'use strict';

  const API = '/api/v1';
  const TERMINAL = new Set(['succeeded', 'failed', 'cancelled']);
  const state = {
    me: null,
    methods: null,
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

  function badge(status, label) {
    return h('span', { class: `badge ${status || ''}`, text: label || status || 'unknown' });
  }

  function formatDate(value) {
    if (!value) return '—';
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
  }

  function formatBytes(value) {
    const size = Number(value || 0);
    if (size < 1024) return `${size} B`;
    if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KiB`;
    if (size < 1024 * 1024 * 1024) return `${(size / (1024 * 1024)).toFixed(1)} MiB`;
    return `${(size / (1024 * 1024 * 1024)).toFixed(1)} GiB`;
  }

  function humanize(value) {
    const text = String(value || '').replace(/[_-]+/g, ' ').trim();
    if (!text) return '—';
    return text.replace(/\b[a-z]/g, (letter) => letter.toUpperCase());
  }

  const TOOL_ACCESS_LABELS = {
    read_only_proposals: 'Read-only proposals',
    controlled: 'Controlled execution',
    contract: 'Contract',
  };

  function formatCount(value) {
    const number = Number(value || 0);
    return Number.isFinite(number) ? number.toLocaleString() : String(value);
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
    'invalid-credentials': 'The email or password is incorrect.',
    'invalid-platform': 'This device type is not supported for sign-in.',
    'rate-limit-exceeded': 'Too many requests. Wait a moment and try again.',
    'authentication-required': 'Sign in to continue.',
    'csrf-token-invalid': 'Your session expired. Refresh the page and try again.',
    'active-paid-subscription-required': 'An active paid subscription is required for this workspace.',
    'agent-not-entitled': 'This agent is not included in your current plan.',
    'agent-not-found': 'That agent is not available.',
    'agent-has-no-read-only-analysis-skill': 'This agent has no read-only analysis skill available.',
    'execution-mode-not-supported': 'Only read-only analysis runs are supported here.',
    'project-artifact-not-found': 'The uploaded project could not be found. Upload it again.',
    'invalid-target': 'The target must be a folder inside the uploaded project.',
    'invalid-project-archive': 'The project archive could not be opened. Use a .zip, .tar.gz or .tgz file.',
    'unsupported-media-type': 'Use a .zip, .tar.gz or .tgz project archive.',
    'upload-too-large': 'The archive is larger than the upload limit.',
    'artifact-storage-quota-exceeded': 'The workspace storage limit is full.',
    'job-not-found': 'That run no longer exists.',
    'approval-not-found': 'That approval no longer exists.',
    'not-found': 'The requested item could not be found.',
    'service-unavailable': 'The service is temporarily unavailable. Try again shortly.',
    'database-unavailable': 'The service is temporarily unavailable. Try again shortly.',
  };

  function describeError(error) {
    if (!error) return 'unknown error';
    if (error.name === 'TypeError') return 'Network error. Check your connection and try again.';
    if (error.code && ERROR_MESSAGES[error.code]) return ERROR_MESSAGES[error.code];
    const code = error.code ? `${error.code}` : 'request-failed';
    const message = error.message && error.message !== error.code ? `: ${error.message}` : '';
    return `${code}${message}`;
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

  // -- session ----------------------------------------------------------
  async function ensureMethods() {
    try {
      state.methods = await api('GET', '/auth/methods', { retry: false });
    } catch (_) {
      // The panel stays unusable rather than guessing which sign-in to show.
      state.methods = { local: false, platform: false };
    }
    return state.methods;
  }

  function applyLoginMethods() {
    const methods = state.methods || { local: false, platform: false };
    $('login-form').hidden = !methods.local;
    $('platform-form').hidden = !methods.platform;
    $('login-unavailable').hidden = methods.local || methods.platform;
  }

  function focusLogin() {
    const platformOnly = state.methods && state.methods.platform && !state.methods.local;
    (platformOnly ? $('platform-token') : $('login-email')).focus();
  }

  function showLogin(message) {
    stopJobPoll();
    state.me = null;
    hideBoot();
    $('app-view').hidden = true;
    $('session-box').hidden = true;
    $('login-view').hidden = false;
    banner(message || '');
    if (state.methods) {
      applyLoginMethods();
      focusLogin();
      return;
    }
    ensureMethods().then(() => { applyLoginMethods(); focusLogin(); }).catch(() => {});
  }

  function hideBoot() {
    const boot = $('boot');
    if (boot) boot.hidden = true;
  }

  function showApp() {
    hideBoot();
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

  async function boot() {
    await ensureMethods();
    applyLoginMethods();
    try {
      const me = await api('GET', '/me', { retry: false });
      await enter(me);
      return;
    } catch (error) {
      if (error.status === 401 && await refreshSession().catch(() => false)) {
        try {
          await enter(await api('GET', '/me', { retry: false }));
          return;
        } catch (_) { /* fall through to sign-in */ }
      }
      showLogin(error.status === 401 ? '' : describeError(error));
    }
  }

  async function logout() {
    try {
      await api('POST', '/auth/logout', { retry: false });
    } catch (error) {
      toast(`Server revocation failed: ${describeError(error)}`, 'error');
    }
    showLogin('');
    toast('Signed out');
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
          h('h2', { text: tenant.name || 'Account' }),
          h('p', { class: 'muted small', text: account.email || '—' }))),
      dl([
        ['Role', humanize(account.role)],
        ['Tenant ID', account.tenant_id],
        ['Device ID', account.device_id],
        ['Session ID', account.session_id],
      ])));
    if (subscription) accountBox.append(h('div', { class: 'card' },
      h('h2', { text: 'Start an analysis' }),
      h('ol', { class: 'steps' },
        h('li', {}, h('strong', { text: 'Choose an agent and skill' }),
          h('span', { text: 'Use only the agents enabled by your plan.' })),
        h('li', {}, h('strong', { text: 'Upload a project archive' }),
          h('span', { text: 'Send a .zip, .tar.gz or .tgz file to your private workspace.' })),
        h('li', {}, h('strong', { text: 'Follow progress and collect results' }),
          h('span', { text: 'Open Runs to see status, events and downloadable artifacts.' }))),
      h('div', { class: 'run-actions' },
        h('button', { type: 'button', text: 'New analysis', on: { click: () => switchView('runs') } }))));

    const planBox = $('overview-plan');
    clear(planBox);
    if (!subscription) {
      planBox.append(h('div', { class: 'card' },
        h('h2', { text: 'Plan and license' }),
        h('p', { text: 'No active paid subscription is attached to this workspace.' }),
        h('p', { class: 'muted', text: 'A free AXYRON ATOMIC account does not grant Cyber Core execution. Execution stays blocked until the Platform issues a paid entitlement.' })));
      return;
    }
    const limits = subscription.limits || {};
    planBox.append(h('div', { class: 'card' },
      h('div', { class: 'plan-head' },
        h('div', {},
          h('p', { class: 'plan-name', text: humanize(subscription.plan_id) }),
          h('p', { class: 'muted small', text: `Period ends ${formatDate(subscription.period_end)}` })),
        badge(subscription.status, humanize(subscription.status))),
      dl([
        ['Period', `${formatDate(subscription.period_start)} – ${formatDate(subscription.period_end)}`],
        ['Executions / month', formatCount(limits.executions_per_month)],
        ['Concurrent jobs', formatCount(limits.concurrent_jobs)],
        ['Enabled agents', formatCount(limits.enabled_agents)],
        ['Storage limit', formatBytes(limits.artifact_storage_bytes)],
        ['Tool access', TOOL_ACCESS_LABELS[subscription.tool_access] || humanize(subscription.tool_access)],
      ])));
    const quota = me.quota;
    if (quota) {
      const execLimit = Number(limits.executions_per_month) || 0;
      const execUsed = Number(quota.executions_used) || 0;
      const storageLimit = Number(limits.artifact_storage_bytes) || 0;
      const storageUsed = Number(quota.storage_bytes_used) || 0;
      planBox.append(h('div', { class: 'card' },
        h('h2', { text: 'Usage this period' }),
        h('div', { class: 'metrics' },
          metric('Executions', `${formatCount(execUsed)} of ${formatCount(execLimit)}`, execUsed, execLimit),
          metric('Artifact storage', `${formatBytes(storageUsed)} of ${formatBytes(storageLimit)}`, storageUsed, storageLimit)),
        dl([
          ['Reserved', formatCount(quota.executions_reserved)],
          ['Started', formatCount(quota.executions_started)],
          ['Released', formatCount(quota.executions_released)],
          ['In flight', formatCount(quota.executions_in_flight)],
          ['Period ends', formatDate(quota.period_end)],
          ['Credits authority', humanize(quota.credits_authority)],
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
      list.append(h('p', { class: 'empty-state', text: 'No agents are entitled for this plan.' }));
      clear($('agent-detail'));
      $('agent-detail').append(h('p', { class: 'muted', text: 'The Platform entitlement did not include any catalog agents.' }));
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
        h('span', { class: 'chip', text: humanize(agent.domain || 'general') })),
      h('span', { class: 'item-side', text: 'View details' })));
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
          h('th', { text: 'Skill' }), h('th', { text: 'Analyze' }), h('th', { text: 'Read-only tools' }))),
        h('tbody', {},
          skills.map((skill) => h('tr', {},
            h('td', { class: 'mono', text: skill.skill_id }),
            h('td', {}, badge(skill.analyze_available ? 'succeeded' : 'blocked', skill.analyze_available ? 'Available' : 'Blocked')),
            h('td', { text: (skill.read_only_tools || []).join(', ') || '—' }))))));
    box.append(
      h('h2', { text: detail.name || detail.agent_id }),
      h('p', { class: 'muted', text: detail.description || '' }),
      dl([
        ['Agent id', detail.agent_id],
        ['Domain', humanize(detail.domain)],
        ['Trust level', humanize(detail.trust_level)],
        ['Modes', (detail.execution_profiles || []).join(', ')],
        ['Allowed tools', (detail.allowed_tools || []).join(', ')],
      ]),
      h('h3', { text: 'Skills' }),
      skillTable,
      h('div', { class: 'run-actions' },
        h('button', {
          type: 'button', text: 'Create a run with this agent',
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
      wrap.append(h('p', { class: 'empty-state', text: 'No tools are available for this plan.' }));
      return;
    }
    const table = h('table', {},
      h('thead', {}, h('tr', {},
        h('th', { text: 'Tool' }), h('th', { text: 'Name' }), h('th', { text: 'Risk' }),
        h('th', { text: 'Server execution' }), h('th', { text: 'Approval' }), h('th', { text: 'Handler' }))),
      h('tbody', {}, tools.map((tool) => h('tr', {},
        h('td', { class: 'mono', text: tool.tool_id }),
        h('td', { text: tool.name || '—' }),
        h('td', {}, badge(tool.risk || 'unknown', String(tool.risk || 'unknown').replace(/_/g, ' '))),
        h('td', {}, badge(tool.executable_on_server ? 'read_only' : 'blocked', tool.executable_on_server ? 'Read-only' : 'Not executable')),
        h('td', {}, badge(tool.requires_approval ? 'pending' : 'none', tool.requires_approval ? 'Required' : 'Not required')),
        h('td', { text: tool.handler_attached ? 'Attached' : 'Not attached' })))));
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
      select.append(h('option', { value: '', text: 'No read-only analysis skill for this agent' }));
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
      list.append(h('p', { class: 'empty-state', text: 'No runs yet. Upload a project above to start your first analysis.' }));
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
      badge(job.status, String(job.status || 'unknown').replace(/_/g, ' '))));
    }
    return jobs;
  }

  function renderJobEmpty() {
    const box = $('job-detail');
    clear(box);
    box.append(h('h2', { text: 'Job detail' }),
      h('p', { class: 'empty-state', text: 'Select a run to view its status, events and artifacts.' }));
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
        type: 'button', class: 'secondary', text: 'Refresh',
        on: { click: () => selectJob(job.id).catch(fail) },
      }));
    if (!TERMINAL.has(job.status)) {
      actions.append(h('button', {
        type: 'button', class: 'danger', text: 'Cancel job',
        on: {
          click: async () => {
            if (!confirm(`Cancel job ${job.id}?`)) return;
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
        h('h2', { text: 'Job detail' }),
        badge(job.status, String(job.status || 'unknown').replace(/_/g, ' '))),
      dl([
        ['Id', job.id],
        ['Agent', job.agent_id],
        ['Skill', job.skill_id],
        ['Target', job.target],
        ['Attempts', job.attempts],
        ['Created', formatDate(job.created_at)],
        ['Started', formatDate(job.started_at)],
        ['Finished', formatDate(job.finished_at)],
        ['Error', job.error_code ? `${job.error_code}: ${job.error_detail || ''}` : '—'],
      ]),
      actions);

    const events = data.events || [];
    box.append(h('h3', { text: 'Events' }),
      events.length
        ? h('div', { class: 'list' }, events.map((event) => h('div', { class: 'item' },
          h('div', { class: 'meta' },
            h('strong', { text: event.event_type }),
            h('span', { class: 'muted small', text: formatDate(event.created_at) })))))
        : h('p', { class: 'empty-state', text: 'No events recorded.' }));

    const artifacts = data.artifacts || [];
    box.append(h('h3', { text: 'Artifacts' }));
    if (!artifacts.length) {
      box.append(h('p', { class: 'empty-state', text: 'No artifacts produced yet.' }));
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
            attrs: { download: artifact.filename }, text: 'Download',
          }),
          artifact.kind === 'result'
            ? h('button', {
              type: 'button', class: 'secondary', text: 'View result',
              on: {
                click: async () => {
                  try {
                    const blob = await api('GET', `/artifacts/${encodeURIComponent(artifact.id)}/download`, { binary: true });
                    const text = await blob.text();
                    let rendered = text;
                    try { rendered = JSON.stringify(JSON.parse(text), null, 2); } catch (_) { /* raw */ }
                    clear(box);
                    box.append(h('h2', { text: 'Result' }), h('pre', { text: rendered }),
                      h('button', {
                        type: 'button', class: 'secondary', text: 'Back to job',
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
    if (!agentId || !skillId) { banner('Choose an agent and an analysis skill.'); return; }
    if (!target) { banner('Target is required.'); return; }
    if (!file) { banner('Choose a project archive to upload.'); return; }
    button.disabled = true;
    button.textContent = 'Uploading…';
    try {
      const artifact = await api('POST', '/artifacts', {
        body: file,
        headers: {
          'Content-Type': 'application/octet-stream',
          'X-File-Name': file.name,
        },
      });
      button.textContent = 'Submitting…';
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
      toast(`Job ${created.job.id} ${created.job.status}`);
      await loadJobs();
      await selectJob(created.job.id);
    } catch (error) {
      fail(error);
    } finally {
      button.disabled = false;
      button.textContent = 'Upload and run analysis';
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
      list.append(h('p', { class: 'empty-state', text: 'No approvals for this filter.' }));
      return;
    }
    for (const approval of approvals) {
      const meta = h('div', { class: 'meta' },
        h('strong', { text: `${approval.action} · ${approval.resource}` }),
        h('span', { class: 'muted small', text: `${approval.id} · risk ${humanize(approval.risk_level)} · expires ${formatDate(approval.expires_at)}` }),
        approval.reason ? h('span', { class: 'muted small', text: approval.reason }) : null);
      const item = h('div', { class: 'item approval-item' },
        h('div', { class: 'item-row' }, meta, badge(approval.status)));
      if (approval.status === 'pending') {
        const reason = h('input', {
          type: 'text', placeholder: 'Add a short reason (at least 3 characters)', maxLength: 500,
          attrs: { 'aria-label': 'Decision reason' },
        });
        const decide = async (approved) => {
          if (reason.value.trim().length < 3) { toast('A reason of at least 3 characters is required.', 'error'); reason.focus(); return; }
          try {
            await api('POST', `/approvals/${encodeURIComponent(approval.id)}/decision`, {
              body: { approved, reason: reason.value.trim() },
            });
            toast(approved ? 'Approval granted' : 'Approval rejected');
            await loadApprovals();
          } catch (error) { fail(error); }
        };
        item.append(
          h('div', { class: 'decision-panel' },
            reason,
            h('div', { class: 'run-actions' },
              h('button', { type: 'button', text: 'Approve', on: { click: () => decide(true) } }),
              h('button', { type: 'button', class: 'danger', text: 'Reject', on: { click: () => decide(false) } }))));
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
        wrap.append(h('p', { class: 'muted', text: 'Audit history is available to owners and admins only.' }));
        return;
      }
      throw error;
    }
    const events = data.events || [];
    if (!events.length) {
      wrap.append(h('p', { class: 'empty-state', text: 'No audit events for this tenant.' }));
      return;
    }
    wrap.append(h('table', {},
      h('thead', {}, h('tr', {},
        h('th', { text: 'Time' }), h('th', { text: 'Action' }), h('th', { text: 'Decision' }),
        h('th', { text: 'Resource' }), h('th', { text: 'Actor' }), h('th', { text: 'Reason' }))),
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
    if (!confirm(`Revoke this ${kind}? Active tokens stop working immediately.`)) return;
    try {
      await api('DELETE', `/${kind}s/${encodeURIComponent(id)}`);
      toast(`${kind === 'device' ? 'Device' : 'Session'} revoked`);
      if (kind === 'session' && state.me && (state.me.account || {}).session_id === id) {
        showLogin('Your session was revoked.');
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
    if (!deviceRows.length) devices.append(h('p', { class: 'empty-state', text: 'No devices.' }));
    for (const device of deviceRows) {
      devices.append(h('div', { class: 'item' },
        h('div', { class: 'meta' },
          h('strong', { text: `${device.name}${device.id === me.device_id ? ' (this device)' : ''}` }),
          h('span', { class: 'chip', text: device.platform }),
          h('span', { class: 'muted small', text: `Device ${device.id}` }),
          h('span', { class: 'muted small', text: `Last seen ${formatDate(device.last_seen_at)}` })),
        device.revoked_at
          ? badge('revoked')
          : h('button', { type: 'button', class: 'danger small-button', text: 'Revoke', on: { click: () => revoke('device', device.id) } })));
    }
    const sessionRows = sessionsData.sessions || [];
    if (!sessionRows.length) sessions.append(h('p', { class: 'empty-state', text: 'No sessions.' }));
    for (const session of sessionRows) {
      sessions.append(h('div', { class: 'item' },
        h('div', { class: 'meta' },
          h('strong', { text: `${session.id}${session.id === me.session_id ? ' (current)' : ''}` }),
          h('span', { class: 'muted small', text: `Device ${session.device_id}` }),
          h('span', { class: 'muted small', text: `Created ${formatDate(session.created_at)} · seen ${formatDate(session.last_seen_at)}` })),
        session.revoked_at
          ? badge('revoked')
          : h('button', { type: 'button', class: 'danger small-button', text: 'Revoke', on: { click: () => revoke('session', session.id) } })));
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
            device_name: 'Axyron Web Panel',
            platform: 'other',
          },
        });
        $('login-password').value = '';
        await enter(await api('GET', '/me', { retry: false }));
      } catch (error) {
        banner(describeError(error));
      } finally {
        submit.disabled = false;
      }
    });

    $('platform-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      const submit = $('platform-submit');
      const input = $('platform-token');
      const token = input.value.trim();
      if (!token) { banner('Enter the Platform session token.'); return; }
      submit.disabled = true;
      try {
        await api('POST', '/auth/platform', {
          retry: false,
          body: {
            platform_token: token,
            device_name: 'Axyron Web Panel',
            platform: 'other',
          },
        });
        input.value = '';
        await enter(await api('GET', '/me', { retry: false }));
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
