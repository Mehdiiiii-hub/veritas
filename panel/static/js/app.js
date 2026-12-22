/* Veritas panel — single-page app (no framework, no inline scripts: works under a strict CSP). */
(function () {
  'use strict';

  // ------------------------------------------------------------------ helpers

  /** Build a DOM element. Children that are strings become text nodes, so player data can never inject HTML. */
  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class') node.className = v;
      else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
      else if (k === 'dataset') Object.assign(node.dataset, v);
      else if (k === 'style') node.style.cssText = v; // CSSOM is allowed by the CSP, style="" attributes are not
      else node.setAttribute(k, v === true ? '' : v);
    }
    for (const c of children.flat(Infinity)) {
      if (c === undefined || c === null || c === false) continue;
      node.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return node;
  }

  const $ = (sel) => document.querySelector(sel);

  async function api(method, path, body) {
    const res = await fetch(path, {
      method,
      credentials: 'same-origin',
      headers: body !== undefined ? { 'Content-Type': 'application/json' } : {},
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    let data = null;
    try { data = await res.json(); } catch (_) { /* empty body */ }
    if (res.status === 401 && path !== '/api/login') { showLogin(); throw new Error('Session expirée'); }
    if (!res.ok) {
      let msg = data && data.detail;
      if (Array.isArray(msg)) msg = msg.map((d) => d.msg.replace(/^Value error, /, '')).join(' — ');
      throw new Error(msg || `Erreur ${res.status}`);
    }
    return data;
  }

  let toastTimer;
  function toast(msg, isError) {
    const t = $('#toast');
    t.textContent = msg;
    t.className = `toast show${isError ? ' error' : ''}`;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { t.className = 'toast'; }, 3200);
  }

  const fmtDate = (iso) => {
    if (!iso) return '—';
    const d = new Date(iso);
    return isNaN(d) ? String(iso) : d.toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'medium' });
  };
  const fmtBytes = (n) => {
    if (!n && n !== 0) return '—';
    const u = ['o', 'Ko', 'Mo', 'Go'];
    let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
  };
  const relTime = (iso) => {
    const s = Math.round((Date.now() - new Date(iso)) / 1000);
    if (s < 60) return `il y a ${s}s`;
    if (s < 3600) return `il y a ${Math.floor(s / 60)} min`;
    if (s < 86400) return `il y a ${Math.floor(s / 3600)} h`;
    return fmtDate(iso);
  };

  async function copy(text) {
    try { await navigator.clipboard.writeText(text); toast('Copié'); }
    catch (_) { toast('Copie impossible', true); }
  }

  function download(name, text, type) {
    const url = URL.createObjectURL(new Blob([text], { type }));
    const a = el('a', { href: url, download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  const STATUS = {
    pending: ['En attente', 'blue'], running: ['En cours', 'amber'], done: ['Terminé', 'plain'], expired: ['Expiré', ''],
  };
  const VERDICT = {
    detected: ['Détecté', 'red'], suspect: ['Suspect', 'red'], clean: ['Clean', 'green'], incomplete: ['Incomplet', 'amber'],
  };
  const SEVERITY = { high: ['Élevée', 'red'], medium: ['Moyenne', 'amber'], low: ['Faible', 'blue'], info: ['Info', ''] };
  const KIND = { service: ['Service', 'violet'], process: ['Processus', 'blue'], sha1: ['SHA-1', 'amber'] };
  const badge = (map, key) => {
    const [label, color] = map[key] || [key || '—', ''];
    return el('span', { class: `badge ${color}` }, label);
  };

  // ------------------------------------------------------------------ auth

  function showLogin() {
    stopPolling();
    $('#app-view').classList.add('hidden');
    $('#login-view').classList.remove('hidden');
    $('#password').value = '';
    $('#password').focus();
  }

  function showApp() {
    $('#login-view').classList.add('hidden');
    $('#app-view').classList.remove('hidden');
    route();
  }

  $('#login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('#login-error').textContent = '';
    try {
      await api('POST', '/api/login', { password: $('#password').value });
      showApp();
    } catch (err) {
      $('#login-error').textContent = err.message === 'Wrong password' ? 'Mot de passe incorrect' : err.message;
    }
  });

  $('#logout').addEventListener('click', async () => {
    await api('POST', '/api/logout').catch(() => {});
    showLogin();
  });

  // ------------------------------------------------------------------ router

  let pollTimer = null;
  function stopPolling() { clearInterval(pollTimer); pollTimer = null; }

  function route() {
    stopPolling();
    const hash = location.hash || '#/checks';
    const [, section, id] = hash.split('/');
    document.querySelectorAll('[data-nav]').forEach((a) => a.classList.toggle('active', a.dataset.nav === section));
    const main = $('#main');
    main.replaceChildren();
    const render = { checks: id ? () => renderCheck(main, Number(id)) : () => renderChecks(main),
      strings: () => renderStrings(main), scanner: () => renderScanner(main) }[section];
    (render || (() => { location.hash = '#/checks'; }))();
  }
  window.addEventListener('hashchange', () => { if (!$('#app-view').classList.contains('hidden')) route(); });

  // ------------------------------------------------------------------ checks list

  async function renderChecks(main) {
    const labelInput = el('input', { class: 'grow', placeholder: 'Pseudo / ID du joueur (optionnel)', maxlength: 100 });
    const pinSlot = el('div');
    const tbody = el('tbody');

    const form = el('form', { class: 'row', onsubmit: async (e) => {
      e.preventDefault();
      try {
        const c = await api('POST', '/api/checks', { label: labelInput.value });
        labelInput.value = '';
        pinSlot.replaceChildren(el('div', { class: 'card card-body pin-box' },
          el('div', { class: 'pin' }, c.pin),
          el('div', { class: 'stack', style: 'gap:6px' },
            c.scanner_ready
              ? el('div', null, 'Le joueur colle cette commande dans PowerShell : Veritas se télécharge et le check démarre tout seul.')
              : el('div', null, 'Donne ce PIN au joueur. Il lance le scanner en administrateur et le saisit.'),
            c.scanner_ready ? el('div', { class: 'mono break' }, c.command) : null,
            el('div', { class: 'muted' }, `Valable jusqu'à ${fmtDate(c.expires_at)} · usage unique`)),
          el('button', { class: 'btn btn-sm', type: 'button', onclick: () => copy(c.scanner_ready ? c.command : c.pin) },
            c.scanner_ready ? 'Copier la commande' : 'Copier le PIN')));
        await refresh();
      } catch (err) { toast(err.message, true); }
    } }, labelInput, el('button', { class: 'btn btn-primary', type: 'submit' }, 'Générer un PIN'));

    main.append(
      el('div', { class: 'page-head' }, el('div', null, el('h1', null, 'Checks'),
        el('p', { class: 'muted' }, 'Crée un PIN, le joueur lance le scanner, le résultat arrive ici.'))),
      el('div', { class: 'stack' },
        el('div', { class: 'card card-body stack' }, form, pinSlot),
        el('div', { class: 'card' }, el('div', { class: 'table-wrap' }, el('table', null,
          el('thead', null, el('tr', null, ['PIN', 'Joueur', 'Statut', 'Verdict', 'Créé', ''].map((h) => el('th', null, h)))),
          tbody)))));

    async function refresh() {
      const { checks } = await api('GET', '/api/checks');
      if (!checks.length) {
        tbody.replaceChildren(el('tr', null, el('td', { colspan: 6, class: 'empty' }, 'Aucun check pour le moment.')));
        return;
      }
      tbody.replaceChildren(...checks.map((c) => el('tr', null,
        el('td', { class: 'mono' }, c.pin),
        el('td', null, c.label || el('span', { class: 'muted' }, '—')),
        el('td', null, badge(STATUS, c.status)),
        el('td', null, c.verdict ? badge(VERDICT, c.verdict) : el('span', { class: 'muted' }, '—')),
        el('td', { class: 'muted' }, relTime(c.created_at)),
        el('td', { class: 'actions' },
          c.status === 'done' ? el('a', { class: 'btn btn-sm', href: `#/checks/${c.id}` }, 'Voir le résultat') : null, ' ',
          el('button', { class: 'btn btn-sm btn-danger', onclick: async () => {
            if (!confirm(`Supprimer le check ${c.pin} ?`)) return;
            try { await api('DELETE', `/api/checks/${c.id}`); await refresh(); } catch (err) { toast(err.message, true); }
          } }, 'Supprimer')))));
      const live = checks.some((c) => c.status === 'pending' || c.status === 'running');
      if (live && !pollTimer) pollTimer = setInterval(() => refresh().catch(() => {}), 4000);
      if (!live) stopPolling();
    }
    await refresh().catch((err) => toast(err.message, true));
  }

  // ------------------------------------------------------------------ check detail

  async function renderCheck(main, id) {
    let check;
    try { check = await api('GET', `/api/checks/${id}`); }
    catch (err) { main.append(el('p', { class: 'muted' }, err.message)); return; }

    const r = check.result || {};
    const detections = r.detections || [];
    const scans = r.process_scans || [];
    const sys = r.system || {};
    const findings = r.findings || [];
    const alerts = findings.filter((f) => f.severity === 'high' || f.severity === 'medium').length;

    main.append(el('div', { class: 'page-head' },
      el('div', null, el('a', { href: '#/checks', class: 'muted' }, '← Checks'),
        el('h1', null, `Check ${check.pin}`, check.label ? el('span', { class: 'muted' }, ` · ${check.label}`) : null)),
      el('button', { class: 'btn', onclick: () => download(`veritas-${check.pin}.json`, JSON.stringify(check, null, 2), 'application/json') },
        'Exporter JSON')));

    if (check.status !== 'done') {
      main.append(el('div', { class: 'verdict waiting' }, el('div', { class: 'big' }, 'EN ATTENTE'),
        el('div', null, 'Le scanner n’a pas encore envoyé de résultat.')));
      return;
    }

    const verdictText = { detected: 'DÉTECTÉ', suspect: 'SUSPECT', clean: 'CLEAN', incomplete: 'INCOMPLET' }[check.verdict] || check.verdict;
    const verdictHint = {
      detected: `${detections.length} signature(s) de cheat trouvée(s).`,
      suspect: 'Aucune signature connue, mais des traces graves sont à vérifier ci-dessous.',
      clean: 'Aucune signature ni trace grave trouvée.',
      incomplete: 'Au moins une analyse n’a pas pu aller au bout : ne conclus pas à un PC clean.',
    }[check.verdict];
    const scanned = scans.reduce((s, p) => s + (p.bytes_scanned || 0), 0);

    const sections = [
      el('div', { class: `verdict ${check.verdict}` },
        el('div', null, el('div', { class: 'big' }, verdictText), el('div', null, verdictHint)),
        el('div', { class: 'facts' },
          el('div', null, el('b', null, detections.length), 'signatures'),
          el('div', null, el('b', null, alerts), 'alertes'),
          el('div', null, el('b', null, fmtBytes(scanned)), 'mémoire lue'),
          el('div', null, el('b', null, r.sha1_scan ? r.sha1_scan.files_hashed : '—'), 'fichiers hashés'),
          el('div', null, el('b', null, r.duration_ms ? `${(r.duration_ms / 1000).toFixed(1)} s` : '—'), 'durée'))),
    ];

    sections.push(filterTable('Alertes', ['Gravité', 'Catégorie', 'Alerte', 'Détail', 'Date'],
      findings.map((f) => [
        badge(SEVERITY, f.severity),
        f.category || '—',
        el('b', null, f.title || '—'),
        el('div', null, f.detail || '', f.path ? el('div', { class: 'mono break' }, f.path) : null),
        el('span', { class: 'muted' }, fmtDate(f.time)),
      ]),
      findings.map((f) => `${f.title} ${f.detail || ''} ${f.path || ''}`), 'Aucune alerte.'));

    sections.push(table('Signatures détectées', ['Type', 'Client', 'Processus / Source', 'String', 'Détail'],
      detections.map((d) => [
        el('span', { class: 'badge red' }, { sha1: 'SHA-1', pe: 'Fichier (PE)' }[d.type] || 'Mémoire'),
        el('b', null, d.client || '—'),
        d.type !== 'memory' ? (d.source || '—') : `${d.process || '—'}${d.pid ? ` (PID ${d.pid})` : ''}`,
        el('span', { class: 'mono break' }, d.value),
        d.type !== 'memory' ? el('span', { class: 'mono break' }, d.path || '—')
          : el('div', null, `${d.encoding || '—'}, ${d.hits || 0} occurrence(s)`,
              (d.contexts || []).map((c) => el('div', { class: 'mono break' }, c))),
      ]), 'Aucune signature connue trouvée.'));

    const traces = r.execution_traces || [];
    const traceState = (t) => t.exists === false ? el('span', { class: 'badge amber' }, 'Supprimé')
      : t.exists === true ? (t.signed ? el('span', { class: 'badge green' }, 'Signé') : el('span', { class: 'badge blue' }, 'Non signé'))
      : el('span', { class: 'badge' }, 'Nom seul');
    const KINDS = { alert: 'Alerte', usb: 'USB', discord: 'Discord', execution: 'Exécution', file: 'Fichier', install: 'Installation' };
    const timeline = r.timeline || [];
    sections.push(filterTable('Chronologie (alertes 14 jours, autres traces 3 jours)', ['Date', 'Type', 'Événement'],
      timeline.map((t) => [
        el('span', { class: 'muted' }, fmtDate(t.time)),
        t.severity ? badge({ [t.severity]: [KINDS[t.kind] || t.kind, (SEVERITY[t.severity] || [])[1]] }, t.severity) : (KINDS[t.kind] || t.kind),
        el('div', null, t.severity ? el('b', null, t.text) : t.text, t.path ? el('div', { class: 'mono break' }, t.path) : null),
      ]),
      timeline.map((t) => `${t.text} ${t.path || ''}`), 'Aucune trace datée récente.'));

    const ORIGIN = { download: 'Téléchargé', cache: 'Cache Discord', folder: 'Dossier Discord' };
    sections.push(filterTable('Discord : fichiers reçus, téléchargés ou cachés', ['Date', 'Origine', 'Fichier', 'Adresse / emplacement'],
      (r.discord || []).map((d) => [
        fmtDate(d.time), ORIGIN[d.kind] || d.kind,
        el('span', { class: 'mono break' }, d.name + (d.signed === false ? ' (non signé)' : '')),
        el('span', { class: 'mono break' }, d.path || d.url || ''),
      ]),
      (r.discord || []).map((d) => `${d.name} ${d.path || d.url || ''}`), 'Aucun programme ni archive venu de Discord.'));

    sections.push(filterTable('Programmes lancés (mémoire DPS / PcaSvc)', ['État', 'Programme', 'Compilé le (DPS)', 'Source'],
      traces.map((t) => [traceState(t), el('span', { class: 'mono break' }, t.path || t.name),
        el('span', { class: 'mono' }, t.compiled || '—'), (t.sources || []).join(', ')]),
      traces.map((t) => `${t.path || t.name} ${t.compiled || ''}`),
      'Aucune trace retrouvée (services arrêtés ou PC redémarré).'));

    const events = r.file_events || [];
    const ACTION = { renamed: ['Renommé', 'amber'], deleted: ['Supprimé', 'red'], created: ['Créé', 'blue'] };
    sections.push(filterTable('Journal NTFS : exécutables créés, renommés, supprimés (7 jours)', ['Date', 'Action', 'Fichier', 'Ancien nom'],
      events.map((e) => [el('span', { class: 'muted' }, fmtDate(e.time)), badge(ACTION, e.action),
        el('span', { class: 'mono break' }, e.full_path || e.name), e.old_name ? el('span', { class: 'mono' }, e.old_name) : '—']),
      events.map((e) => `${e.full_path || e.name} ${e.old_name || ''}`),
      'Aucun événement (journal désactivé ou vide).'));

    const commands = r.commands || [];
    sections.push(table('Commandes de contournement (PowerShell, Win+R)', ['Gravité', 'Source', 'Commande', 'Pourquoi'],
      commands.map((c) => [badge(SEVERITY, c.severity), c.source, el('span', { class: 'mono break' }, c.command), c.reason]),
      'Aucune commande de contournement.'));

    const apps = r.installed_apps || [];
    sections.push(filterTable('Applications installées (14 j) et désinstallées (7 j)', ['Application', 'Éditeur', 'Emplacement', 'Installée', 'Désinstallée'],
      apps.map((a) => [el('b', null, a.name), a.publisher || '—', el('span', { class: 'mono break' }, a.location || '—'),
        fmtDate(a.installed), fmtDate(a.uninstalled)]),
      apps.map((a) => `${a.name} ${a.publisher || ''} ${a.location || ''}`), 'Aucune application récente.'));

    const userAssist = r.user_assist || [];
    sections.push(filterTable("Programmes lancés par l'utilisateur (UserAssist)", ['Dernier lancement', 'Lancements', 'Programme'],
      userAssist.map((u) => [fmtDate(u.last_run), String(u.run_count ?? '—'), el('span', { class: 'mono break' }, u.path)]),
      userAssist.map((u) => u.path), 'Aucune entrée UserAssist (vidé ?).'));

    const usb = r.usb_devices || [];
    sections.push(filterTable('Clés USB et disques externes (historique)', ['État', 'Périphérique', 'Dernière connexion', 'Dernier retrait', 'Première fois'],
      usb.map((u) => [u.present ? el('span', { class: 'badge green' }, 'Branché') : el('span', { class: 'badge' }, 'Débranché'),
        el('div', null, el('b', null, u.name || '—'), el('div', { class: 'mono break' }, u.serial || '')),
        fmtDate(u.last_arrival), fmtDate(u.last_removal), fmtDate(u.first_installed)]),
      usb.map((u) => `${u.name} ${u.serial || ''}`), 'Aucune clé USB enregistrée.'));

    const drivers = r.drivers || [];
    sections.push(filterTable('Pilotes kernel à examiner', ['État', 'Pilote', 'Signature', 'Installé le'],
      drivers.map((d) => [d.loaded ? el('span', { class: 'badge blue' }, 'Chargé') : el('span', { class: 'badge' }, 'Service'),
        el('span', { class: 'mono break' }, d.path),
        d.exists === false ? el('span', { class: 'badge amber' }, 'Fichier absent')
          : d.signed === true ? el('span', { class: 'badge green' }, 'Signé') : d.signed === false ? el('span', { class: 'badge red' }, 'Non signé') : '—',
        fmtDate(d.installed)]),
      drivers.map((d) => d.path), 'Aucun pilote hors Windows.'));

    sections.push(table('Processus analysés', ['Processus', 'Type', 'PID', 'Statut', 'Régions', 'Mémoire lue', 'Durée'],
      scans.map((s) => [
        s.name, badge(KIND, s.kind), s.pid || '—',
        s.status === 'ok' ? el('span', { class: 'badge green' }, 'OK')
          : el('span', { class: 'badge amber', title: s.error || '' }, s.status),
        s.regions ?? '—', fmtBytes(s.bytes_scanned), s.duration_ms ? `${s.duration_ms} ms` : '—',
      ]), 'Aucun processus analysé.'));

    const vm = sys.vm_indicators || [];
    sections.push(el('div', { class: 'grid-2' },
      el('div', { class: 'card' }, el('div', { class: 'card-head' }, el('h2', null, 'Système')),
        el('dl', { class: 'card-body kv' },
          kv('Machine', sys.machine_name), kv('Utilisateur', sys.user_name), kv('Windows', sys.os_version),
          kv('Installé le', fmtDate(sys.install_date)), kv('Dernier démarrage', fmtDate(sys.last_boot)),
          kv('Corbeille modifiée', fmtDate(r.recycle_bin && r.recycle_bin.last_modified)),
          kv('Analyse', r.deep ? `approfondie : ${(r.deep.files_seen || 0).toLocaleString('fr-FR')} fichiers, ${(r.deep.executables_checked || 0).toLocaleString('fr-FR')} exécutables, ${r.deep.processes_scanned || 0} processus` : 'rapide'),
          kv('Disque de Windows', `${(r.os || {}).system_bus || 'inconnu'}${(r.os || {}).portable ? ' (Windows To Go)' : ''}`),
          kv('FiveM sur ce Windows', (r.os || {}).fivem_installed === false ? el('b', null, 'non installé')
            : `dernière session : ${fmtDate((r.os || {}).fivem_last_used)}`),
          kv('Autres Windows', ((r.os || {}).other_windows || []).length
            ? el('b', null, r.os.other_windows.map((o) => `${o.location} (utilisé ${fmtDate(o.last_used)}, FiveM ${fmtDate(o.fivem_last_used)})`).join(' · '))
            : 'aucun'),
          kv(`Démarrage ${(r.os || {}).firmware_mode || ''}`, ((r.os || {}).firmware_entries || []).filter((f) => f.path)
            .map((f) => `${f.description} → ${f.path}`).join(' · ') || '—'),
          kv('Ce démarrage', (() => {
            const os = r.os || {};
            if (!os.boot_current) return '—';
            const e = (os.firmware_entries || []).find((x) => x.id === os.boot_current);
            return (e ? `${e.description}${e.path ? ` → ${e.path}` : ''}` : `${os.boot_current} (entrée disparue)`)
              + ((os.removable_efi_files || []).length ? ` · ${os.removable_efi_files.length} programme(s) EFI sur clé USB` : '');
          })()),
          kv('Secure Boot', onOff((r.security || {}).secure_boot)),
          kv('Test signing', (r.security || {}).test_signing ? el('b', null, 'Activé') : 'Désactivé'),
          kv('Intégrité mémoire (HVCI)', onOff((r.security || {}).memory_integrity)),
          kv('Defender temps réel', onOff((r.security || {}).defender_realtime)),
          kv('Machine virtuelle', vm.length ? el('span', { class: 'badge amber plain' }, vm.join(', ')) : 'Non détectée'),
          kv('Scanner', r.scanner_version), kv('Check reçu', fmtDate(check.finished_at)))),
      el('div', { class: 'card' }, el('div', { class: 'card-head' }, el('h2', null, 'Erreurs du scanner')),
        (r.errors || []).length
          ? el('ul', { class: 'card-body stack', style: 'gap:6px;padding-left:34px' }, r.errors.map((e) => el('li', { class: 'mono' }, e)))
          : el('div', { class: 'empty' }, 'Aucune erreur.'))));

    sections.push(filterTable('Exécutions récentes (BAM)', ['Dernière exécution', 'Programme'],
      (r.bam || []).map((b) => [fmtDate(b.last_run), el('span', { class: 'mono break' }, b.path)]),
      (r.bam || []).map((b) => b.path), 'Aucune entrée BAM.'));

    sections.push(filterTable('Amcache : programmes vus par Windows, avec leur SHA-1', ['Enregistré le', 'Programme', 'SHA-1', 'Éditeur / produit'],
      (r.amcache || []).slice(0, 300).map((a) => [
        fmtDate(a.recorded),
        el('span', { class: 'mono break' }, a.path + (a.exists === false ? ' (supprimé)' : '')),
        el('span', { class: 'mono' }, a.sha1 || '—'),
        [a.publisher, a.product].filter(Boolean).join(' · '),
      ]),
      (r.amcache || []).slice(0, 300).map((a) => `${a.path} ${a.sha1 || ''}`), 'Amcache vide ou illisible.'));

    sections.push(filterTable('Prefetch', ['Dernier lancement', 'Lancements', 'Programme', 'Fichiers chargés hors Windows'],
      (r.prefetch || []).slice(0, 300).map((p) => [
        fmtDate((p.last_runs || [])[0] || p.last_write), p.run_count ? String(p.run_count) : '—',
        el('span', { class: 'mono break' }, (p.path || p.name) + (p.from_missing_volume ? ' (disque absent)' : '')),
        el('span', { class: 'mono break' }, (p.loaded || []).slice(0, 6).join(' · ')),
      ]),
      (r.prefetch || []).slice(0, 300).map((p) => `${p.path || p.name} ${(p.loaded || []).join(' ')}`), 'Prefetch vide ou désactivé.'));

    main.append(el('div', { class: 'stack' }, sections));
  }

  function onOff(v) { return v === true ? 'Activé' : v === false ? el('b', null, 'Désactivé') : 'Inconnu'; }

  function kv(k, v) {
    return [el('dt', null, k), el('dd', null, v === undefined || v === null || v === '' ? '—' : v)];
  }

  function table(title, headers, rows, emptyText, extraHead) {
    const body = rows.length
      ? el('div', { class: 'table-wrap' }, el('table', null,
          el('thead', null, el('tr', null, headers.map((h) => el('th', null, h)))),
          el('tbody', null, rows.map((cells) => el('tr', null, cells.map((c) => el('td', null, c)))))))
      : el('div', { class: 'empty' }, emptyText);
    return el('div', { class: 'card' },
      el('div', { class: 'card-head' }, el('h2', null, title, el('span', { class: 'muted' }, `  ${rows.length}`)), extraHead || null),
      body);
  }

  function filterTable(title, headers, rows, keys, emptyText) {
    const input = el('input', { placeholder: 'Filtrer…', style: 'height:30px;width:220px' });
    const card = table(title, headers, rows, emptyText, rows.length ? input : null);
    const trs = card.querySelectorAll('tbody tr');
    input.addEventListener('input', () => {
      const q = input.value.toLowerCase();
      trs.forEach((tr, i) => { tr.hidden = q && !keys[i].toLowerCase().includes(q); });
    });
    return card;
  }

  // ------------------------------------------------------------------ string builder

  async function renderStrings(main) {
    const listSlot = el('div', { class: 'stack' });
    const search = el('input', { placeholder: 'Chercher une string ou un client…', style: 'width:280px' });

    main.append(
      el('div', { class: 'page-head' }, el('div', null, el('h1', null, 'String Builder'),
        el('p', { class: 'muted' }, 'Les strings que le scanner cherche dans la mémoire des processus et parmi les fichiers du PC.'))),
      el('div', { class: 'stack' }, uploadCard(onImported), addProcessCard(onImported),
        el('div', { class: 'row', style: 'justify-content:space-between;align-items:center' }, el('h3', null, 'Processus'), search),
        listSlot));

    let processes = [];
    function onImported(list) { processes = list; draw(); }

    function draw() {
      const q = search.value.trim().toLowerCase();
      if (!processes.length) {
        listSlot.replaceChildren(el('div', { class: 'card empty' },
          'Aucun processus. Dépose un .exe ou un .dll ci-dessus : DPS, PcaSvc et SHA1 sont créés automatiquement.'));
        return;
      }
      listSlot.replaceChildren(...processes.map((p) => processCard(p, q, refresh)));
    }
    async function refresh() {
      try { processes = (await api('GET', '/api/processes')).processes; draw(); }
      catch (err) { toast(err.message, true); }
    }
    search.addEventListener('input', draw);
    await refresh();
  }

  function processCard(p, q, refresh) {
    const strings = q ? p.strings.filter((s) => s.value.toLowerCase().includes(q) || s.client.toLowerCase().includes(q)) : p.strings;
    const value = el('input', { class: 'grow mono', placeholder: p.kind === 'sha1' ? 'Hash SHA-1 (40 caractères hex)' : 'String à chercher', maxlength: 512, required: true });
    const client = el('input', { placeholder: 'Nom du client (cheat)', maxlength: 100, required: true });

    const add = el('form', { class: 'row', onsubmit: async (e) => {
      e.preventDefault();
      try {
        await api('POST', `/api/processes/${p.id}/strings`, { value: value.value, client: client.value });
        toast('String ajoutée');
        await refresh();
      } catch (err) { toast(err.message, true); }
    } }, value, client, el('button', { class: 'btn', type: 'submit' }, 'Ajouter'));

    return el('div', { class: 'card' },
      el('div', { class: 'card-head' },
        el('div', { class: 'meta' }, el('h2', null, p.name), badge(KIND, p.kind),
          el('span', { class: 'muted' }, `${p.strings.length} string${p.strings.length > 1 ? 's' : ''}`)),
        el('button', { class: 'btn btn-sm btn-danger', onclick: async () => {
          if (!confirm(`Supprimer ${p.name} et ses ${p.strings.length} strings ?`)) return;
          try { await api('DELETE', `/api/processes/${p.id}`); await refresh(); } catch (err) { toast(err.message, true); }
        } }, 'Supprimer')),
      strings.length
        ? el('div', { class: 'table-wrap' }, el('table', null,
            el('thead', null, el('tr', null, el('th', null, 'String'), el('th', null, 'Client'), el('th', null, 'Ajoutée'), el('th', null, ''))),
            el('tbody', null, strings.map((s) => el('tr', null,
              el('td', { class: 'mono break' }, s.value),
              el('td', null, el('b', null, s.client)),
              el('td', { class: 'muted' }, relTime(s.created_at)),
              el('td', { class: 'actions' },
                el('button', { class: 'btn btn-sm btn-ghost', onclick: () => copy(s.value) }, 'Copier'),
                el('button', { class: 'btn btn-sm btn-danger', onclick: async () => {
                  try { await api('DELETE', `/api/strings/${s.id}`); await refresh(); } catch (err) { toast(err.message, true); }
                } }, 'Retirer')))))))
        : el('div', { class: 'empty' }, q ? 'Aucune string ne correspond.' : 'Aucune string.'),
      el('div', { class: 'card-body', style: 'border-top:1px solid var(--border)' }, add));
  }

  function addProcessCard(onDone) {
    const name = el('input', { class: 'grow', placeholder: 'Nom du service (ex. DiagTrack) ou du processus (ex. explorer.exe)', maxlength: 64, required: true });
    const kind = el('select', null,
      el('option', { value: 'service' }, 'Service Windows'),
      el('option', { value: 'process' }, 'Processus'),
      el('option', { value: 'sha1' }, 'SHA-1 (fichiers)'));
    return el('details', { class: 'card' },
      el('summary', { class: 'card-head', style: 'cursor:pointer' }, el('h2', null, 'Ajouter un processus manuellement')),
      el('form', { class: 'card-body row', onsubmit: async (e) => {
        e.preventDefault();
        try {
          await api('POST', '/api/processes', { name: name.value, kind: kind.value });
          name.value = '';
          onDone((await api('GET', '/api/processes')).processes);
          toast('Processus ajouté');
        } catch (err) { toast(err.message, true); }
      } }, name, kind, el('button', { class: 'btn', type: 'submit' }, 'Ajouter')));
  }

  /* File upload (.exe / .dll): the file is parsed in the browser and never sent to the server. */
  function uploadCard(onImported) {
    const fileInput = el('input', { type: 'file', accept: '.exe,.dll,.sys,application/x-msdownload', class: 'hidden' });
    const result = el('div');
    const zone = el('div', { class: 'dropzone', tabindex: 0, role: 'button',
      onclick: () => fileInput.click(),
      onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fileInput.click(); } },
      ondragover: (e) => { e.preventDefault(); zone.classList.add('over'); },
      ondragleave: () => zone.classList.remove('over'),
      ondrop: (e) => { e.preventDefault(); zone.classList.remove('over'); if (e.dataTransfer.files[0]) handle(e.dataTransfer.files[0]); } },
      svgUpload(),
      el('strong', null, 'Dépose le .exe ou le .dll du cheat'),
      el('span', { class: 'muted' }, 'ou clique pour parcourir. Le fichier est analysé dans ton navigateur et n’est jamais envoyé.'));
    fileInput.addEventListener('change', () => { if (fileInput.files[0]) handle(fileInput.files[0]); fileInput.value = ''; });

    async function handle(file) {
      result.replaceChildren(el('p', { class: 'muted' }, `Analyse de ${file.name}…`));
      const buf = await file.arrayBuffer();
      let sha1 = '', pe = null, peError = '';
      try { sha1 = await VeritasPE.sha1Hex(buf); } catch (err) { peError = err.message; }
      try { pe = VeritasPE.parsePE(buf); }
      catch (err) { peError = err instanceof VeritasPE.PEError ? `${err.message} : extraction ignorée, ajoute les strings à la main.` : err.message; }

      const fallbackName = file.name.replace(/\.(exe|dll|sys)$/i, '');
      const f = {
        pcasvc: el('input', { class: 'mono', value: pe ? pe.pcasvcString : '', maxlength: 64 }),
        dps: el('input', { class: 'mono', value: pe ? pe.dpsString : '', maxlength: 64 }),
        sha1: el('input', { class: 'mono', value: sha1, maxlength: 64 }),
        client: el('input', { value: (pe && pe.suggestedClient) || fallbackName, maxlength: 100, required: true }),
      };
      const field = (label, input, hint) => el('div', { class: 'field' }, el('label', null, label), input, hint ? el('span', { class: 'muted', style: 'font-size:12px' }, hint) : null);

      result.replaceChildren(el('form', { class: 'stack', style: 'margin-top:18px', onsubmit: async (e) => {
        e.preventDefault();
        try {
          const res = await api('POST', '/api/strings/import', {
            client: f.client.value, sha1: f.sha1.value, dps: f.dps.value, pcasvc: f.pcasvc.value,
          });
          const msg = `${res.added.length} string(s) importée(s)` + (res.skipped.length ? `, ${res.skipped.length} déjà présente(s)` : '');
          toast(msg);
          result.replaceChildren();
          onImported(res.processes);
        } catch (err) { toast(err.message, true); }
      } },
      el('div', { class: 'file-facts' },
        el('span', null, 'Fichier ', el('b', null, file.name)),
        el('span', null, 'Taille ', el('b', null, fmtBytes(file.size))),
        pe ? el('span', null, 'Type ', el('b', null, `${pe.isDll ? 'DLL' : 'EXE'} ${pe.machine}`)) : null,
        pe ? el('span', null, 'Compilé le ', el('b', null, fmtDate(pe.compiledAt))) : null,
        pe && pe.versionInfo.CompanyName ? el('span', null, 'Éditeur ', el('b', null, pe.versionInfo.CompanyName)) : null),
      peError ? el('p', { class: 'form-error' }, peError) : null,
      el('div', { class: 'extract-grid' },
        field('PcaSvc String', f.pcasvc, 'SizeOfImage de l’en-tête PE, en hex sur 8 caractères'),
        field('DPS String', f.dps, 'TimeDateStamp de l’en-tête PE'),
        field('SHA-1 Hash', f.sha1, 'Empreinte exacte du fichier'),
        field('Client Name', f.client, 'Nom affiché dans les résultats (ProductName → FileDescription → InternalName)')),
      el('div', { class: 'row' },
        el('button', { class: 'btn btn-primary', type: 'submit' }, 'Import Strings'),
        el('button', { class: 'btn btn-ghost', type: 'button', onclick: () => result.replaceChildren() }, 'Annuler'))));
      f.client.focus();
      f.client.select();
    }

    return el('div', { class: 'card' },
      el('div', { class: 'card-head' }, el('h2', null, 'File Upload (.exe / .dll)')),
      el('div', { class: 'card-body' }, zone, fileInput, result));
  }

  function svgUpload() {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    for (const d of ['M12 15V3', 'm7 8 5-5 5 5', 'M4 15v4a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-4']) {
      const p = document.createElementNS(ns, 'path');
      p.setAttribute('d', d);
      p.setAttribute('stroke-linecap', 'round');
      p.setAttribute('stroke-linejoin', 'round');
      svg.append(p);
    }
    return svg;
  }

  // ------------------------------------------------------------------ scanner page

  function renderScanner(main) {
    const origin = location.origin;
    main.append(
      el('div', { class: 'page-head' }, el('div', null, el('h1', null, 'Scanner'),
        el('p', { class: 'muted' }, 'Comment se déroule un check côté joueur.'))),
      el('div', { class: 'stack' },
        el('div', { class: 'card card-body' }, el('ol', { class: 'steps' },
          el('li', null, el('div', null, 'Génère un PIN dans ', el('a', { href: '#/checks' }, 'Checks'), ' et donne-le au joueur en screenshare.')),
          el('li', null, el('div', null, 'Le joueur télécharge ', el('code', null, 'Veritas.exe'), ' et le lance en administrateur (nécessaire pour lire la mémoire des services).')),
          el('li', null, el('div', null, 'Il lit l’écran d’information, accepte le check et saisit le PIN.')),
          el('li', null, el('div', null, 'Le scanner lit la mémoire des processus configurés, hashe les exécutables récents et envoie le rapport. Le verdict s’affiche dans Checks.')))),
        el('div', { class: 'card' }, el('div', { class: 'card-head' }, el('h2', null, 'Adresse du panel à mettre dans le scanner')),
          el('div', { class: 'card-body stack' },
            el('div', { class: 'row', style: 'align-items:center' }, el('code', null, origin),
              el('button', { class: 'btn btn-sm', onclick: () => copy(origin) }, 'Copier')),
            el('p', { class: 'muted' }, 'Compile le scanner avec cette adresse (voir README) ou lance-le avec ',
              el('code', null, `Veritas.exe --panel ${origin}`), '. En production, sers le panel en HTTPS.')))));
  }

  // ------------------------------------------------------------------ boot

  api('GET', '/api/me').then(showApp).catch(() => showLogin());
})();
