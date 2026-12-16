'use strict';

function truncateText(value, maxLen) {
  const text = typeof value === 'string' ? value.trim() : '';
  if (text.length <= maxLen) {
    return text;
  }
  return `${text.slice(0, Math.max(1, maxLen - 1))}…`;
}

function inferKind(title, body) {
  if (/permission|question|attention|confirm|approve/i.test(title)) {
    return 'action';
  }
  if (/waiting for your input|respond to the question/i.test(body)) {
    return 'action';
  }
  return 'done';
}

function createNotificationStore(config, hooks) {
  if (!hooks || typeof hooks.onChange !== 'function') {
    throw new Error('createNotificationStore requires hooks.onChange callback');
  }
  const now = hooks.now || (() => Date.now());
  const schedule = hooks.setTimeout || ((fn, ms) => global.setTimeout(fn, ms));
  const cancel = hooks.clearTimeout || ((id) => global.clearTimeout(id));

  let nextId = 0;
  let hovered = false;
  const cards = [];
  const recentSignatures = new Map();

  function snapshot() {
    return cards.map((entry) => ({
      id: entry.id,
      key: entry.key,
      title: entry.title,
      body: entry.body,
      kind: entry.kind,
      silent: entry.silent,
    }));
  }

  function emitChange() {
    hooks.onChange(snapshot());
  }

  function pruneRecent(currentTime) {
    for (const [sig, ts] of recentSignatures.entries()) {
      if (currentTime - ts >= config.duplicateCooldownMs) {
        recentSignatures.delete(sig);
      }
    }
  }

  function clearEntryTimer(entry) {
    if (entry.timer !== null) {
      cancel(entry.timer);
      entry.timer = null;
    }
  }

  function scheduleEntryTimer(entry, ms) {
    clearEntryTimer(entry);
    if (hovered) {
      entry.remainingMs = ms;
      return;
    }
    entry.remainingMs = ms;
    entry.startedAt = now();
    entry.timer = schedule(() => {
      entry.timer = null;
      dismiss(entry.id);
    }, ms);
  }

  function removeEntryAt(index) {
    const [entry] = cards.splice(index, 1);
    clearEntryTimer(entry);
    emitChange();
    if (entry.instance && typeof entry.instance.emit === 'function') {
      entry.instance.emit('close');
    }
  }

  function dismiss(cardId) {
    const idx = cards.findIndex((c) => c.id === cardId);
    if (idx === -1) {
      return false;
    }
    removeEntryAt(idx);
    return true;
  }

  function dismissByInstance(instance) {
    const idx = cards.findIndex((c) => c.instance === instance);
    if (idx === -1) {
      return false;
    }
    removeEntryAt(idx);
    return true;
  }

  function setHovered(nextHovered) {
    const target = Boolean(nextHovered);
    if (hovered === target) {
      return;
    }
    hovered = target;
    const currentTime = now();
    if (hovered) {
      for (const entry of cards) {
        clearEntryTimer(entry);
        const elapsed = Math.max(0, currentTime - entry.startedAt);
        entry.remainingMs = Math.max(1500, entry.remainingMs - elapsed);
      }
    } else {
      for (const entry of cards) {
        scheduleEntryTimer(entry, Math.max(1500, entry.remainingMs));
      }
    }
  }

  function clearAll() {
    const existing = cards.splice(0, cards.length);
    for (const entry of existing) {
      clearEntryTimer(entry);
    }
    emitChange();
    for (const entry of existing) {
      if (entry.instance && typeof entry.instance.emit === 'function') {
        entry.instance.emit('close');
      }
    }
  }

  function push(opts) {
    const title = truncateText(opts && opts.title ? opts.title : 'Antigravity', config.maxTitleLen);
    const body = truncateText(opts && opts.body ? opts.body : '', config.maxBodyLen);
    const silent = Boolean(opts && opts.silent);
    const kind = (opts && opts.kind) || inferKind(title, body);
    const signature = `${title}\0${body}`;
    const dedupKey = opts && opts.key ? String(opts.key) : signature;
    const instance = opts && opts.instance ? opts.instance : null;
    const currentTime = now();

    pruneRecent(currentTime);

    const lastShown = recentSignatures.get(signature);
    if (lastShown !== undefined && currentTime - lastShown < config.duplicateCooldownMs) {
      const visibleDup = cards.find((c) => c.signature === signature || c.key === dedupKey);
      if (visibleDup) {
        if (visibleDup.instance && visibleDup.instance !== instance && typeof visibleDup.instance.emit === 'function') {
          visibleDup.instance.emit('close');
        }
        visibleDup.instance = instance;
        visibleDup.silent = silent;
        recentSignatures.set(signature, currentTime);
        scheduleEntryTimer(visibleDup, config.autoDismissMs);
        emitChange();
        return visibleDup.id;
      }
      if (instance && typeof instance.emit === 'function') {
        instance.emit('close');
      }
      return null;
    }

    const sameKeyIdx = cards.findIndex((c) => c.key === dedupKey);
    if (sameKeyIdx !== -1) {
      const existing = cards[sameKeyIdx];
      if (existing.instance && existing.instance !== instance && typeof existing.instance.emit === 'function') {
        existing.instance.emit('close');
      }
      existing.title = title;
      existing.body = body;
      existing.kind = kind;
      existing.silent = silent;
      existing.signature = signature;
      existing.instance = instance;
      recentSignatures.set(signature, currentTime);
      scheduleEntryTimer(existing, config.autoDismissMs);
      emitChange();
      return existing.id;
    }

    while (cards.length >= config.maxVisible) {
      const evicted = cards.shift();
      clearEntryTimer(evicted);
      if (evicted.instance && typeof evicted.instance.emit === 'function') {
        evicted.instance.emit('close');
      }
    }

    nextId += 1;
    const entry = {
      id: `toast-${nextId}`,
      key: dedupKey,
      signature,
      title,
      body,
      kind,
      silent,
      instance,
      timer: null,
      remainingMs: config.autoDismissMs,
      startedAt: currentTime,
    };
    cards.push(entry);
    recentSignatures.set(signature, currentTime);
    scheduleEntryTimer(entry, config.autoDismissMs);
    emitChange();
    return entry.id;
  }

  return {
    push,
    dismiss,
    dismissByInstance,
    setHovered,
    clearAll,
    getCards: snapshot,
  };
}

module.exports = {
  createNotificationStore,
  inferKind,
  truncateText,
};
