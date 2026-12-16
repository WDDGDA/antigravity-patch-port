'use strict';

const assert = require('assert');
const { EventEmitter } = require('events');
const path = require('path');
const { loadConfig } = require('../app/config');
const { createNotificationStore } = require('../app/notification-store');

function createFakeClock() {
  let nowMs = 1000;
  let nextTimerId = 1;
  const timers = new Map();

  return {
    now: () => nowMs,
    setTimeout: (fn, ms) => {
      const id = nextTimerId++;
      timers.set(id, { fn, at: nowMs + ms });
      return id;
    },
    clearTimeout: (id) => {
      timers.delete(id);
    },
    advance: (ms) => {
      nowMs += ms;
      while (true) {
        let earliestId = null;
        let earliestAt = Infinity;
        for (const [id, t] of timers.entries()) {
          if (t.at <= nowMs && t.at < earliestAt) {
            earliestAt = t.at;
            earliestId = id;
          }
        }
        if (earliestId === null) {
          break;
        }
        const entry = timers.get(earliestId);
        timers.delete(earliestId);
        entry.fn();
      }
    },
    activeTimerCount: () => timers.size,
  };
}

class FakeInstance extends EventEmitter {
  constructor() {
    super();
    this.clicks = 0;
    this.closes = 0;
    this.on('click', () => { this.clicks += 1; });
    this.on('close', () => { this.closes += 1; });
  }
}

function runTests() {
  const cfg = loadConfig(path.join(__dirname, '..', 'app'));
  assert.strictEqual(cfg.maxVisible, 3);
  assert.strictEqual(cfg.autoDismissMs, 6500);

  // 1. Normal push + auto-dismiss emits close
  {
    const clock = createFakeClock();
    let lastCards = [];
    const store = createNotificationStore(cfg, {
      onChange: (cards) => { lastCards = cards; },
      now: clock.now,
      setTimeout: clock.setTimeout,
      clearTimeout: clock.clearTimeout,
    });
    const inst = new FakeInstance();
    const id = store.push({ title: 'Antigravity', body: 'Agent finished: task 1', key: 'cascade:c1', instance: inst });
    assert.ok(id);
    assert.strictEqual(lastCards.length, 1);
    assert.strictEqual(lastCards[0].kind, 'done');
    clock.advance(6499);
    assert.strictEqual(store.getCards().length, 1);
    clock.advance(1);
    assert.strictEqual(store.getCards().length, 0);
    assert.strictEqual(inst.closes, 1);
    assert.strictEqual(inst.clicks, 0);
  }

  // 2. Same cascadeId replaces in place and resets timer
  {
    const clock = createFakeClock();
    const store = createNotificationStore(cfg, {
      onChange: () => {},
      now: clock.now,
      setTimeout: clock.setTimeout,
      clearTimeout: clock.clearTimeout,
    });
    const inst1 = new FakeInstance();
    const inst2 = new FakeInstance();
    const id1 = store.push({ title: 'Antigravity', body: 'First', key: 'cascade:same', instance: inst1 });
    clock.advance(4000);
    const id2 = store.push({ title: 'Requesting your permission:', body: 'Second', key: 'cascade:same', instance: inst2 });
    assert.strictEqual(id1, id2);
    assert.strictEqual(store.getCards().length, 1);
    assert.strictEqual(store.getCards()[0].body, 'Second');
    assert.strictEqual(store.getCards()[0].kind, 'action');
    assert.strictEqual(inst1.closes, 1);
    clock.advance(3000);
    assert.strictEqual(store.getCards().length, 1);
    clock.advance(3500);
    assert.strictEqual(store.getCards().length, 0);
    assert.strictEqual(inst2.closes, 1);
  }

  // 3. Identical title+body within duplicateCooldownMs is deduplicated
  {
    const clock = createFakeClock();
    const store = createNotificationStore(cfg, {
      onChange: () => {},
      now: clock.now,
      setTimeout: clock.setTimeout,
      clearTimeout: clock.clearTimeout,
    });
    const inst1 = new FakeInstance();
    const inst2 = new FakeInstance();
    store.push({ title: 'Antigravity', body: 'Same text', key: 'cascade:a', instance: inst1 });
    clock.advance(1000);
    store.push({ title: 'Antigravity', body: 'Same text', key: 'cascade:b', instance: inst2 });
    assert.strictEqual(store.getCards().length, 1);
    assert.strictEqual(inst1.closes, 1);
  }

  // 4. 4 distinct cards evict oldest when maxVisible = 3
  {
    const clock = createFakeClock();
    const store = createNotificationStore(cfg, {
      onChange: () => {},
      now: clock.now,
      setTimeout: clock.setTimeout,
      clearTimeout: clock.clearTimeout,
    });
    const insts = [1, 2, 3, 4].map(() => new FakeInstance());
    insts.forEach((inst, idx) => {
      store.push({ title: `Title ${idx}`, body: `Body ${idx}`, key: `cascade:k${idx}`, instance: inst });
      clock.advance(10);
    });
    const cards = store.getCards();
    assert.strictEqual(cards.length, 3);
    assert.deepStrictEqual(cards.map((c) => c.title), ['Title 1', 'Title 2', 'Title 3']);
    assert.strictEqual(insts[0].closes, 1);
    assert.strictEqual(insts[1].closes, 0);
  }

  // 5. Hovering pauses auto-dismiss; unhovering resumes
  {
    const clock = createFakeClock();
    const store = createNotificationStore(cfg, {
      onChange: () => {},
      now: clock.now,
      setTimeout: clock.setTimeout,
      clearTimeout: clock.clearTimeout,
    });
    const inst = new FakeInstance();
    store.push({ title: 'Antigravity', body: 'Hover test', key: 'cascade:hover', instance: inst });
    clock.advance(3000);
    store.setHovered(true);
    clock.advance(20000);
    assert.strictEqual(store.getCards().length, 1);
    store.setHovered(false);
    assert.strictEqual(store.getCards().length, 1);
    clock.advance(3499);
    assert.strictEqual(store.getCards().length, 1);
    clock.advance(1);
    assert.strictEqual(store.getCards().length, 0);
    assert.strictEqual(inst.closes, 1);
  }

  // 6. Long title/body truncated cleanly; XSS payload preserved as plain text
  {
    const clock = createFakeClock();
    const store = createNotificationStore(cfg, {
      onChange: () => {},
      now: clock.now,
      setTimeout: clock.setTimeout,
      clearTimeout: clock.clearTimeout,
    });
    const longTitle = 'A'.repeat(300);
    const xssBody = '<img src=x onerror=alert(1)> ' + 'B'.repeat(400);
    store.push({ title: longTitle, body: xssBody, key: 'cascade:xss' });
    const [card] = store.getCards();
    assert.strictEqual(card.title.length, cfg.maxTitleLen);
    assert.ok(card.title.endsWith('…'));
    assert.strictEqual(card.body.length, cfg.maxBodyLen);
    assert.ok(card.body.startsWith('<img src=x onerror=alert(1)>'));
    assert.ok(card.body.endsWith('…'));
  }

  // 7. Dismiss removes card and emits close without emitting click
  {
    const clock = createFakeClock();
    const store = createNotificationStore(cfg, {
      onChange: () => {},
      now: clock.now,
      setTimeout: clock.setTimeout,
      clearTimeout: clock.clearTimeout,
    });
    const inst = new FakeInstance();
    const id = store.push({ title: 'Antigravity', body: 'Dismiss me', key: 'cascade:dismiss', instance: inst });
    assert.strictEqual(typeof store.click, 'undefined');
    assert.strictEqual(store.dismiss(id), true);
    assert.strictEqual(store.getCards().length, 0);
    assert.strictEqual(inst.clicks, 0);
    assert.strictEqual(inst.closes, 1);
    assert.strictEqual(clock.activeTimerCount(), 0);
  }

  console.log('ALL_UNIT_TESTS_PASSED (7/7)');
}

runTests();
