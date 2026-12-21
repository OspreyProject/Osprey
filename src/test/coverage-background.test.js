/*
 * Copyright (C) 2024-2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
'use strict';

const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const main = path.join(__dirname, '..', 'main');
const load = (context, file) => vm.runInContext(
    readFileSync(path.join(main, file), 'utf8'), context, {filename: file},
);
const deferred = () => {
    let resolve;
    let reject;
    const promise = new Promise((done, fail) => {
        resolve = done;
        reject = fail;
    });
    return {promise, resolve, reject};
};
const tick = () => new Promise(resolve => setImmediate(resolve));
const settle = async (rounds = 10) => {
    for (let i = 0; i < rounds; i++) {
        await tick();
    }
};
// Values created inside a vm context have that context's prototypes; compare them as plain data.
const plain = value => value === undefined ? undefined : JSON.parse(JSON.stringify(value));
const safeRuntimeURL = p => `chrome-extension://test/${p}`;
const warningPage = safeRuntimeURL('pages/warning/warning-page.html');

const createConsole = () => {
    const logs = {debug: [], info: [], log: [], warn: [], error: []};
    const console = Object.fromEntries(Object.keys(logs).map(level => [level, (...args) => {
        logs[level].push(String(args[0]));
    }]));
    return {logs, console};
};

// ---------------------------------------------------------------------------------------------
// badge-service.js
// ---------------------------------------------------------------------------------------------

const badgeFixture = ({setText = null} = {}) => {
    const timers = new Map();
    const cleared = [];
    let nextTimer = 1;
    const calls = {text: [], background: [], textColor: []};
    const {logs, console} = createConsole();
    const context = vm.createContext({
        console,
        setTimeout: (fn, ms) => {
            const id = nextTimer++;
            timers.set(id, {fn, ms});
            return id;
        },
        clearTimeout: id => {
            cleared.push(id);
            timers.delete(id);
        },
        OspreyBrowserAPI: {
            actionSetBadgeText: async packet => {
                calls.text.push({...packet});

                if (setText) {
                    await setText(packet);
                }
            },
            actionSetBadgeBackgroundColor: async packet => {
                calls.background.push({...packet});
            },
            actionSetBadgeTextColor: async packet => {
                calls.textColor.push({...packet});
            },
        },
    });
    load(context, 'background/badge-service.js');
    const flush = () => {
        const pending = [...timers.values()];
        timers.clear();
        pending.forEach(timer => timer.fn());
    };
    return {service: context.OspreyBadgeService, calls, timers, cleared, logs, flush};
};

const origins = count => ({origins: Array.from({length: count}, (_, i) => `p${i}`)});

test('badge counts are coalesced into one timer and large counts are formatted', () => {
    const {service, calls, timers, flush} = badgeFixture();
    service.syncWithContext(1, origins(2));
    service.syncWithContext(2, origins(1500));
    assert.equal(timers.size, 1);
    assert.equal([...timers.values()][0].ms, 50);

    flush();
    assert.deepEqual(calls.text, [{tabId: 1, text: '2'}, {tabId: 2, text: '1500'}]);
    assert.deepEqual(calls.background, [{tabId: 1, color: '#ff4b4b'}, {tabId: 2, color: '#ff4b4b'}]);
    assert.deepEqual(calls.textColor, [{tabId: 1, color: '#ffffff'}, {tabId: 2, color: '#ffffff'}]);

    // Colors are set once per tab until the badge is emptied.
    service.syncWithContext(1, origins(3));
    flush();
    assert.deepEqual(calls.text.at(-1), {tabId: 1, text: '3'});
    assert.equal(calls.background.length, 2);

    // A missing context or one without an origins array counts as zero.
    service.syncWithContext(1, null);
    flush();
    assert.deepEqual(calls.text.at(-1), {tabId: 1, text: ''});
    service.syncWithContext(1, {origins: 'p0'});
    assert.equal(timers.size, 0);

    service.syncWithContext(1, origins(1));
    flush();
    assert.deepEqual(calls.text.at(-1), {tabId: 1, text: '1'});
    assert.equal(calls.background.length, 3);
});

test('a badge count restored before the timer fires sends nothing', () => {
    const {service, calls, flush} = badgeFixture();
    service.syncWithContext(1, origins(5));
    flush();
    assert.equal(calls.text.length, 1);

    service.syncWithContext(1, origins(3));
    service.syncWithContext(1, origins(5));
    flush();
    assert.equal(calls.text.length, 1);
});

test('badge requests for non-numeric tab ids are ignored', () => {
    const {service, calls, timers} = badgeFixture();
    service.syncWithContext('1', origins(2));
    service.clear(undefined);
    service.clearTab('1');
    service.reapply(null);
    assert.equal(timers.size, 0);
    assert.equal(calls.text.length, 0);
});

test('clearing a tab cancels its pending badge only when no other tab is pending', () => {
    const {service, calls, timers, cleared, flush} = badgeFixture();
    service.syncWithContext(1, origins(2));
    const [timerId] = timers.keys();
    service.clearTab(1);
    assert.deepEqual(cleared, [timerId]);
    flush();
    assert.equal(calls.text.length, 0);

    service.syncWithContext(1, origins(2));
    service.syncWithContext(2, origins(4));
    service.clearTab(1);
    assert.equal(cleared.length, 1);
    flush();
    assert.deepEqual(calls.text, [{tabId: 2, text: '4'}]);

    // Clearing an idle tab cancels nothing, and its stored count is forgotten.
    service.clearTab(2);
    assert.equal(cleared.length, 1);
    service.reapply(2);
    assert.equal(timers.size, 0);
    service.syncWithContext(2, origins(4));
    flush();
    assert.deepEqual(calls.text.at(-1), {tabId: 2, text: '4'});
    assert.equal(calls.background.length, 2);
});

test('reapplying a badge resends its text and colors, and skips tabs with no count', () => {
    const {service, calls, timers, flush} = badgeFixture();
    service.syncWithContext(1, origins(2));
    flush();
    service.reapply(1);
    flush();
    assert.deepEqual(calls.text, [{tabId: 1, text: '2'}, {tabId: 1, text: '2'}]);
    assert.equal(calls.background.length, 2);
    assert.equal(calls.textColor.length, 2);

    service.reapply(99);
    assert.equal(timers.size, 0);
});

test('badge errors for closed tabs are silent while other errors are logged', async () => {
    let failure = new Error('No tab with id: 1.');
    const {service, logs, flush} = badgeFixture({
        setText: async () => {
            throw failure;
        }
    });
    service.syncWithContext(1, origins(2));
    flush();
    await tick();
    assert.equal(logs.error.length, 0);

    failure = new Error('badge API unavailable');
    service.syncWithContext(1, origins(3));
    flush();
    await tick();
    assert.deepEqual(logs.error, ['Error: badge API unavailable']);
});

// ---------------------------------------------------------------------------------------------
// result-aggregation-service.js
// ---------------------------------------------------------------------------------------------

const storageKey = 'osprey.blockedContexts';
const severity = {phishing: 0, malicious: 1, suspicious: 3};

const aggregationFixture = ({stored, storageGet = null, storageSet = null, normalizeUrl = null} = {}) => {
    const clock = {now: 1_000_000};
    const saved = [];
    const detections = [];
    const {logs, console} = createConsole();
    const context = vm.createContext({
        console,
        Date: {now: () => clock.now},
        OspreyBrowserAPI: {
            storageGet: storageGet ?? (async () => stored),
            storageSet: storageSet ?? (async (area, value) => {
                saved.push({area, value: plain(value)});
            }),
        },
        OspreyProtectionResult: {severityRank: result => severity[result] ?? 9},
        OspreyUrlService: normalizeUrl ? {normalizeUrl} : undefined,
        OspreyEventLogService: {recordDetection: event => detections.push({...event})},
    });
    load(context, 'background/result-aggregation-service.js');
    return {service: context.OspreyResultAggregationService, clock, saved, detections, logs};
};

const entry = (url, pairs, extra = {}) => ({url, entries: pairs, ...extra});

test('hydration restores valid tabs and orphans and skips malformed entries', async () => {
    const now = 1_000_000;
    const {service, saved} = aggregationFixture({
        stored: {
            [storageKey]: {
                tabs: {
                    abc: {blocked: entry('https://nan.example/', [['p', 'malicious']])},
                    5: null,
                    1: {
                        blocked: entry('https://a.example/', [['p1', 'malicious'], ['bad'], 'x', [1, 'y']],
                            {redirected: true, total: 'many'}),
                        frameZeroUrl: 'https://a.example/',
                        warningReady: true,
                    },
                    2: {blocked: entry(42, [['p2', 'phishing']], {total: 5}), frameZeroUrl: ''},
                    3: {blocked: 'nope'},
                    4: {blocked: entry('https://d.example/', 'not-an-array')},
                    6: {blocked: entry('https://e.example/', [])},
                },
                orphans: [
                    null,
                    {key: 5, expiresAt: now + 1000},
                    {key: 'https://nan.example/', expiresAt: 'later'},
                    {key: 'https://old.example/', expiresAt: now, blocked: entry('https://old.example/', [['p', 'malicious']])},
                    {key: 'https://o.example/', expiresAt: now + 1000, blocked: entry('https://o.example/', [['p', 'malicious']])},
                    {key: 'https://o.example/', expiresAt: now + 1000, blocked: entry('https://dup.example/', [['q', 'malicious']])},
                    {key: 'https://empty.example/', expiresAt: now + 1000, blocked: entry('https://empty.example/', [])},
                ],
            },
        },
    });
    await service.ensureHydrated();

    assert.deepEqual(plain(service.getBlockedContext(1)), {
        url: 'https://a.example/', primaryOrigin: 'p1', primaryResult: 'malicious', origins: ['p1'],
        redirected: true, retired: false, remaining: 1, total: 1,
    });
    assert.equal(service.getFrameZeroUrl(1), 'https://a.example/');
    assert.equal(service.isWarningPageReady(1), true);
    assert.equal(service.isRedirected(1), true);

    const second = plain(service.getBlockedContext(2));
    assert.equal(second.url, '');
    assert.equal(second.total, 5);
    assert.equal(second.redirected, false);
    assert.equal(service.getFrameZeroUrl(2), '');
    assert.equal(service.isWarningPageReady(2), false);

    for (const tabId of [3, 4, 5, 6]) {
        assert.equal(service.getBlockedContext(tabId), null, String(tabId));
    }

    assert.equal(service.adoptForUrl(8, 'https://old.example/'), false);
    assert.equal(service.adoptForUrl(8, 'https://empty.example/'), false);
    assert.equal(service.adoptForUrl(7, 'https://o.example/'), true);
    assert.equal(service.getBlockedContext(7).url, 'https://o.example/');
    assert.equal(service.isRedirected(7), true);
    assert.equal(service.isRetired(7), false);
    assert.equal(service.getFrameZeroUrl(7), 'https://o.example/');

    await service.persist();
    const snapshot = saved.at(-1).value[storageKey];
    assert.equal(saved.at(-1).area, 'session');
    assert.deepEqual(Object.keys(snapshot.tabs).sort(), ['1', '2', '7']);
    assert.deepEqual(snapshot.orphans, []);
});

test('the original navigation URL is persisted and restored only when it matches the context URL', async () => {
    const normalizeUrl = value => String(value).replace('://www.', '://').replace(/#.*$/, '');
    const recorder = aggregationFixture({normalizeUrl});
    await recorder.service.ensureHydrated();
    recorder.service.recordBlockingResult(1, 'https://a.example/', 'p', 'malicious', 'https://www.a.example/#x');
    recorder.service.recordBlockingResult(1, 'https://a.example/', 'q', 'malicious', 'https://a.example/');
    assert.equal(recorder.service.getOriginalUrl(1), 'https://www.a.example/#x', 'a later verdict keeps the first URL');
    recorder.service.recordBlockingResult(2, 'https://b.example/', 'p', 'malicious');
    assert.equal(recorder.service.getOriginalUrl(2), '');
    assert.equal(recorder.service.getOriginalUrl(3), '');
    await recorder.service.persist();
    const snapshot = recorder.saved.at(-1).value[storageKey];
    assert.equal(snapshot.tabs['1'].blocked.originalUrl, 'https://www.a.example/#x');

    const {service} = aggregationFixture({
        normalizeUrl,
        stored: {
            [storageKey]: {
                tabs: {
                    1: snapshot.tabs['1'],
                    2: {blocked: entry('https://b.example/', [['p', 'malicious']], {originalUrl: 'https://evil.example/'})},
                    3: {blocked: entry('https://c.example/', [['p', 'malicious']], {originalUrl: 42})},
                    4: {blocked: entry('https://d.example/', [['p', 'malicious']])},
                },
            },
        },
    });
    await service.ensureHydrated();
    assert.equal(service.getOriginalUrl(1), 'https://www.a.example/#x');
    for (const tabId of [2, 3, 4]) {
        assert.equal(service.getOriginalUrl(tabId), '', String(tabId));
    }
});

test('hydration tolerates missing, non-object and unreadable snapshots', async () => {
    for (const stored of [undefined, {[storageKey]: 'text'}, {[storageKey]: {tabs: 'x', orphans: 'y'}}]) {
        const {service, logs} = aggregationFixture({stored});
        await service.ensureHydrated();
        assert.equal(service.getBlockedContext(1), null);
        assert.equal(service.adoptForUrl(1, 'https://a.example/'), false);
        assert.equal(logs.warn.length, 0);
    }

    const {service, logs} = aggregationFixture({
        storageGet: async () => {
            throw new Error('session storage unavailable');
        }
    });
    await service.ensureHydrated();
    assert.deepEqual(logs.warn, ['Failed to restore blocked-context state from session storage']);
    assert.equal(service.recordBlockingResult(1, 'https://a.example/', 'p', 'malicious').firstForUrl, true);
    assert.equal(service.getBlockedContext(1).origins.length, 1);
});

test('state written before hydration finishes wins over the stored snapshot', async () => {
    const read = deferred();
    const {service} = aggregationFixture({storageGet: () => read.promise});
    service.beginNavigation(1);
    service.setFrameZeroUrl(2, 'https://new.example/');
    service.beginNavigation('not-a-tab');

    const blocked = url => entry(url, [['p', 'malicious']]);
    read.resolve({
        [storageKey]: {
            tabs: {
                1: {blocked: blocked('https://one.example/'), frameZeroUrl: 'https://one.example/', warningReady: true},
                2: {blocked: blocked('https://old.example/'), frameZeroUrl: 'https://old.example/', warningReady: true},
            },
        },
    });
    await service.ensureHydrated();

    assert.equal(service.getBlockedContext(1), null);
    assert.equal(service.getFrameZeroUrl(1), '');
    assert.equal(service.isWarningPageReady(1), false);

    // Only the frame URL was written for tab 2, so its blocked context still comes from storage.
    assert.equal(service.getBlockedContext(2).url, 'https://old.example/');
    assert.equal(service.getFrameZeroUrl(2), 'https://new.example/');
    assert.equal(service.isWarningPageReady(2), false);
});

test('navigating a tab with nothing blocked writes no snapshot; leaving a blocked or warning tab writes one', async () => {
    const {service, saved} = aggregationFixture();
    await service.ensureHydrated();
    const navigate = (tabId, url) => {
        // What handleNavigation does for every top-level and SPA navigation it scans.
        service.beginNavigation(tabId);
        service.setFrameZeroUrl(tabId, url);
    };

    for (let i = 0; i < 5; i++) {
        navigate(1, `https://site.example/page${i}`);
        await settle();
        navigate(2, `https://other.example/page${i}`);
        await settle();
    }
    assert.equal(saved.length, 0, 'navigations with nothing blocked write nothing');

    service.recordBlockingResult(1, 'https://bad.example/', 'p', 'malicious');
    service.markWarningPageReady(2);
    await settle();
    const afterBlocking = saved.length;
    assert.ok(afterBlocking >= 1);

    // Leaving the blocked tab and the warning tab clears their state, which is written.
    navigate(1, 'https://fine.example/');
    await settle();
    assert.equal(saved.length, afterBlocking + 1);
    assert.equal(saved.at(-1).value[storageKey].tabs['1'].blocked, null);
    navigate(2, 'https://fine.example/');
    await settle();
    assert.equal(saved.length, afterBlocking + 2);
    assert.equal(saved.at(-1).value[storageKey].tabs['2'].warningReady, false);
});

test('closing a tab with nothing blocked writes no snapshot; closing a blocked or warning tab writes one', async () => {
    const {service, saved} = aggregationFixture();
    await service.ensureHydrated();
    service.setFrameZeroUrl(1, 'https://site.example/');
    service.releaseTab(1);
    service.releaseTab(9);
    await settle();
    assert.equal(saved.length, 0, 'closing tabs with nothing blocked writes nothing');
    assert.equal(service.getFrameZeroUrl(1), '');

    service.recordBlockingResult(2, 'https://bad.example/', 'p', 'malicious');
    service.markWarningPageReady(3);
    await settle();
    const afterBlocking = saved.length;
    service.releaseTab(2);
    await settle();
    assert.equal(saved.length, afterBlocking + 1);
    assert.equal(saved.at(-1).value[storageKey].orphans.length, 1);
    service.releaseTab(3);
    await settle();
    assert.equal(saved.length, afterBlocking + 2);
    assert.equal(saved.at(-1).value[storageKey].tabs['3'], undefined);
});

test('a navigation before hydration still writes, so the stored context it replaces cannot come back', async () => {
    const read = deferred();
    const {service, saved} = aggregationFixture({storageGet: () => read.promise});
    service.beginNavigation(1);
    read.resolve({[storageKey]: {tabs: {1: {blocked: entry('https://one.example/', [['p', 'malicious']])}}}});
    await settle();
    assert.equal(saved.length, 1);
    assert.equal(saved[0].value[storageKey].tabs['1'], undefined);
});

test('recording results ranks the most severe verdict and logs each detection once', async () => {
    const {service, detections} = aggregationFixture();
    await service.ensureHydrated();
    const url = 'https://bad.example/';

    const first = service.recordBlockingResult(1, url, 'a', 'suspicious');
    assert.equal(first.firstForUrl, true);
    assert.equal(first.context.primaryOrigin, 'a');

    const second = service.recordBlockingResult(1, url, 'b', 'phishing');
    assert.equal(second.firstForUrl, false);
    assert.deepEqual(plain(second.context), {
        url, primaryOrigin: 'b', primaryResult: 'phishing', origins: ['a', 'b'],
        redirected: false, retired: false, remaining: 2, total: 2,
    });

    const repeat = service.recordBlockingResult(1, url, 'a', 'suspicious');
    assert.equal(repeat.context.total, 2);
    assert.equal(detections.length, 2);

    const next = service.recordBlockingResult(1, 'https://other.example/', 'c', 'malicious');
    assert.equal(next.firstForUrl, true);
    assert.deepEqual(plain(next.context.origins), ['c']);
    assert.deepEqual(detections.map(event => event.providerId), ['a', 'b', 'c']);
    assert.deepEqual(detections[2], {url: 'https://other.example/', providerId: 'c', verdict: 'malicious'});
});

test('retiring, reactivating, redirecting and removing origins track the tab state', async () => {
    const {service} = aggregationFixture();
    await service.ensureHydrated();
    const url = 'https://bad.example/';

    assert.equal(service.isRetired(5), false);
    assert.equal(service.isRedirected(5), false);
    assert.equal(service.reactivate(5), false);
    service.markRedirected(5);
    assert.equal(service.isRedirected(5), false);

    service.setFrameZeroUrl(5, url);
    service.markWarningPageReady(5);
    service.retire(5);
    assert.equal(service.getFrameZeroUrl(5), '');
    assert.equal(service.isWarningPageReady(5), false);
    assert.equal(service.isRetired(5), false);

    service.recordBlockingResult(5, url, 'a', 'malicious');
    service.recordBlockingResult(5, url, 'b', 'phishing');
    service.markRedirected(5);
    assert.equal(service.isRedirected(5), true);
    assert.equal(service.reactivate(5), false);

    service.retire(5);
    assert.equal(service.isRetired(5), true);
    assert.equal(service.getBlockedContext(5).retired, true);
    assert.equal(service.reactivate(5), true);
    assert.equal(service.isRetired(5), false);
    assert.equal(service.isRedirected(5), true);
    assert.equal(service.getFrameZeroUrl(5), url);

    assert.equal(service.removeOrigin(9, 'a'), null);
    const remaining = service.removeOrigin(5, 'b');
    assert.deepEqual(plain(remaining.origins), ['a']);
    assert.equal(remaining.remaining, 1);
    assert.equal(remaining.total, 2);
    assert.equal(service.removeOrigin(5, 'a'), null);
    assert.equal(service.getBlockedContext(5), null);

    service.recordBlockingResult(6, url, 'a', 'malicious');
    service.setFrameZeroUrl(6, url);
    service.markWarningPageReady(6);
    service.clear(6);
    assert.equal(service.getBlockedContext(6), null);
    assert.equal(service.getFrameZeroUrl(6), '');
    assert.equal(service.isWarningPageReady(6), false);
});

test('persisting serializes every tracked tab, coalesces writes and drops expired orphans', async () => {
    const {service, saved, clock} = aggregationFixture({normalizeUrl: url => url.toLowerCase()});
    await service.ensureHydrated();
    const url = 'https://bad.example/';

    service.recordBlockingResult(1, url, 'a', 'malicious');
    service.setFrameZeroUrl(1, url);
    service.markWarningPageReady(2);
    await service.persist();
    const writes = saved.length;
    assert.deepEqual(saved.at(-1).value[storageKey], {
        tabs: {
            1: {
                blocked: {url, entries: [['a', 'malicious']], redirected: false, retired: false, total: 1},
                frameZeroUrl: url,
                warningReady: false,
            },
            2: {blocked: null, frameZeroUrl: '', warningReady: true},
        },
        orphans: [],
    });

    const pending = service.persist();
    assert.equal(service.persist(), pending);
    await pending;
    assert.equal(saved.length, writes + 1);

    service.releaseTab(1);
    await service.persist();
    assert.deepEqual(saved.at(-1).value[storageKey].orphans, [{
        key: url,
        blocked: {url, entries: [['a', 'malicious']], redirected: false, retired: true, total: 1},
        expiresAt: clock.now + 60000,
    }]);
    assert.equal(service.getBlockedContext(1), null);

    clock.now += 60001;
    await service.persist();
    assert.deepEqual(saved.at(-1).value[storageKey].orphans, []);
    assert.equal(service.adoptForUrl(3, url), false);
});

test('a failed session write is logged and does not reject', async () => {
    const {service, logs} = aggregationFixture({
        storageSet: async () => {
            throw new Error('quota');
        }
    });
    service.recordBlockingResult(1, 'https://bad.example/', 'a', 'malicious');
    await service.persist();
    assert.deepEqual(logs.warn, ['Failed to persist blocked-context state to session storage']);
});

test('closing a tab before hydration keeps its stored context for a reopened warning page', async () => {
    const read = deferred();
    const url = 'https://bad.example/';
    const {service} = aggregationFixture({storageGet: () => read.promise, normalizeUrl: value => value});
    service.releaseTab(1);
    read.resolve({[storageKey]: {tabs: {1: {blocked: entry(url, [['a', 'malicious']], {redirected: true})}}}});
    await service.ensureHydrated();
    await settle(2);

    assert.equal(service.getBlockedContext(1), null);
    assert.equal(service.adoptForUrl(2, url), true);
    assert.deepEqual(plain(service.getBlockedContext(2).origins), ['a']);
});

test('orphan keys fall back to the raw URL when normalization fails, and unusable URLs are not kept', async () => {
    const {service} = aggregationFixture({
        stored: {[storageKey]: {tabs: {9: {blocked: entry(42, [['a', 'malicious']])}}}},
        normalizeUrl: url => {
            if (url.includes('throw')) {
                throw new TypeError('bad URL');
            }
            return url.includes('null') ? null : url.toLowerCase();
        },
    });
    await service.ensureHydrated();

    for (const [tabId, url] of [[1, 'https://null.example/'], [2, 'https://throw.example/'], [3, 'https://Mixed.example/']]) {
        service.recordBlockingResult(tabId, url, 'a', 'malicious');
        service.releaseTab(tabId);
    }
    assert.equal(service.adoptForUrl(11, 'https://null.example/'), true);
    assert.equal(service.adoptForUrl(12, 'https://throw.example/'), true);
    assert.equal(service.adoptForUrl(13, 'https://mixed.example/'), true);
    assert.equal(service.getBlockedContext(13).url, 'https://Mixed.example/');

    // A context without a URL has no key to be found by, so closing its tab discards it.
    service.releaseTab(9);
    assert.equal(service.getBlockedContext(9), null);
    assert.equal(service.adoptForUrl(14, ''), false);

    assert.equal(service.adoptForUrl('15', 'https://null.example/'), false);
    assert.equal(service.adoptForUrl(11, 'https://null.example/'), false);
});

// ---------------------------------------------------------------------------------------------
// navigation-service.js
// ---------------------------------------------------------------------------------------------

const navigationFixture = (options = {}) => {
    const clock = {now: 2_000_000};
    const listeners = {};
    const event = name => ({addListener: listener => (listeners[name] ??= []).push(listener)});
    const calls = {navigations: [], continues: [], warnings: [], commits: []};
    const results = {navigation: () => Promise.resolve(), warning: () => Promise.resolve(), commit: () => Promise.resolve()};
    const defaultApi = {
        webNavigation: Object.fromEntries(
            ['onBeforeNavigate', 'onCompleted', 'onHistoryStateUpdated', 'onReferenceFragmentUpdated', 'onCommitted']
                .map(name => [name, event(name)]),
        ),
        tabs: {onUpdated: event('onUpdated'), onRemoved: event('onRemoved')},
    };
    const {logs, console} = createConsole();
    const context = vm.createContext({
        URL, console,
        Date: {now: () => clock.now},
        OspreyBrowserAPI: {api: 'api' in options ? options.api : defaultApi, safeRuntimeURL},
        OspreyBlockingService: {
            handleNavigation: (details, continuesPage) => {
                calls.navigations.push({...details});
                calls.continues.push(continuesPage);
                return results.navigation();
            },
            markWarningPageReady: (tabId, url) => {
                calls.warnings.push([tabId, url]);
                return results.warning();
            },
            handleNavigationCommitted: details => {
                calls.commits.push({...details});
                return results.commit();
            },
        },
    });
    load(context, 'platform/url-service.js');
    load(context, 'background/navigation-service.js');
    const fire = (name, ...args) => (listeners[name] ?? []).forEach(listener => listener(...args));
    return {service: context.OspreyNavigationService, clock, listeners, calls, results, logs, fire};
};

test('navigation registration tolerates a missing API and incomplete event objects', () => {
    for (const api of [undefined, null, {}, {
        webNavigation: {onBeforeNavigate: {}, onCompleted: {addListener: 'no'}, onCommitted: {}},
        tabs: {onUpdated: {}, onRemoved: {addListener: null}},
    }]) {
        const {service, calls} = navigationFixture({api});
        assert.equal(service.register(), undefined);
        assert.equal(calls.navigations.length, 0);
    }
});

test('navigation events are deduplicated across webNavigation and tabs.onUpdated', () => {
    const {service, clock, calls, fire} = navigationFixture();
    service.register();
    const urlA = 'https://a.example/';
    const urlB = 'https://b.example/';

    fire('onBeforeNavigate', {frameId: 0, tabId: 1, url: urlA});
    fire('onCompleted', {frameId: 0, tabId: 1, url: urlA});
    fire('onUpdated', 1, {url: urlA});
    assert.equal(calls.navigations.length, 1);

    // tabs.onUpdated does not dedupe against itself, but webNavigation dedupes against it.
    fire('onUpdated', 1, {url: urlB});
    fire('onUpdated', 1, {url: urlB});
    fire('onHistoryStateUpdated', {frameId: 0, tabId: 1, url: urlB});
    assert.equal(calls.navigations.length, 3);
    assert.deepEqual(calls.navigations[1], {tabId: 1, frameId: 0, url: urlB});

    clock.now += 2001;
    fire('onReferenceFragmentUpdated', {frameId: 0, tabId: 1, url: urlB});
    assert.equal(calls.navigations.length, 4);

    // A URL that does not normalize is deduplicated by its raw value.
    fire('onBeforeNavigate', {frameId: 0, tabId: 1, url: 'about:blank'});
    fire('onCompleted', {frameId: 0, tabId: 1, url: 'about:blank'});
    assert.equal(calls.navigations.length, 5);
});

test('subframes, URL-less updates and tab-less events are handled as before', () => {
    const {service, calls, fire} = navigationFixture();
    service.register();
    fire('onBeforeNavigate', {frameId: 2, tabId: 1, url: 'https://a.example/'});
    fire('onBeforeNavigate', undefined);
    fire('onUpdated', 1, {status: 'loading'});
    fire('onUpdated', 1, undefined);
    assert.equal(calls.navigations.length, 0);

    // Without a numeric tab id nothing can be deduplicated.
    fire('onBeforeNavigate', {frameId: 0, url: 'https://a.example/'});
    fire('onCompleted', {frameId: 0, url: 'https://a.example/'});
    assert.equal(calls.navigations.length, 2);

    fire('onCommitted', {frameId: 0, tabId: 3, url: 'https://a.example/'});
    assert.deepEqual(calls.commits, [{frameId: 0, tabId: 3, url: 'https://a.example/'}]);
});

test('only onBeforeNavigate starts a page, and a failed commit is logged', async () => {
    const {service, calls, results, logs, fire} = navigationFixture();
    service.register();
    fire('onBeforeNavigate', {frameId: 0, tabId: 1, url: 'https://a.example/'});
    fire('onHistoryStateUpdated', {frameId: 0, tabId: 1, url: 'https://a.example/b'});
    fire('onReferenceFragmentUpdated', {frameId: 0, tabId: 1, url: 'https://a.example/c#d'});
    fire('onUpdated', 1, {url: 'https://a.example/d'});
    fire('onCompleted', {frameId: 0, tabId: 1, url: 'https://a.example/e'});
    assert.deepEqual(calls.continues, [false, true, true, true, true]);

    results.commit = () => Promise.reject(new Error('commit failed'));
    fire('onCommitted', {frameId: 0, tabId: 1, url: 'https://a.example/'});
    await tick();
    assert.deepEqual(logs.error, ['onCommitted failed']);
});

test('warning page loads mark the page ready once per window and failures are logged', async () => {
    const {service, clock, calls, results, logs, fire} = navigationFixture();
    service.register();
    const warningUrl = `${warningPage}?url=https%3A%2F%2Fbad.example%2F`;

    fire('onBeforeNavigate', {frameId: 0, tabId: 1, url: warningUrl});
    fire('onCompleted', {frameId: 0, tabId: 1, url: warningUrl});
    assert.deepEqual(calls.warnings, [[1, warningUrl]]);
    assert.equal(calls.navigations.length, 0);

    clock.now += 1501;
    fire('onCompleted', {frameId: 0, tabId: 1, url: warningUrl});
    fire('onCompleted', {frameId: 0, tabId: 1, url: `${warningUrl}&x=1`});
    fire('onCompleted', {frameId: 0, url: warningUrl});
    fire('onCompleted', {frameId: 0, url: warningUrl});
    assert.equal(calls.warnings.length, 5);

    results.warning = () => Promise.reject(new Error('port closed'));
    results.navigation = () => Promise.reject(new Error('scan failed'));
    fire('onCompleted', {frameId: 0, tabId: 2, url: warningUrl});
    fire('onUpdated', 2, {url: 'https://a.example/'});
    await tick();
    assert.deepEqual(logs.error, ['onCompleted warning-page update failed', 'tabs.onUpdated failed']);
});

test('closing a tab forgets its navigation and warning dedupe state', () => {
    const {service, calls, fire} = navigationFixture();
    service.register();
    const url = 'https://a.example/';
    const warningUrl = `${warningPage}?url=x`;

    fire('onBeforeNavigate', {frameId: 0, tabId: 1, url});
    fire('onBeforeNavigate', {frameId: 0, tabId: 1, url: warningUrl});
    fire('onRemoved', 1);
    fire('onBeforeNavigate', {frameId: 0, tabId: 1, url});
    fire('onBeforeNavigate', {frameId: 0, tabId: 1, url: warningUrl});
    assert.equal(calls.navigations.length, 2);
    assert.equal(calls.warnings.length, 2);

    fire('onBeforeNavigate', {frameId: 0, tabId: 2, url});
    fire('onRemoved', {tabId: 2});
    fire('onBeforeNavigate', {frameId: 0, tabId: 2, url});
    assert.equal(calls.navigations.length, 4);

    // Removal events without a usable tab id leave the state alone.
    fire('onRemoved', 'x');
    fire('onRemoved', null);
    fire('onBeforeNavigate', {frameId: 0, tabId: 2, url});
    assert.equal(calls.navigations.length, 4);
});

test('the dedupe caches evict their oldest tab beyond 1000 entries', () => {
    const {service, calls, fire} = navigationFixture();
    service.register();
    const url = 'https://a.example/';
    const warningUrl = `${warningPage}?url=x`;

    for (let tabId = 0; tabId <= 1000; tabId++) {
        fire('onBeforeNavigate', {frameId: 0, tabId, url});
        fire('onBeforeNavigate', {frameId: 0, tabId, url: warningUrl});
    }
    assert.equal(calls.navigations.length, 1001);
    assert.equal(calls.warnings.length, 1001);

    // Tab 0 was evicted, so its repeat is not a duplicate; tab 1000 is still remembered.
    fire('onCompleted', {frameId: 0, tabId: 0, url});
    fire('onCompleted', {frameId: 0, tabId: 1000, url});
    assert.equal(calls.navigations.length, 1002);
});

// ---------------------------------------------------------------------------------------------
// blocking-service.js
// ---------------------------------------------------------------------------------------------

const blockedUrl = 'https://bad.example/login';
const otherBlockedUrl = 'https://worse.example/pay';
const warningUrlFor = (url, origin = 'a', result = 'malicious') =>
    `${warningPage}?url=${encodeURIComponent(url)}&or=${origin}&rs=${result}`;
const baseApp = () => ({domainIntelMode: 'off', notificationProtection: 'off', cacheExpirationSeconds: 60, protectedDomains: []});

// Provider a looks up by URL and b by hostname; with two supporting providers one verdict blocks.
const defaultRuntime = (app = {}) => ({
    providers: [{id: 'a', state: {enabled: true}}, {id: 'b', lookupTarget: 'hostname', state: {enabled: true}}],
    effectiveState: {app: {...baseApp(), ...app}},
    blockingProviderIdsByResult: {malicious: new Set(['a', 'b'])},
    providersById: new Map([['a', {}], ['b', {}]]),
});

// Four supporting providers need two verdicts, unless one of them bypasses the threshold.
const fourProviders = (bypass = []) => {
    const ids = ['a', 'b', 'c', 'd'];
    return {
        ...defaultRuntime(),
        providers: ids.map(id => ({id, state: {enabled: true}})),
        blockingProviderIdsByResult: {malicious: new Set(ids)},
        providersById: new Map(ids.map(id => [id, {bypassBlockingThreshold: bypass.includes(id)}])),
    };
};

const blockingHarness = ({runtime = defaultRuntime(), wrapUrlService = null, wrapAggregation = null} = {}) => {
    const clock = {now: 5_000_000};
    const {logs, console} = createConsole();
    const navigated = [];
    const created = [];
    const badge = [];
    const aborted = [];
    const abortedScans = [];
    const logged = [];
    const cacheCalls = [];
    const scans = [];
    const failUrls = new Set();
    let runtimeCalls = 0;
    const fakes = {
        browser: {
            safeRuntimeURL,
            storageGet: async () => ({}),
            storageSet: async () => undefined,
            tabsUpdate: async (tabId, {url}) => {
                if (failUrls.has(url)) {
                    throw new Error(`No tab with id: ${tabId}`);
                }
                navigated.push([tabId, url]);
            },
            tabsCreate: async ({url}) => {
                created.push(url);
            },
        },
        badge: {
            clear: tabId => badge.push(['clear', tabId]),
            syncWithContext: (tabId, context) => badge.push(['sync', tabId, context ? context.origins.length : 0]),
            reapply: tabId => badge.push(['reapply', tabId]),
        },
        cache: {
            getManagedListDecision: async () => ({allowed: false, blocked: false}),
            matchesGlobalPattern: async () => false,
            getAllowedEntry: async () => null,
            allowPattern: async pattern => {
                cacheCalls.push(['allowPattern', pattern]);
                return {ok: true};
            },
            markAllowed: async (...args) => {
                cacheCalls.push(['markAllowed', ...args]);
            },
            clearBlockedForLookup: async (...args) => {
                cacheCalls.push(['clearBlockedForLookup', ...args]);
            },
            clearBlockedForProviderLookup: async (...args) => {
                cacheCalls.push(['clearBlockedForProviderLookup', ...args]);
            },
        },
        eventLog: {
            recordOverride: event => logged.push({type: 'override', ...event}),
            recordLocal: (type, event) => logged.push({type, ...event}),
            recordDetection: () => undefined,
        },
        policy: {getActionRestrictions: async () => ({})},
        engine: {
            abortTab: async tabId => {
                aborted.push(tabId);
            },
            abortScan: (tabId, scanId) => {
                abortedScans.push([tabId, scanId]);
            },
            scanUrl: async request => {
                scans.push(request);
            },
        },
        runtimeFactory: {
            createRuntime: async () => {
                runtimeCalls++;
                return runtime;
            },
        },
    };
    const context = vm.createContext({
        URL, console,
        Date: {now: () => clock.now},
        OspreyBrowserAPI: fakes.browser,
        OspreyBadgeService: fakes.badge,
        OspreyCacheService: fakes.cache,
        OspreyEventLogService: fakes.eventLog,
        OspreyPolicyService: fakes.policy,
        OspreyProviderEngine: fakes.engine,
        OspreyProviderRuntimeFactory: fakes.runtimeFactory,
        OspreyProtectionResult: {
            create: value => ({...value, isBlocking: true}),
            severityRank: result => severity[result] ?? 9,
        },
    });
    load(context, 'platform/message-bus.js');
    load(context, 'platform/url-service.js');
    load(context, 'platform/domain-intel.js');
    load(context, 'background/result-aggregation-service.js');
    const aggregation = context.OspreyResultAggregationService;

    if (wrapUrlService) {
        context.OspreyUrlService = wrapUrlService(context.OspreyUrlService);
    }

    if (wrapAggregation) {
        context.OspreyResultAggregationService = wrapAggregation(aggregation);
    }

    load(context, 'background/blocking-service.js');
    const service = context.OspreyBlockingService;

    // Navigates the tab and delivers one blocking verdict for it; returns the scan for later verdicts.
    const block = async (tabId, url, origin = 'a', result = 'malicious') => {
        await service.handleNavigation({tabId, url});
        const scan = scans.at(-1);
        await scan.onResult({isBlocking: true, origin, result});
        return scan;
    };

    return {
        context, service, aggregation, fakes, clock, logs, navigated, created, badge, aborted, abortedScans, logged,
        cacheCalls, scans, failUrls, block,
        get runtimeCalls() {
            return runtimeCalls;
        },
    };
};

const makePort = (tabId, url, {fail = () => false} = {}) => {
    const sender = tabId === undefined ? {} : {tab: {id: tabId}};

    if (url !== undefined) {
        sender.url = url;
    }

    const port = {
        sender,
        posted: [],
        attempts: 0,
        handlers: {message: [], disconnect: []},
        onMessage: {addListener: listener => port.handlers.message.push(listener)},
        onDisconnect: {addListener: listener => port.handlers.disconnect.push(listener)},
        postMessage: message => {
            port.attempts++;

            if (fail()) {
                throw new Error('Attempting to use a disconnected port object');
            }
            port.posted.push(plain(message));
        },
        send: message => port.handlers.message.forEach(listener => listener(message)),
        ping: () => port.send({messageType: 'blockedCounterPing'}),
        disconnect: () => port.handlers.disconnect.forEach(listener => listener()),
    };
    return port;
};

const unknownPayload = {
    messageType: 'blockedCounterPong', known: false, count: 0, systems: [], primaryOrigin: null,
    primaryResult: null, remaining: 0, total: 0, blockedUrl: '',
};

test('navigation ignores unusable details, disabled providers and duplicate in-flight scans', async () => {
    const h = blockingHarness();
    await h.service.handleNavigation(null);
    await h.service.handleNavigation({tabId: 1, url: 'chrome://settings'});
    await h.service.handleNavigation({tabId: '1', url: blockedUrl});
    assert.equal(h.runtimeCalls, 0);

    const off = blockingHarness({runtime: {...defaultRuntime(), providers: [{id: 'a', state: {enabled: false}}]}});
    await off.service.handleNavigation({tabId: 1, url: blockedUrl});
    assert.equal(off.runtimeCalls, 1);
    assert.equal(off.scans.length, 0);
    assert.equal(off.aggregation.getFrameZeroUrl(1), '');

    const gate = deferred();
    h.fakes.runtimeFactory.createRuntime = async () => {
        await gate.promise;
        return defaultRuntime();
    };
    const first = h.service.handleNavigation({tabId: 1, url: blockedUrl});
    await h.service.handleNavigation({tabId: 1, url: blockedUrl});
    gate.resolve();
    await first;
    assert.equal(h.scans.length, 1);
    assert.equal(h.scans[0].url, blockedUrl);
    assert.equal(h.scans[0].expirationSeconds, 60);

    await h.service.handleNavigation({tabId: 1, url: blockedUrl});
    assert.equal(h.scans.length, 2);
});

test('verdicts that no longer apply to the tab are ignored', async () => {
    const h = blockingHarness({runtime: fourProviders()});
    await h.service.handleNavigation({tabId: 1, url: blockedUrl});
    await h.scans[0].onResult({isBlocking: false, origin: 'a', result: 'allowed'});
    await h.scans[0].onResult(undefined);
    assert.equal(h.aggregation.getBlockedContext(1), null);

    // The tab moved on before the first page's verdict arrived.
    await h.service.handleNavigation({tabId: 1, url: otherBlockedUrl});
    await h.scans[0].onResult({isBlocking: true, origin: 'a', result: 'malicious'});
    assert.equal(h.aggregation.getBlockedContext(1), null);

    // One verdict of four is below the threshold, so it only updates the badge.
    await h.scans[1].onResult({isBlocking: true, origin: 'a', result: 'malicious'});
    assert.deepEqual(plain(h.aggregation.getBlockedContext(1).origins), ['a']);
    assert.deepEqual(h.badge.at(-1), ['sync', 1, 1]);

    // After the user is sent to safety, a late verdict for the retired context changes nothing.
    await h.service.sendToSafety(1);
    assert.deepEqual(h.navigated, [[1, 'about:newtab']]);
    assert.deepEqual(h.aborted, [1]);
    assert.deepEqual(h.badge.at(-1), ['clear', 1]);
    await h.scans[1].onResult({isBlocking: true, origin: 'b', result: 'malicious'});
    assert.deepEqual(plain(h.aggregation.getBlockedContext(1).origins), ['a']);
    assert.equal(h.navigated.length, 1);
});

// Scans that never finish, so each stays in flight as it would while a provider is slow.
const holdScans = h => {
    h.fakes.engine.scanUrl = request => {
        h.scans.push(request);
        return new Promise(() => undefined);
    };
};
const commit = (h, url, tabId = 1) => h.service.handleNavigationCommitted({frameId: 0, tabId, url});
const blocking = origin => ({isBlocking: true, origin, result: 'malicious'});

test('verdicts for every URL one page had add up, while a started navigation keeps its own', async () => {
    const movedUrl = 'https://bad.example/account';
    const h = blockingHarness({runtime: fourProviders()});
    await h.service.handleNavigation({tabId: 1, url: blockedUrl});
    await commit(h, blockedUrl);
    await h.service.handleNavigation({tabId: 1, url: movedUrl}, true);
    await h.scans[1].onResult(blocking('a'));
    assert.equal(h.navigated.length, 0, 'one verdict of four is below the threshold');

    // The verdict for the URL the page loaded from counts toward the same page.
    await h.scans[0].onResult(blocking('b'));
    assert.deepEqual(plain(h.aggregation.getBlockedContext(1).origins).sort(), ['a', 'b']);
    assert.deepEqual(h.navigated, [[1, warningUrlFor(movedUrl, 'b')]]);

    const started = blockingHarness({runtime: fourProviders()});
    await started.service.handleNavigation({tabId: 1, url: blockedUrl});
    await commit(started, blockedUrl);
    await started.scans[0].onResult(blocking('a'));
    await started.service.handleNavigation({tabId: 1, url: otherBlockedUrl});
    await started.scans[1].onResult(blocking('b'));
    assert.deepEqual(plain(started.aggregation.getBlockedContext(1).origins), ['b']);
    assert.equal(started.navigated.length, 0);
});

test('visiting a blocked page again is blocked again', async () => {
    const h = blockingHarness();
    await h.block(1, blockedUrl);
    assert.deepEqual(h.navigated, [[1, warningUrlFor(blockedUrl)]]);

    // Back from the warning page, or the URL typed again: a new visit with its own verdict.
    await h.service.handleNavigation({tabId: 1, url: blockedUrl});
    await h.scans.at(-1).onResult(blocking('a'));
    assert.deepEqual(h.navigated, [[1, warningUrlFor(blockedUrl)], [1, warningUrlFor(blockedUrl)]]);
});

test('leaving a warning page for a browser page keeps its context for the way back', async () => {
    const h = blockingHarness();
    await h.block(1, blockedUrl);
    await h.service.sendToSafety(1);
    await commit(h, 'chrome://newtab/');

    await h.service.markWarningPageReady(1, warningUrlFor(blockedUrl));
    assert.equal(h.aggregation.isRetired(1), false);
    assert.equal(h.aggregation.getBlockedContext(1)?.url, blockedUrl);
});

test('a navigation to a URL still being checked takes that check over', async () => {
    const h = blockingHarness();
    holdScans(h);
    h.service.handleNavigation({tabId: 1, url: blockedUrl});
    await settle();
    await commit(h, blockedUrl);
    h.service.handleNavigation({tabId: 1, url: otherBlockedUrl});
    await settle();

    await h.service.handleNavigation({tabId: 1, url: blockedUrl});
    assert.equal(h.scans.length, 2, 'the running check is not started again');
    assert.deepEqual(h.abortedScans, [[1, h.scans[1].scanId]], 'the abandoned navigation\'s check ends');

    await commit(h, blockedUrl);
    assert.equal(h.abortedScans.length, 1, 'committing keeps the check it took over');
    await h.scans[0].onResult(blocking('a'));
    assert.deepEqual(h.navigated, [[1, warningUrlFor(blockedUrl)]]);

    // With no other navigation started, the page's own check simply carries on.
    const reload = blockingHarness();
    holdScans(reload);
    reload.service.handleNavigation({tabId: 1, url: blockedUrl});
    await settle();
    await commit(reload, blockedUrl);
    await reload.service.handleNavigation({tabId: 1, url: blockedUrl});
    await reload.service.handleNavigation({tabId: 1, url: blockedUrl}, true);
    assert.equal(reload.scans.length, 1);
    assert.deepEqual(reload.abortedScans, []);
});

test('a navigation replaced while it waits scans nothing, and a commit keeps the check of its URL', async () => {
    const h = blockingHarness();
    const gate = deferred();
    h.fakes.runtimeFactory.createRuntime = async () => {
        await gate.promise;
        return defaultRuntime();
    };
    const first = h.service.handleNavigation({tabId: 1, url: blockedUrl});
    const second = h.service.handleNavigation({tabId: 1, url: otherBlockedUrl});
    gate.resolve();
    await Promise.all([first, second]);
    assert.deepEqual(h.scans.map(scan => scan.url), [otherBlockedUrl]);
    assert.equal(h.aggregation.getFrameZeroUrl(1), otherBlockedUrl);

    // tabs.onUpdated can report the URL before onBeforeNavigate, which is then deduplicated: the
    // commit keeps the check that event started.
    const early = blockingHarness();
    holdScans(early);
    early.service.handleNavigation({tabId: 1, url: blockedUrl}, true);
    await settle();
    await commit(early, blockedUrl);
    assert.deepEqual(early.abortedScans, []);
    await early.scans[0].onResult(blocking('a'));
    assert.deepEqual(early.navigated, [[1, warningUrlFor(blockedUrl)]]);
});

test('a provider that bypasses the threshold blocks on its own verdict', async () => {
    const h = blockingHarness({runtime: fourProviders(['c'])});
    const scan = await h.block(1, blockedUrl, 'a');
    assert.equal(h.navigated.length, 0);

    await scan.onResult({isBlocking: true, origin: 'c', result: 'malicious'});
    assert.deepEqual(h.navigated, [[1, warningUrlFor(blockedUrl, 'c')]]);
    assert.equal(h.aggregation.isRedirected(1), true);
});

test('a verdict of a type no provider supports records the detection but does not redirect', async () => {
    const h = blockingHarness();
    await h.block(2, blockedUrl, 'a', 'suspicious');
    const context = plain(h.aggregation.getBlockedContext(2));
    assert.deepEqual(context.origins, ['a']);
    assert.equal(context.primaryResult, 'suspicious');
    // Same rule as a verdict from a provider that does not support the type: it does not count.
    assert.deepEqual(h.navigated, []);
    assert.equal(h.aggregation.isRedirected(2), false);
    assert.deepEqual(h.badge.at(-1), ['sync', 2, 1]);
});

test('a verdict from a provider that does not support its type does not redirect', async () => {
    const h = blockingHarness({
        runtime: {...defaultRuntime(), blockingProviderIdsByResult: {suspicious: new Set(['b'])}},
    });
    await h.block(2, blockedUrl, 'a', 'suspicious');
    assert.deepEqual(h.navigated, []);
    assert.equal(h.aggregation.isRedirected(2), false);
});

test('the open warning page receives the blocked context and later verdicts', async () => {
    const h = blockingHarness();
    const scan = await h.block(1, blockedUrl);
    const warningUrl = warningUrlFor(blockedUrl);
    assert.deepEqual(h.navigated, [[1, warningUrl]]);

    const port = makePort(1, warningUrl);
    h.service.connectWarningPort(port);
    await settle();
    assert.deepEqual(port.posted, [{
        messageType: 'blockedCounterPong', known: true, count: 0, systems: [], primaryOrigin: 'a',
        primaryResult: 'malicious', remaining: 1, total: 1, blockedUrl, tabId: 1,
    }]);
    assert.equal(h.aggregation.isWarningPageReady(1), true);
    assert.deepEqual(h.badge.slice(-2), [['sync', 1, 1], ['reapply', 1]]);

    await scan.onResult({isBlocking: true, origin: 'b', result: 'malicious'});
    assert.equal(port.posted.length, 2);
    assert.deepEqual(port.posted[1].systems, ['b']);
    assert.equal(port.posted[1].count, 1);
    assert.equal(port.posted[1].total, 2);
    assert.equal(h.navigated.length, 1);

    // Nothing changed, so nothing is sent again.
    await h.service.pushBlockedContextUpdate(1);
    assert.equal(port.posted.length, 2);

    port.send({messageType: 'other'});
    port.send(undefined);
    await settle();
    assert.equal(port.posted.length, 2);

    port.ping();
    await settle();
    assert.equal(port.posted.length, 3);

    port.disconnect();
    port.ping();
    await settle();
    await h.service.pushBlockedContextUpdate(1);
    assert.equal(port.posted.length, 3);
});

test('an update sent before the warning page is ready is delivered once it is', async () => {
    // Holds the warning page's start-up behind restoring state, so the port is open but not ready.
    let hold = null;
    const h = blockingHarness({
        wrapAggregation: real => ({...real, ensureHydrated: () => hold ? hold.promise : real.ensureHydrated()}),
    });
    await h.block(1, blockedUrl);
    const port = makePort(1, warningUrlFor(blockedUrl));
    const restored = deferred();
    hold = restored;
    h.service.connectWarningPort(port);
    hold = null;
    await h.service.pushBlockedContextUpdate(1);
    await settle();
    assert.equal(port.posted.length, 0);
    assert.equal(h.aggregation.isWarningPageReady(1), false);

    restored.resolve();
    await settle();
    assert.equal(port.posted.length, 1);
    assert.equal(port.posted[0].known, true);
});

test('warning ports without a tab, a blocked context or a usable URL', async () => {
    const h = blockingHarness();
    h.service.connectWarningPort(undefined);
    const noTab = makePort(undefined, warningPage);
    h.service.connectWarningPort(noTab);
    assert.equal(noTab.handlers.message.length, 0);

    for (const [tabId, url] of [[3, warningPage], [4, 'not a url'], [5, undefined]]) {
        const port = makePort(tabId, url);
        h.service.connectWarningPort(port);
        await settle();
        assert.deepEqual(port.posted, [{...unknownPayload, tabId}], String(tabId));
    }
});

test('replaced or disconnected warning ports stop receiving', async () => {
    const h = blockingHarness();
    const first = makePort(5);
    const second = makePort(5);
    h.service.connectWarningPort(first);
    h.service.connectWarningPort(second);
    await settle();
    assert.equal(first.posted.length, 0);
    assert.equal(second.posted.length, 1);

    // The page closes while its context is being restored.
    const early = makePort(6);
    h.service.connectWarningPort(early);
    await Promise.resolve();
    early.disconnect();
    await settle();
    assert.equal(early.posted.length, 0);
    assert.equal(h.aggregation.isWarningPageReady(6), false);
});

test('a warning port that cannot receive messages is dropped', async () => {
    const h = blockingHarness();
    const broken = makePort(1, undefined, {fail: () => true});
    h.service.connectWarningPort(broken);
    await settle();
    assert.equal(broken.attempts, 1);
    broken.ping();
    await settle();
    assert.equal(broken.attempts, 1);

    const g = blockingHarness();
    const scan = await g.block(1, blockedUrl);
    let failing = false;
    const port = makePort(1, warningUrlFor(blockedUrl), {fail: () => failing});
    g.service.connectWarningPort(port);
    await settle();
    assert.equal(port.posted.length, 1);

    failing = true;
    await scan.onResult({isBlocking: true, origin: 'b', result: 'malicious'});
    assert.equal(port.attempts, 2);
    failing = false;
    port.ping();
    await settle();
    assert.equal(port.attempts, 2);
});

test('clearing a tab forgets its warning port', async () => {
    const h = blockingHarness();
    const scan = await h.block(1, blockedUrl);
    const port = makePort(1, warningUrlFor(blockedUrl));
    h.service.connectWarningPort(port);
    await settle();
    assert.equal(port.posted.length, 1);

    h.service.clearTab(1);
    await scan.onResult({isBlocking: true, origin: 'b', result: 'malicious'});
    assert.equal(port.posted.length, 1);
});

test('proceeding past a warning opens the URL the user navigated to, without its credentials', async () => {
    const original = 'https://user:secret@www.bad.example/login/?token=abc#section';
    const normalized = 'https://bad.example/login?token=abc';
    const expected = 'https://www.bad.example/login/?token=abc#section';

    for (const action of ['continue', 'allow']) {
        const h = blockingHarness();
        await h.service.handleNavigation({tabId: 1, url: original});
        await h.scans.at(-1).onResult({isBlocking: true, origin: 'a', result: 'malicious'});
        assert.equal(h.aggregation.getBlockedContext(1).url, normalized, 'the context keeps the normalized URL');

        // The warning page sends back the normalized URL it was given.
        const result = action === 'continue' ?
            await h.service.continueToWebsite(1, normalized, 'a') :
            await h.service.allowWebsite(1, normalized);
        assert.equal(result.navigated, true, action);
        assert.deepEqual(h.navigated.at(-1), [1, expected], action);
        assert.equal(h.navigated.some(([, url]) => url.includes('secret')), false, `${action}: credentials are dropped`);
    }

    // Allowing a different site than the tab's blocked context goes to the URL the page sent.
    const h = blockingHarness();
    await h.service.handleNavigation({tabId: 1, url: original});
    await h.scans.at(-1).onResult({isBlocking: true, origin: 'a', result: 'malicious'});
    await h.service.allowWebsite(1, otherBlockedUrl);
    assert.deepEqual(h.navigated.at(-1), [1, otherBlockedUrl]);
});

test('a verdict that lands after its tab closed or was cleared is dropped', async () => {
    // releaseTab runs when the tab closes; clear runs when allow or continue ends the navigation.
    for (const end of ['releaseTab', 'clear']) {
        const h = blockingHarness();
        const writes = [];
        h.fakes.browser.storageSet = async (area, entries) => {
            writes.push(Object.keys(entries));
        };
        await h.service.handleNavigation({tabId: 4, url: blockedUrl});
        const scan = h.scans.at(-1);

        h.aggregation[end](4);
        await settle();
        writes.length = 0;
        await scan.onResult({isBlocking: true, origin: 'a', result: 'malicious'});
        await settle();
        assert.equal(h.aggregation.getBlockedContext(4), null, `${end}: no context is re-created for the tab`);
        assert.deepEqual(h.navigated, [], `${end}: the tab is not sent to a warning page`);
        assert.deepEqual(writes, [], `${end}: nothing is persisted for the tab`);
    }
});

test('warning pages reactivate retired contexts and adopt the context of a closed tab', async () => {
    const h = blockingHarness();
    await h.block(1, blockedUrl);
    await h.service.sendToSafety(1);
    assert.deepEqual(h.navigated.at(-1), [1, 'about:newtab']);
    assert.equal(h.aggregation.isRetired(1), true);

    // Going back to the warning page brings the blocked context back.
    await h.service.markWarningPageReady(1, warningUrlFor(blockedUrl));
    assert.equal(h.aggregation.isRetired(1), false);
    assert.equal(h.aggregation.isRedirected(1), true);
    assert.equal(h.aggregation.getFrameZeroUrl(1), blockedUrl);
    assert.equal(h.aggregation.isWarningPageReady(1), true);

    // A warning page restored in another tab adopts the closed tab's context by its URL.
    await h.block(2, otherBlockedUrl);
    h.aggregation.releaseTab(2);
    const port = makePort(3);
    port.sender.tab.url = warningUrlFor(otherBlockedUrl);
    h.service.connectWarningPort(port);
    await settle();
    assert.equal(port.posted.length, 1);
    assert.equal(port.posted[0].known, true);
    assert.equal(port.posted[0].blockedUrl, otherBlockedUrl);
    assert.equal(port.posted[0].tabId, 3);
});

test('sending to safety falls back to a search page when the new tab page fails', async () => {
    const h = blockingHarness();
    h.failUrls.add('about:newtab');
    await h.service.sendToSafety(4);
    assert.deepEqual(h.navigated, [[4, 'https://www.google.com']]);
    assert.deepEqual(h.aborted, [4]);
});

test('navigation commits reapply the badge for scanned and warning pages only', async () => {
    const h = blockingHarness();
    await h.service.handleNavigationCommitted({frameId: 1, tabId: 1, url: blockedUrl});
    await h.service.handleNavigationCommitted({frameId: 0, url: blockedUrl});
    await h.service.handleNavigationCommitted(undefined);
    assert.deepEqual(h.badge, []);

    await h.service.handleNavigationCommitted({frameId: 0, tabId: 1, url: warningUrlFor(blockedUrl)});
    await h.service.handleNavigationCommitted({frameId: 0, tabId: 2, url: blockedUrl});
    await h.service.handleNavigationCommitted({frameId: 0, tabId: 3, url: 'chrome://newtab/'});
    assert.deepEqual(h.badge, [['reapply', 1], ['reapply', 2], ['clear', 3]]);
});

test('notification and redirect failures are logged without undoing the block', async () => {
    const h = blockingHarness({runtime: defaultRuntime({notificationProtection: 'on'})});
    h.context.OspreyNotificationService = {
        blockForUrl: async () => {
            throw new Error('contentSettings denied');
        },
    };
    await h.block(1, blockedUrl);
    await settle();
    assert.deepEqual(h.logs.warn, ['OspreyBlockingService failed to block notifications']);
    assert.deepEqual(h.navigated, [[1, warningUrlFor(blockedUrl)]]);

    const r = blockingHarness();
    r.failUrls.add(warningUrlFor(blockedUrl));
    await r.block(1, blockedUrl);
    assert.deepEqual(r.navigated, []);
    assert.deepEqual(r.logs.warn, ['OspreyBlockingService failed to redirect tab 1 to the warning page']);
    assert.equal(r.aggregation.isRedirected(1), true);
});

test('domain intelligence respects allowed hosts and administrator approval, but not over a managed block', async () => {
    const lookalike = 'https://examplebark.com/';
    const runtime = defaultRuntime({domainIntelMode: 'block', protectedDomains: ['examplebank.com']});

    const allowedHost = blockingHarness({runtime});
    allowedHost.fakes.cache.matchesGlobalPattern = async () => true;
    await allowedHost.service.handleNavigation({tabId: 1, url: lookalike});
    assert.deepEqual(allowedHost.navigated, []);
    assert.equal(allowedHost.scans.length, 1);
    assert.equal(allowedHost.logged[0].type, 'domain_intel');

    const approved = blockingHarness({runtime});
    approved.fakes.cache.getManagedListDecision = async () => ({allowed: true, blocked: false});
    await approved.service.handleNavigation({tabId: 1, url: lookalike});
    assert.deepEqual(approved.navigated, []);
    assert.equal(approved.scans.length, 1);

    const managedBlock = blockingHarness({runtime});
    managedBlock.fakes.cache.getManagedListDecision = async () => ({allowed: true, blocked: true});
    managedBlock.fakes.cache.matchesGlobalPattern = async () => true;
    managedBlock.fakes.cache.getAllowedEntry = async () => ({});
    await managedBlock.service.handleNavigation({tabId: 1, url: lookalike});
    assert.deepEqual(managedBlock.navigated, [[1, warningUrlFor(lookalike, 'osprey', 'lookalike')]]);
    assert.equal(managedBlock.scans.length, 0);
});

test('allowing a website is refused under policy, for unusable URLs and when the exclusion is not saved', async () => {
    const h = blockingHarness();

    for (const restriction of ['hideWarningProceedButton', 'lockUserAllowlist', 'disableUserAllowlist']) {
        h.fakes.policy.getActionRestrictions = async () => ({[restriction]: true});
        assert.deepEqual(plain(await h.service.allowWebsite(1, blockedUrl)), {ok: false, navigated: false}, restriction);
    }
    assert.equal(h.cacheCalls.length, 0);

    h.fakes.policy.getActionRestrictions = async () => ({});
    assert.deepEqual(plain(await h.service.allowWebsite(1, 'javascript:alert(1)')), {ok: false});
    assert.deepEqual(h.navigated, [[1, 'about:newtab']]);

    h.fakes.cache.allowPattern = async () => ({ok: false});
    assert.deepEqual(plain(await h.service.allowWebsite(1, blockedUrl)), {ok: false, navigated: false});
    assert.equal(h.navigated.length, 1);
});

test('allowing a website saves the host, clears its blocks and suppresses the rescan once', async () => {
    const h = blockingHarness();
    await h.block(1, blockedUrl);
    assert.deepEqual(plain(await h.service.allowWebsite(1, blockedUrl)), {ok: true, navigated: true});
    assert.deepEqual(h.cacheCalls, [
        ['allowPattern', '*.bad.example'],
        ['clearBlockedForLookup', blockedUrl],
        ['clearBlockedForProviderLookup', 'b', 'bad.example'],
    ]);
    assert.deepEqual(h.logged.at(-1), {
        type: 'override', action: 'allowWebsite', url: blockedUrl, providerId: 'a', verdict: 'malicious',
    });
    assert.deepEqual(h.navigated.at(-1), [1, blockedUrl]);
    await settle();
    assert.equal(h.aggregation.getBlockedContext(1), null);
    assert.deepEqual(h.aborted, [1]);

    const scans = h.scans.length;
    await h.service.handleNavigation({tabId: 1, url: blockedUrl});
    assert.equal(h.scans.length, scans);
    await h.service.handleNavigation({tabId: 1, url: blockedUrl});
    assert.equal(h.scans.length, scans + 1);

    await h.service.allowWebsite(2, otherBlockedUrl);
    assert.deepEqual(h.logged.at(-1), {
        type: 'override', action: 'allowWebsite', url: otherBlockedUrl, providerId: null, verdict: null,
    });
});

test('allowing a website re-checks policy and the managed blocklist after saving', async () => {
    const policyChange = blockingHarness();
    let checks = 0;
    policyChange.fakes.policy.getActionRestrictions = async () => (checks++ === 0 ? {} : {lockUserAllowlist: true});
    assert.deepEqual(plain(await policyChange.service.allowWebsite(1, blockedUrl)), {ok: false, navigated: false});
    assert.deepEqual(policyChange.navigated, []);
    assert.deepEqual(policyChange.logs.warn, ['OspreyBlockingService refused ALLOW_WEBSITE after a managed policy change']);

    const listChange = blockingHarness();
    let decisions = 0;
    listChange.fakes.cache.getManagedListDecision = async () => ({allowed: false, blocked: decisions++ > 0});
    assert.deepEqual(plain(await listChange.service.allowWebsite(1, blockedUrl)), {ok: false, navigated: false});
    assert.deepEqual(listChange.navigated, []);
    assert.deepEqual(listChange.logs.warn, ['OspreyBlockingService refused ALLOW_WEBSITE after the managed blocklist changed']);
});

test('allowing a website handles failed navigation, tab 0 and expired suppressions', async () => {
    const h = blockingHarness();
    h.failUrls.add(blockedUrl);
    assert.deepEqual(plain(await h.service.allowWebsite(1, blockedUrl)), {ok: true, navigated: false});
    assert.deepEqual(h.navigated, [[1, 'about:newtab']]);
    h.failUrls.clear();

    // Tab 0 is not remembered, so its next navigation is scanned.
    await h.service.allowWebsite(0, otherBlockedUrl);
    const before = h.scans.length;
    await h.service.handleNavigation({tabId: 0, url: otherBlockedUrl});
    assert.equal(h.scans.length, before + 1);

    await h.service.allowWebsite(7, otherBlockedUrl);
    h.clock.now += 3000;
    await h.service.handleNavigation({tabId: 7, url: otherBlockedUrl});
    assert.equal(h.scans.length, before + 2);
});

test('suppressed navigations are pruned past 50 entries while recent ones are kept', async () => {
    const h = blockingHarness();

    for (let tabId = 100; tabId < 150; tabId++) {
        await h.service.allowWebsite(tabId, blockedUrl);
    }
    h.clock.now += 3000;
    await h.service.allowWebsite(150, blockedUrl);
    await h.service.allowWebsite(151, blockedUrl);

    await h.service.handleNavigation({tabId: 150, url: blockedUrl});
    assert.equal(h.scans.length, 0);
    await h.service.handleNavigation({tabId: 100, url: blockedUrl});
    assert.equal(h.scans.length, 1);
});

test('continuing fails closed for unusable URLs, missing origins and unknown providers', async () => {
    const h = blockingHarness();
    assert.deepEqual(plain(await h.service.continueToWebsite(1, 'not a url', 'a')), {ok: false});
    assert.deepEqual(plain(await h.service.continueToWebsite(1, blockedUrl, '')), {ok: false});
    assert.deepEqual(h.navigated, [[1, 'about:newtab'], [1, 'about:newtab']]);

    // A verdict from a provider that is no longer configured.
    await h.block(2, blockedUrl, 'removed-provider');
    assert.deepEqual(plain(h.aggregation.getBlockedContext(2).origins), ['removed-provider']);
    assert.deepEqual(plain(await h.service.continueToWebsite(2, blockedUrl, 'removed-provider')), {ok: false});
    assert.deepEqual(h.navigated.at(-1), [2, 'about:newtab']);
    assert.equal(h.cacheCalls.length, 0);
});

test('continuing past a provider block remembers the exclusion under its lookup key', async () => {
    const h = blockingHarness();
    await h.block(1, blockedUrl, 'b');
    assert.deepEqual(plain(await h.service.continueToWebsite(1, blockedUrl, 'b')), {ok: true, navigated: true, context: null});
    assert.deepEqual(h.cacheCalls, [
        ['markAllowed', 'b', 'bad.example', 60, true],
        ['clearBlockedForProviderLookup', 'b', 'bad.example'],
    ]);
    assert.deepEqual(h.logged.at(-1), {
        type: 'override', action: 'continueToWebsite', url: blockedUrl, providerId: 'b', verdict: 'malicious',
    });
    assert.deepEqual(h.navigated.at(-1), [1, blockedUrl]);
});

test('continuing past one of two providers keeps the tab on the warning page', async () => {
    const h = blockingHarness();
    const scan = await h.block(1, blockedUrl, 'a');
    await scan.onResult({isBlocking: true, origin: 'b', result: 'malicious'});

    const result = plain(await h.service.continueToWebsite(1, blockedUrl, 'a'));
    assert.equal(result.ok, true);
    assert.equal(result.navigated, false);
    assert.deepEqual(result.context.origins, ['b']);
    assert.equal(result.context.primaryOrigin, 'b');
    assert.deepEqual(h.badge.at(-1), ['sync', 1, 1]);
    assert.deepEqual(h.navigated, [[1, warningUrlFor(blockedUrl)]]);
    assert.equal(h.aggregation.isRedirected(1), true);
});

test('continuing is refused when policy hides Continue while the exclusion is saved', async () => {
    const h = blockingHarness();
    await h.block(1, blockedUrl);
    let checks = 0;
    h.fakes.policy.getActionRestrictions = async () => ({hideWarningProceedButton: checks++ > 0});
    assert.deepEqual(plain(await h.service.continueToWebsite(1, blockedUrl, 'a')), {ok: false, navigated: false});
    assert.deepEqual(plain(h.aggregation.getBlockedContext(1).origins), ['a']);
    assert.equal(h.navigated.length, 1);
});

test('continuing fails closed when the provider lookup key cannot be derived', async () => {
    const h = blockingHarness({wrapUrlService: real => ({...real, lookupValueForTarget: () => ''})});
    await h.block(1, blockedUrl);
    assert.deepEqual(plain(await h.service.continueToWebsite(1, blockedUrl, 'a')), {ok: false});
    assert.deepEqual(h.navigated.at(-1), [1, 'about:newtab']);
    assert.equal(h.cacheCalls.length, 0);
});

test('contexts without a URL or a verdict are reported as empty values', async () => {
    const h = blockingHarness({
        wrapAggregation: real => ({
            ...real,
            getBlockedContext: tabId => {
                if (tabId === 8) {
                    return {origins: ['a'], primaryOrigin: 'a', primaryResult: 'malicious', remaining: 1, total: 1};
                }

                if (tabId === 9) {
                    return {url: blockedUrl, origins: ['a'], primaryOrigin: 'a', remaining: 1, total: 1};
                }
                return real.getBlockedContext(tabId);
            },
        }),
    });
    const port = makePort(8);
    h.service.connectWarningPort(port);
    await settle();
    assert.equal(port.posted[0].known, true);
    assert.equal(port.posted[0].blockedUrl, '');

    await h.service.continueToWebsite(9, blockedUrl, 'a');
    assert.deepEqual(h.logged.at(-1), {
        type: 'override', action: 'continueToWebsite', url: blockedUrl, providerId: 'a', verdict: null,
    });
});

test('report links open only for web and mail URLs, and failures are reported', async () => {
    const h = blockingHarness();
    assert.deepEqual(plain(await h.service.reportWebsite('https://report.example/?u=1')), {ok: true});
    assert.deepEqual(plain(await h.service.reportWebsite('mailto:report@example.com')), {ok: true});
    assert.deepEqual(plain(await h.service.reportWebsite('javascript:alert(1)')), {ok: true});
    assert.deepEqual(h.created, ['https://report.example/?u=1', 'mailto:report@example.com']);
    assert.deepEqual(plain(await h.service.reportWebsite('not a url')), {ok: false});

    h.fakes.browser.tabsCreate = async () => {
        throw new Error('no window');
    };
    assert.deepEqual(plain(await h.service.reportWebsite('https://report.example/')), {ok: false});
});

// ---------------------------------------------------------------------------------------------
// background.js
// ---------------------------------------------------------------------------------------------

const uninstallSurveyUrl = 'https://osprey.ac/uninstall';
const sessionMarker = 'osprey_session_started';
const appliedMigrations = 'osprey_applied_emergency_migrations';

const backgroundHarness = (options = {}) => {
    const {
        services = {}, browser = {}, importScripts = null, session = {}, existingAlarms = {},
        providerState = {providers: {'phishunt-io': {bypassBlockingThreshold: true}}},
    } = options;
    const listeners = {};
    const event = name => ({addListener: listener => (listeners[name] ??= []).push(listener)});
    const calls = [];
    const record = name => (...args) => {
        calls.push([name, ...args.map(plain)]);
    };
    const resolving = (name, value) => async (...args) => {
        calls.push([name, ...args.map(plain)]);
        return typeof value === 'function' ? value(...args) : value;
    };
    const {logs, console} = createConsole();
    const sessionStore = {...session};
    const popups = [];
    const api = 'api' in options ? options.api : {
        action: {
            setPopup: async details => {
                popups.push(plain(details));
            },
            openPopup: resolving('openPopup'),
            onClicked: event('actionClicked'),
        },
        runtime: {
            id: 'osprey',
            onMessage: event('message'),
            onInstalled: event('installed'),
            onConnect: event('connect'),
            setUninstallURL: resolving('setUninstallURL'),
        },
        tabs: {onRemoved: event('removed')},
        storage: {onChanged: event('storageChanged')},
        alarms: {
            onAlarm: event('alarm'),
            get: async name => existingAlarms[name],
            create: (name, info) => {
                existingAlarms[name] = {periodInMinutes: info.periodInMinutes};
                calls.push(['createAlarm', name, info.periodInMinutes]);
            },
            clear: async name => {
                calls.push(['clearAlarm', name]);
                return delete existingAlarms[name];
            },
        },
    };
    const defaults = {
        badge: {clearTab: record('badge.clearTab')},
        blocking: {
            sendToSafety: resolving('sendToSafety'),
            continueToWebsite: resolving('continueToWebsite', {ok: true, navigated: true}),
            allowWebsite: resolving('allowWebsite', {ok: true, navigated: true}),
            reportWebsite: resolving('reportWebsite', {ok: true}),
            connectWarningPort: record('connectWarningPort'),
            clearTab: record('blocking.clearTab'),
        },
        cache: {
            getManagedListDecision: resolving('getManagedListDecision', {allowed: true, blocked: false}),
            clearAll: resolving('clearAll'),
            listExclusions: resolving('listExclusions', {global: ['*.example.com']}),
            addGlobalHost: resolving('addGlobalHost', {ok: true}),
            removeGlobalPattern: resolving('removeGlobalPattern', {ok: true}),
            removeProviderAllowed: resolving('removeProviderAllowed', {ok: true}),
            clearProcessingByTab: record('cache.clearProcessingByTab'),
        },
        eventLog: {
            reportFlushAlarmName: 'flush',
            heartbeatAlarmName: 'heartbeat',
            reportFlushIntervalMinutes: 15,
            heartbeatIntervalMinutes: 60,
            flushToReporting: resolving('flush'),
            sendHeartbeat: resolving('heartbeat'),
        },
        navigation: {register: record('navigation.register')},
        policy: {
            remoteConfigAlarmName: 'remote',
            remoteConfigRefreshMinutes: 30,
            remoteConfigStorageKey: 'remoteConfig',
            getReportingConfig: async () => ({endpoint: 'https://report.example/collect', authToken: ''}),
            initRemoteConfig: resolving('initRemoteConfig'),
            refreshRemoteConfig: resolving('refreshRemoteConfig'),
            isUninstallSurveyDisabled: resolving('isUninstallSurveyDisabled', false),
            isWelcomePageDisabled: resolving('isWelcomePageDisabled', false),
            applyToState: async state => ({effectiveState: state}),
        },
        catalog: {getDefinition: origin => origin === 'known-provider' ? {report: {kind: 'form'}} : undefined},
        engine: {abortTab: record('engine.abortTab')},
        stateStore: {
            getState: resolving('getState', () => providerState),
            applyEmergencySetting: resolving('applyEmergencySetting'),
        },
        reportLinks: {
            build: (report, {blockedUrl: url}) => `https://report.example/${report.kind}?u=${encodeURIComponent(url)}`,
        },
        aggregation: {releaseTab: record('aggregation.releaseTab')},
    };
    const merged = Object.fromEntries(Object.entries(defaults).map(([key, value]) =>
        [key, services[key] === null ? undefined : {...value, ...services[key]}]));
    const browserAPI = {
        api,
        safeRuntimeURL,
        storageGet: async (area, key) => ({[key]: sessionStore[key]}),
        storageSet: async (area, value) => {
            calls.push(['storageSet', area, plain(value)]);
            Object.assign(sessionStore, value);
        },
        tabsCreate: resolving('tabsCreate'),
        ...browser,
    };
    const sandbox = {
        URL,
        console,
        OspreyBrowserAPI: browserAPI,
        OspreyBadgeService: merged.badge,
        OspreyBlockingService: merged.blocking,
        OspreyCacheService: merged.cache,
        OspreyEventLogService: merged.eventLog,
        OspreyNavigationService: merged.navigation,
        OspreyPolicyService: merged.policy,
        OspreyProviderCatalog: merged.catalog,
        OspreyProviderEngine: merged.engine,
        OspreyProviderStateStore: merged.stateStore,
        OspreyReportLinkBuilder: merged.reportLinks,
        OspreyResultAggregationService: merged.aggregation,
    };

    if (importScripts) {
        sandbox.importScripts = importScripts;
    }

    const context = vm.createContext(sandbox);
    load(context, 'platform/message-bus.js');
    load(context, 'platform/url-service.js');
    return {
        context, listeners, calls, logs, popups, services: merged, api,
        start: () => load(context, 'background.js'),
        fire: (name, ...args) => (listeners[name] ?? []).map(listener => listener(...args)),
        named: name => calls.filter(call => call[0] === name),
    };
};

const started = async options => {
    const h = backgroundHarness(options);
    h.start();
    await settle();
    return h;
};

const rejecting = message => async () => {
    throw new Error(message);
};

test('background bootstrap retries failed script imports and then starts', async () => {
    const attempts = [];
    const h = backgroundHarness({
        importScripts: (...scripts) => {
            attempts.push(scripts);

            if (attempts.length < 2) {
                throw new Error('network error');
            }
        },
    });
    h.start();
    await settle();
    assert.equal(attempts.length, 2);
    assert.equal(attempts[0].length, 25);
    assert.equal(attempts[0][0], 'shared/browser-api.js');
    assert.equal(attempts[0].at(-1), 'background/navigation-service.js');
    assert.deepEqual(h.logs.warn, ['Script injection attempt 1 failed; retrying']);
    assert.deepEqual(h.logs.debug, []);
    assert.equal(h.named('navigation.register').length, 1);
});

test('background bootstrap stops after three failed script imports', () => {
    let attempts = 0;
    const h = backgroundHarness({
        importScripts: () => {
            attempts++;
            throw new Error('network error');
        },
    });
    assert.throws(() => h.start(), /network error/);
    assert.equal(attempts, 3);
    assert.equal(h.logs.warn.length, 2);
    assert.deepEqual(h.logs.error, ['Script injection failed; stopping runtime to prevent corrupted state']);
    assert.equal(h.named('navigation.register').length, 0);
});

test('a fresh browser session schedules alarms, refreshes config and reports right away', async () => {
    const h = await started();
    assert.deepEqual(h.logs.debug, ['Environment lacks importScripts; relying on HTML document script loading']);
    assert.deepEqual(Object.keys(h.listeners).sort(),
        ['actionClicked', 'alarm', 'connect', 'installed', 'message', 'removed', 'storageChanged']);
    assert.equal(h.listeners.alarm.length, 2);
    assert.equal(h.named('navigation.register').length, 1);
    assert.deepEqual(h.named('storageSet'), [
        ['storageSet', 'session', {[sessionMarker]: true}],
        ['storageSet', 'local', {[appliedMigrations]: ['phishunt-io/bypassBlockingThreshold/false']}],
    ]);
    assert.deepEqual(h.named('applyEmergencySetting'), [['applyEmergencySetting', 'phishunt-io', 'bypassBlockingThreshold', false]]);
    assert.deepEqual(h.named('createAlarm'), [['createAlarm', 'remote', 30], ['createAlarm', 'flush', 15], ['createAlarm', 'heartbeat', 60]]);
    assert.equal(h.named('initRemoteConfig').length, 1);
    assert.equal(h.named('refreshRemoteConfig').length, 1);
    assert.deepEqual(h.named('setUninstallURL'), [['setUninstallURL', uninstallSurveyUrl], ['setUninstallURL', uninstallSurveyUrl]]);
    assert.equal(h.named('flush').length, 1);
    assert.equal(h.named('heartbeat').length, 1);
    assert.deepEqual(h.logs.error, []);
});

test('a worker restart in the same session keeps matching alarms and skips immediate reports', async () => {
    const h = await started({
        session: {[sessionMarker]: true},
        existingAlarms: {remote: {periodInMinutes: 30}, flush: {periodInMinutes: 15}, heartbeat: {periodInMinutes: 60}},
        providerState: {providers: {'phishunt-io': {bypassBlockingThreshold: false}}},
        services: {policy: {isUninstallSurveyDisabled: async () => true}},
    });
    // A setting that already has the migration's value needs no change, and the migration is recorded as done.
    assert.deepEqual(h.named('storageSet'), [
        ['storageSet', 'local', {[appliedMigrations]: ['phishunt-io/bypassBlockingThreshold/false']}],
    ]);
    assert.deepEqual(h.named('createAlarm'), []);
    assert.deepEqual(h.named('applyEmergencySetting'), []);
    assert.equal(h.named('initRemoteConfig').length, 1);
    assert.equal(h.named('refreshRemoteConfig').length, 0);
    assert.equal(h.named('flush').length, 0);
    assert.equal(h.named('heartbeat').length, 0);
    assert.deepEqual(h.named('setUninstallURL'), [['setUninstallURL', '']]);
});

test('an emergency settings migration runs once, so the user can turn the setting back on', async () => {
    const first = await started();
    assert.deepEqual(first.named('applyEmergencySetting'), [['applyEmergencySetting', 'phishunt-io', 'bypassBlockingThreshold', false]]);

    // The user turns the setting back on, and the worker restarts with what the first start stored.
    const stored = Object.assign({}, ...first.named('storageSet').map(call => call[2]));
    const restarted = await started({session: stored, providerState: {providers: {'phishunt-io': {bypassBlockingThreshold: true}}}});
    assert.deepEqual(restarted.named('applyEmergencySetting'), []);
});

test('alarms whose period changed are recreated and run right away', async () => {
    const h = await started({
        session: {[sessionMarker]: true},
        existingAlarms: {remote: {periodInMinutes: 5}, flush: {periodInMinutes: 15}, heartbeat: {periodInMinutes: 5}},
    });
    assert.deepEqual(h.named('createAlarm'), [['createAlarm', 'remote', 30], ['createAlarm', 'heartbeat', 60]]);
    assert.equal(h.named('refreshRemoteConfig').length, 1);
    assert.equal(h.named('heartbeat').length, 1);
    assert.equal(h.named('flush').length, 0);

    // Without alarms.get every alarm is created.
    const listeners = {};
    const created = [];
    const noGet = await started({
        session: {[sessionMarker]: true},
        api: {
            runtime: {id: 'osprey'},
            alarms: {
                onAlarm: {addListener: listener => (listeners.alarm ??= []).push(listener)},
                create: name => created.push(name),
            },
        },
    });
    assert.deepEqual(created, ['remote', 'flush', 'heartbeat']);
    assert.equal(noGet.named('refreshRemoteConfig').length, 1);
    assert.equal(noGet.named('flush').length, 1);
    assert.equal(listeners.alarm.length, 2);
});

test('startup failures are logged and do not stop the remaining steps', async () => {
    const h = backgroundHarness({
        browser: {storageGet: rejecting('session storage unavailable')},
        existingAlarms: {},
        services: {
            stateStore: {getState: rejecting('state unavailable')},
            policy: {
                initRemoteConfig: rejecting('corrupt config'),
                refreshRemoteConfig: rejecting('offline'),
                isUninstallSurveyDisabled: rejecting('policy unavailable'),
            },
            eventLog: {flushToReporting: rejecting('offline'), sendHeartbeat: rejecting('offline')},
        },
    });
    h.api.alarms.create = () => {
        throw new Error('too many alarms');
    };
    const attempted = [];
    h.api.runtime.setUninstallURL = async url => {
        attempted.push(url);
        throw new Error('unsupported');
    };
    h.start();
    await settle();
    assert.deepEqual(h.logs.warn, ['Failed to read the session marker; treating as a fresh session']);
    assert.deepEqual([...h.logs.error].sort(), [
        'Event reporting flush failed',
        'Failed to apply emergency settings migrations',
        'Failed to load persisted remote config',
        'Failed to resolve the uninstall survey policy',
        'Failed to resolve whether the popup is hidden',
        'Failed to schedule the flush alarm',
        'Failed to schedule the heartbeat alarm',
        'Failed to schedule the remote alarm',
        'Failed to set uninstall URL, browser API may not be available',
        'Reporting heartbeat failed',
        'Startup remote config refresh failed',
    ]);
    assert.deepEqual(attempted, [uninstallSurveyUrl]);
});

test('missing optional services and browser APIs are skipped', async () => {
    const h = await started({
        api: {runtime: {id: 'osprey'}},
        providerState: {providers: {}},
        services: {policy: {initRemoteConfig: undefined}, eventLog: null},
    });
    assert.deepEqual(h.logs.warn, ['Skipping emergency settings migration for phishunt-io/bypassBlockingThreshold']);
    assert.deepEqual(h.named('applyEmergencySetting'), []);
    assert.deepEqual(h.named('refreshRemoteConfig'), []);
    assert.deepEqual(h.named('isUninstallSurveyDisabled'), []);
    assert.deepEqual(h.listeners, {});
    assert.equal(h.named('navigation.register').length, 1);

    // Alarms that cannot be created still allow the fresh-session refresh and reports.
    const listeners = {};
    const noCreate = await started({
        api: {runtime: {id: 'osprey'}, alarms: {onAlarm: {addListener: listener => (listeners.alarm ??= []).push(listener)}}},
        services: {eventLog: {flushToReporting: undefined}},
    });
    assert.equal(noCreate.named('refreshRemoteConfig').length, 1);
    assert.equal(noCreate.named('heartbeat').length, 0);
    assert.equal(listeners.alarm.length, 1);
});

test('reporting set-up and init failures are logged', async () => {
    const reporting = await started({services: {eventLog: {sendHeartbeat: undefined}}});
    assert.deepEqual(reporting.logs.error, ['Failed to set up reporting']);

    const init = await started({services: {navigation: {register: () => {
        throw new Error('webNavigation unavailable');
    }}}});
    assert.deepEqual(init.logs.error, ['Background init failed']);

    const noApi = await started({api: null});
    assert.deepEqual(noApi.logs.error, ['Browser API not available during background init']);
    assert.equal(noApi.named('navigation.register').length, 0);
});

test('alarms refresh the remote config, flush events and send heartbeats by name', async () => {
    const h = await started();
    h.calls.length = 0;

    h.fire('alarm', {name: 'remote'});
    await settle();
    assert.deepEqual(h.calls.map(call => call[0]), ['refreshRemoteConfig', 'isUninstallSurveyDisabled', 'setUninstallURL']);

    h.calls.length = 0;
    h.fire('alarm', {name: 'flush'});
    h.fire('alarm', {name: 'heartbeat'});
    h.fire('alarm', {name: 'other'});
    h.fire('alarm', undefined);
    await settle();
    assert.deepEqual(h.calls.map(call => call[0]), ['flush', 'heartbeat']);

    h.services.policy.refreshRemoteConfig = rejecting('offline');
    h.fire('alarm', {name: 'remote'});
    await settle();
    assert.deepEqual(h.logs.error, ['Scheduled remote config refresh failed']);
});

test('reporting alarms exist only while a reporting endpoint is configured', async () => {
    // A fresh install without an endpoint schedules only the remote config refresh.
    const install = await started({services: {policy: {getReportingConfig: async () => ({endpoint: ''})}}});
    assert.deepEqual(install.named('createAlarm'), [['createAlarm', 'remote', 30]]);
    assert.equal(install.named('flush').length, 0);
    assert.equal(install.named('heartbeat').length, 0);

    const reporting = {endpoint: ''};
    const h = await started({
        existingAlarms: {flush: {periodInMinutes: 15}, heartbeat: {periodInMinutes: 60}},
        services: {policy: {getReportingConfig: async () => ({...reporting})}},
    });

    // Without an endpoint nothing would be reported, so no reporting alarm wakes the worker,
    // alarms left from an earlier configuration are cleared, and nothing is sent at startup.
    assert.deepEqual(h.named('createAlarm'), [['createAlarm', 'remote', 30]]);
    assert.deepEqual(h.named('clearAlarm'), [['clearAlarm', 'flush'], ['clearAlarm', 'heartbeat']]);
    assert.equal(h.named('flush').length, 0);
    assert.equal(h.named('heartbeat').length, 0);

    // A managed policy change that sets an endpoint schedules both alarms and reports at once.
    h.calls.length = 0;
    reporting.endpoint = 'https://report.example/collect';
    h.fire('storageChanged', {ReportingEndpoint: {newValue: reporting.endpoint}}, 'managed');
    await settle();
    assert.deepEqual(h.named('createAlarm'), [['createAlarm', 'flush', 15], ['createAlarm', 'heartbeat', 60]]);
    assert.equal(h.named('flush').length, 1);
    assert.equal(h.named('heartbeat').length, 1);

    // Unrelated storage changes are ignored.
    h.calls.length = 0;
    reporting.endpoint = '';
    h.fire('storageChanged', {osprey_state: {newValue: {}}}, 'local');
    h.fire('storageChanged', undefined, 'local');
    h.fire('storageChanged', {remoteConfig: {newValue: {}}}, 'sync');
    await settle();
    assert.deepEqual(h.calls, []);

    // A remote config change that removes the endpoint clears both alarms.
    h.fire('storageChanged', {remoteConfig: {newValue: {}}}, 'local');
    await settle();
    assert.deepEqual(h.named('clearAlarm'), [['clearAlarm', 'flush'], ['clearAlarm', 'heartbeat']]);
    assert.deepEqual(h.named('createAlarm'), []);
});

test('the remote config alarm exists only while a config URL is configured', async () => {
    const source = {configured: false};
    const remoteAlarms = (h, name) => h.named(name).filter(call => call[1] === 'remote');
    const install = await started({services: {policy: {hasRemoteConfigSource: async () => false}}});
    assert.deepEqual(remoteAlarms(install, 'createAlarm'), []);

    const h = await started({
        existingAlarms: {remote: {periodInMinutes: 30}},
        services: {policy: {hasRemoteConfigSource: async () => source.configured}},
    });

    // Without a config URL the hourly refresh has nothing to fetch, so no alarm wakes the worker
    // and one left from an earlier policy is cleared. A fresh session still refreshes once, which
    // drops any stored remote config.
    assert.deepEqual(remoteAlarms(h, 'createAlarm'), []);
    assert.deepEqual(remoteAlarms(h, 'clearAlarm'), [['clearAlarm', 'remote']]);
    assert.equal(h.named('refreshRemoteConfig').length, 1);

    // A managed change that adds a config URL schedules the alarm. Policy-service refreshes on that
    // change by itself, so no second refresh is started here.
    h.calls.length = 0;
    source.configured = true;
    h.fire('storageChanged', {ManagedConfigUrl: {newValue: 'https://config.example/policy'}}, 'managed');
    await settle();
    assert.deepEqual(remoteAlarms(h, 'createAlarm'), [['createAlarm', 'remote', 30]]);
    assert.equal(h.named('refreshRemoteConfig').length, 0);

    // Only a managed change re-checks it; removing the URL clears the alarm again.
    h.calls.length = 0;
    source.configured = false;
    h.fire('storageChanged', {remoteConfig: {newValue: {}}}, 'local');
    await settle();
    assert.deepEqual(remoteAlarms(h, 'clearAlarm'), []);
    h.fire('storageChanged', {}, 'managed');
    await settle();
    assert.deepEqual(remoteAlarms(h, 'clearAlarm'), [['clearAlarm', 'remote']]);

    // A failed check keeps the alarm, so a configured install is never left without its refresh.
    h.calls.length = 0;
    h.services.policy.hasRemoteConfigSource = rejecting('policy unavailable');
    h.fire('storageChanged', {}, 'managed');
    await settle();
    assert.deepEqual(remoteAlarms(h, 'createAlarm'), [['createAlarm', 'remote', 30]]);
    assert.deepEqual(h.logs.error, ['Failed to check for a remote config source']);
});

test('policy-driven reporting alarm updates run in order and log their failures', async () => {
    const pending = [];
    const h = await started({
        session: {[sessionMarker]: true},
        existingAlarms: {remote: {periodInMinutes: 30}},
        services: {policy: {getReportingConfig: async () => ({endpoint: ''})}},
    });
    h.services.policy.getReportingConfig = () => new Promise(resolve => pending.push(resolve));
    h.calls.length = 0;

    // The endpoint is set and then removed: the second update reads the policy only after the
    // first has finished, so an older read cannot re-create alarms a newer one cleared.
    h.fire('storageChanged', {}, 'managed');
    h.fire('storageChanged', {}, 'managed');
    await settle();
    assert.equal(pending.length, 1);
    pending[0]({endpoint: 'https://report.example/collect'});
    await settle();
    assert.equal(pending.length, 2);
    pending[1]({endpoint: ''});
    await settle();
    assert.deepEqual(h.calls.filter(call => /Alarm$/.test(call[0])), [
        ['createAlarm', 'flush', 15], ['createAlarm', 'heartbeat', 60], ['clearAlarm', 'flush'], ['clearAlarm', 'heartbeat'],
    ]);

    // A failed policy read is logged, and the next change still runs.
    h.services.policy.getReportingConfig = rejecting('policy unavailable');
    h.fire('storageChanged', {}, 'managed');
    await settle();
    assert.deepEqual(h.logs.error, ['Failed to update reporting alarms']);
    h.services.policy.getReportingConfig = async () => ({endpoint: ''});
    h.calls.length = 0;
    h.fire('storageChanged', {}, 'managed');
    await settle();
    assert.deepEqual(h.named('clearAlarm'), [['clearAlarm', 'flush'], ['clearAlarm', 'heartbeat']]);

    // A clear that fails is logged without stopping the other.
    h.api.alarms.clear = async name => {
        throw new Error(`cannot clear ${name}`);
    };
    h.fire('storageChanged', {}, 'managed');
    await settle();
    assert.deepEqual(h.logs.error.slice(1), ['Failed to clear the flush alarm', 'Failed to clear the heartbeat alarm']);
});

test('warning ports and closed tabs reach their services', async () => {
    const h = await started();
    h.calls.length = 0;
    h.fire('connect', {name: 'blockedCounterPort'});
    h.fire('connect', {name: 'other'});
    h.fire('connect', undefined);
    assert.deepEqual(h.calls, [['connectWarningPort', {name: 'blockedCounterPort'}]]);

    h.calls.length = 0;
    h.fire('removed', 7);
    assert.deepEqual(h.calls, [
        ['aggregation.releaseTab', 7], ['engine.abortTab', 7], ['cache.clearProcessingByTab', 7],
        ['badge.clearTab', 7], ['blocking.clearTab', 7],
    ]);
});

test('installing opens the welcome page unless policy disables it', async () => {
    const welcome = {url: safeRuntimeURL('pages/welcome/welcome-page.html'), active: true};
    const h = await started();
    h.fire('installed', {reason: 'update'});
    h.fire('installed', undefined);
    await settle();
    assert.deepEqual(h.named('tabsCreate'), []);

    h.fire('installed', {reason: 'install'});
    await settle();
    assert.deepEqual(h.named('tabsCreate'), [['tabsCreate', welcome]]);

    h.services.policy.isWelcomePageDisabled = async () => true;
    h.fire('installed', {reason: 'install'});
    await settle();
    assert.equal(h.named('tabsCreate').length, 1);

    h.services.policy.isWelcomePageDisabled = rejecting('policy unavailable');
    h.fire('installed', {reason: 'install'});
    await settle();
    assert.equal(h.named('tabsCreate').length, 2);
    assert.deepEqual(h.logs.error, ['Failed to resolve the welcome page policy']);

    h.services.policy.isWelcomePageDisabled = async () => false;
    h.context.OspreyBrowserAPI.tabsCreate = rejecting('no window');
    h.fire('installed', {reason: 'install'});
    await settle();
    assert.deepEqual(h.logs.error.at(-1), 'Failed to open the welcome page');
});

const tabSender = {id: 'osprey', tab: {id: 4}};

const send = async (h, message, sender = tabSender) => {
    const responses = [];
    const returned = h.listeners.message[0](message, sender, response => responses.push(plain(response)));
    await settle(3);
    return {returned, responses};
};

test('messages from other senders or of unknown types are rejected', async () => {
    const h = await started();
    assert.deepEqual(await send(h, null), {returned: false, responses: []});
    assert.deepEqual(await send(h, {messageType: 'continueToSafety'}, {id: 'other-extension', tab: {id: 4}}),
        {returned: false, responses: []});
    assert.deepEqual(await send(h, {messageType: 'continueToSafety'}, null), {returned: false, responses: []});
    assert.deepEqual(await send(h, {messageType: 'unknown'}), {returned: false, responses: []});
    assert.equal(h.named('sendToSafety').length, 0);
    assert.equal(h.logs.warn.length, 4);
});

test('continue-to-safety needs a sender tab and reports failures', async () => {
    const h = await started();
    const message = {messageType: 'continueToSafety'};
    assert.deepEqual(await send(h, message, {id: 'osprey'}), {returned: false, responses: [{ok: false}]});
    assert.deepEqual(await send(h, message, {id: 'osprey', tab: {id: 'x'}}), {returned: false, responses: [{ok: false}]});
    assert.deepEqual(await send(h, message), {returned: true, responses: [{ok: true}]});
    assert.deepEqual(h.named('sendToSafety'), [['sendToSafety', 4]]);

    // Callers that don't wait for a response are still handled.
    assert.equal(h.listeners.message[0](message, {id: 'osprey'}, undefined), false);
    assert.equal(h.listeners.message[0](message, tabSender, undefined), true);
    await settle(3);
    assert.equal(h.named('sendToSafety').length, 2);

    h.services.blocking.sendToSafety = rejecting('tab closed');
    assert.deepEqual(await send(h, message), {returned: true, responses: [{ok: false}]});
    assert.equal(h.listeners.message[0](message, tabSender, undefined), true);
    await settle(3);
    assert.deepEqual(h.logs.error, ['Failed CONTINUE_TO_SAFETY for tab 4', 'Failed CONTINUE_TO_SAFETY for tab 4']);
});

test('continue-to-website and allow-website validate their payload and sender', async () => {
    const h = await started();
    const url = 'https://bad.example/';

    for (const messageType of ['continueToWebsite', 'allowWebsite']) {
        assert.deepEqual((await send(h, {messageType})).responses, [{ok: false}], messageType);
        assert.deepEqual((await send(h, {messageType, blockedUrl: url}, {id: 'osprey'})).responses, [{ok: false}], messageType);
    }
    assert.equal(h.named('continueToWebsite').length + h.named('allowWebsite').length, 0);

    assert.deepEqual((await send(h, {messageType: 'continueToWebsite', blockedUrl: url, origin: 'a'})).responses,
        [{ok: true, navigated: true}]);
    assert.deepEqual(h.named('continueToWebsite'), [['continueToWebsite', 4, url, 'a']]);
    assert.deepEqual((await send(h, {messageType: 'allowWebsite', blockedUrl: url})).responses, [{ok: true, navigated: true}]);
    assert.deepEqual(h.named('allowWebsite'), [['allowWebsite', 4, url]]);
});

test('rechecking a blocked URL refreshes the managed config before reading the decision', async () => {
    const h = await started();
    const messageType = 'recheckBlockedUrl';
    assert.deepEqual((await send(h, {messageType, blockedUrl: ''})).responses, [{ok: false}]);
    assert.deepEqual((await send(h, {messageType, blockedUrl: 42})).responses, [{ok: false}]);

    h.calls.length = 0;
    assert.deepEqual((await send(h, {messageType, blockedUrl: 'https://bad.example/'})).responses, [{ok: true, allowed: true}]);
    assert.deepEqual(h.calls.map(call => call[0]), ['refreshRemoteConfig', 'getManagedListDecision']);

    h.services.cache.getManagedListDecision = async () => ({allowed: true, blocked: true});
    assert.deepEqual((await send(h, {messageType, blockedUrl: 'https://bad.example/'})).responses, [{ok: true, allowed: false}]);
});

test('rechecks from several warning tabs share one remote config refresh at most every 50 seconds', async () => {
    const clock = {now: 1_000_000};
    const refreshes = [];
    const h = backgroundHarness({
        services: {
            policy: {
                refreshRemoteConfig: () => new Promise(resolve => {
                    refreshes.push(resolve);
                }),
            },
        },
    });
    h.context.Date = {now: () => clock.now};
    h.start();
    await settle();
    refreshes.splice(0).forEach(resolve => resolve());
    await settle();

    const recheck = () => send(h, {messageType: 'recheckBlockedUrl', blockedUrl: 'https://bad.example/'});

    // Two tabs ask while one refresh is running: both wait for it.
    const first = await recheck();
    const second = await recheck();
    assert.equal(refreshes.length, 1);
    assert.deepEqual(first.responses, []);
    refreshes[0]();
    await settle();
    assert.deepEqual(first.responses, [{ok: true, allowed: true}]);
    assert.deepEqual(second.responses, [{ok: true, allowed: true}]);

    // Within 50 seconds of that refresh, the decision reads the config it loaded.
    clock.now += 49_000;
    assert.deepEqual((await recheck()).responses, [{ok: true, allowed: true}]);
    assert.equal(refreshes.length, 1);

    clock.now += 1_000;
    const later = await recheck();
    assert.equal(refreshes.length, 2);
    refreshes[1]();
    await settle();
    assert.deepEqual(later.responses, [{ok: true, allowed: true}]);
});

test('a failed shared refresh fails the rechecks waiting on it, and the next recheck tries again', async () => {
    const clock = {now: 1_000_000};
    let fail = true;
    let refreshCount = 0;
    const h = backgroundHarness({
        services: {
            policy: {
                refreshRemoteConfig: async () => {
                    refreshCount++;

                    if (fail) {
                        throw new Error('offline');
                    }
                },
            },
        },
    });
    h.context.Date = {now: () => clock.now};
    h.start();
    await settle();
    fail = true;
    refreshCount = 0;

    const recheck = () => send(h, {messageType: 'recheckBlockedUrl', blockedUrl: 'https://bad.example/'});
    assert.deepEqual((await recheck()).responses, [{ok: false}]);
    fail = false;
    assert.deepEqual((await recheck()).responses, [{ok: true, allowed: true}]);
    assert.equal(refreshCount, 2);
});

test('reporting a website opens a given link or builds one from the provider definition', async () => {
    const h = await started();
    const messageType = 'reportWebsite';
    const url = 'https://bad.example/';
    assert.deepEqual((await send(h, {messageType, reportUrl: 'https://report.example/direct'})).responses, [{ok: true}]);
    assert.deepEqual((await send(h, {messageType, origin: 'known-provider', blockedUrl: url})).responses, [{ok: true}]);
    assert.deepEqual(h.named('reportWebsite'), [
        ['reportWebsite', 'https://report.example/direct'],
        ['reportWebsite', `https://report.example/form?u=${encodeURIComponent(url)}`],
    ]);

    assert.deepEqual((await send(h, {messageType, origin: 'unknown-provider', blockedUrl: url})).responses, [{ok: false}]);
    assert.deepEqual(h.logs.warn, ['No provider definition found for origin unknown-provider when building report URL']);
    assert.deepEqual((await send(h, {messageType, origin: 'known-provider'})).responses, [{ok: false}]);
    assert.equal(h.named('reportWebsite').length, 2);
});

test('site status reports how Osprey treats the popup tab\'s address, in the order a scan applies', async () => {
    const h = await started({services: {cache: {getManagedListDecision: async () => ({allowed: false, blocked: false})}}});
    const status = async url => (await send(h, {messageType: 'getSiteStatus', url}, {id: 'osprey'})).responses;
    h.services.cache.matchesGlobalPattern = async url => url.hostname === 'trusted.example';

    assert.deepEqual(await status('https://news.example/a'), [{ok: true, status: 'checked'}]);
    assert.deepEqual(await status('https://trusted.example/'), [{ok: true, status: 'excluded'}]);
    assert.deepEqual(await status('http://192.168.1.1/'), [{ok: true, status: 'internal'}]);
    assert.deepEqual(await status('chrome://settings/'), [{ok: true, status: 'unsupported'}]);
    assert.deepEqual(await status(safeRuntimeURL('pages/warning/warning-page.html?url=x')), [{ok: true, status: 'blocked'}]);
    assert.deepEqual(await status(42), [{ok: false}]);

    // An administrator's lists win, as they do in a scan: a blocked entry before any exclusion,
    // even for a local address, and an allowed one counts as excluded.
    h.services.cache.getManagedListDecision = async url => ({allowed: url.hostname.startsWith('ok'), blocked: url.hostname.startsWith('bad')});
    assert.deepEqual(await status('http://bad.local/'), [{ok: true, status: 'blocked'}]);
    assert.deepEqual(await status('https://ok.example/'), [{ok: true, status: 'admin-allowed'}]);

    h.services.cache.getManagedListDecision = rejecting('lists unavailable');
    assert.deepEqual(await status('https://news.example/'), [{ok: false}]);
    assert.deepEqual(h.logs.error, ['Failed GET_SITE_STATUS']);
});

test('exclusion messages validate their payload and pass it to the cache', async () => {
    const h = await started();
    assert.deepEqual((await send(h, {messageType: 'clearAllowedWebsites'})).responses, [{ok: true}]);
    assert.deepEqual((await send(h, {messageType: 'getExclusions'})).responses, [{ok: true, data: {global: ['*.example.com']}}]);

    assert.deepEqual((await send(h, {messageType: 'addGlobalExclusion'})).responses, [{ok: false}]);
    assert.deepEqual((await send(h, {messageType: 'addGlobalExclusion', host: 'example.com'})).responses, [{ok: true}]);
    assert.deepEqual((await send(h, {messageType: 'removeGlobalExclusion', pattern: 7})).responses, [{ok: false}]);
    assert.deepEqual((await send(h, {messageType: 'removeGlobalExclusion', pattern: '*.example.com'})).responses, [{ok: true}]);
    assert.deepEqual((await send(h, {messageType: 'removeProviderExclusion', providerId: 'a'})).responses, [{ok: false}]);
    assert.deepEqual((await send(h, {messageType: 'removeProviderExclusion', providerId: 'a', lookupKey: 'example.com'})).responses,
        [{ok: true}]);

    assert.deepEqual(h.named('clearAll'), [['clearAll']]);
    assert.deepEqual(h.named('addGlobalHost'), [['addGlobalHost', 'example.com']]);
    assert.deepEqual(h.named('removeGlobalPattern'), [['removeGlobalPattern', '*.example.com']]);
    assert.deepEqual(h.named('removeProviderAllowed'), [['removeProviderAllowed', 'a', 'example.com']]);
});

test('the toolbar button opens no popup while policy hides the provider controls', async () => {
    const popupPage = 'pages/popup/popup-page.html';
    const effective = {hideProviderControls: true};
    const h = await started({
        services: {policy: {applyToState: async () => ({effectiveState: {app: {...effective}}})}},
    });

    // The popup would only close itself after loading its state, so the browser would draw it for a frame.
    assert.deepEqual(h.popups, [{popup: ''}]);

    // A managed policy change that shows the controls again brings the popup back.
    effective.hideProviderControls = false;
    h.fire('storageChanged', {HideProviderControls: {newValue: false}}, 'managed');
    await settle();
    assert.deepEqual(h.popups.at(-1), {popup: popupPage});

    // The signed remote config also carries policies.
    effective.hideProviderControls = true;
    h.fire('storageChanged', {remoteConfig: {newValue: {}}}, 'local');
    await settle();
    assert.deepEqual(h.popups.at(-1), {popup: ''});

    // Other storage changes leave the popup alone.
    h.popups.length = 0;
    h.fire('storageChanged', {osprey_state: {newValue: {}}}, 'local');
    h.fire('storageChanged', undefined, 'local');
    h.fire('storageChanged', {remoteConfig: {newValue: {}}}, 'sync');
    await settle();
    assert.deepEqual(h.popups, []);
});

test('the toolbar popup is still set when its policy cannot be read, and a failed set is logged', async () => {
    const unreadable = await started({services: {policy: {applyToState: rejecting('storage busy')}}});
    assert.deepEqual(unreadable.popups, [{popup: 'pages/popup/popup-page.html'}]);
    assert.deepEqual(unreadable.logs.error, ['Failed to resolve whether the popup is hidden']);

    const unsettable = await started({services: {policy: {applyToState: async () => ({effectiveState: null})}}});
    assert.deepEqual(unsettable.popups, [{popup: 'pages/popup/popup-page.html'}]);
    unsettable.api.action.setPopup = rejecting('no action');
    unsettable.fire('storageChanged', {}, 'managed');
    await settle();
    assert.deepEqual(unsettable.logs.error, ['Failed to update the toolbar popup']);

    // A browser without the action API skips the update.
    const noAction = await started({services: {policy: {applyToState: rejecting('never read')}}});
    delete noAction.api.action;
    noAction.fire('storageChanged', {}, 'managed');
    await settle();
    assert.deepEqual(noAction.logs.error, ['Failed to resolve whether the popup is hidden']);
});

test('the toolbar button opens nothing until policy says whether the popup is hidden', async () => {
    // At browser startup the managed policy read can wait; a manifest popup would open unfilled meanwhile.
    const manifest = JSON.parse(readFileSync(path.join(main, 'manifest.json'), 'utf8'));
    assert.equal(manifest.action.default_popup, undefined);

    const policyRead = deferred();
    const h = backgroundHarness({services: {policy: {applyToState: () => policyRead.promise}}});
    h.start();
    await settle();
    assert.deepEqual(h.popups, []);

    // A click before the read finishes waits for it, then opens the popup only if policy shows it.
    h.fire('actionClicked', {id: 1});
    await settle();
    assert.deepEqual(h.named('openPopup'), []);
    policyRead.resolve({effectiveState: {app: {hideProviderControls: false}}});
    await settle();
    assert.deepEqual(h.popups.at(-1), {popup: 'pages/popup/popup-page.html'});
    assert.equal(h.named('openPopup').length, 1);
});

test('a toolbar click opens nothing while policy hides the provider controls', async () => {
    const h = await started({
        services: {policy: {applyToState: async () => ({effectiveState: {app: {hideProviderControls: true}}})}},
    });
    h.fire('actionClicked', {id: 1});
    await settle();
    assert.deepEqual(h.popups, [{popup: ''}, {popup: ''}]);
    assert.deepEqual(h.named('openPopup'), []);
});

test('the toolbar popup falls back to the popup page when policy cannot be read, and logs a refused open', async () => {
    const h = await started({services: {policy: {applyToState: rejecting('storage busy')}}});
    // The popup page closes itself if policy hides it, so a failed read must not leave the button dead.
    assert.deepEqual(h.popups, [{popup: 'pages/popup/popup-page.html'}]);

    h.api.action.openPopup = rejecting('no user gesture');
    h.fire('actionClicked', {id: 1});
    await settle();
    assert.ok(h.logs.error.includes('Failed to open the toolbar popup'));

    // A browser without openPopup leaves the click to the popup set for the next one.
    delete h.api.action.openPopup;
    h.logs.error.length = 0;
    h.fire('actionClicked', {id: 1});
    await settle();
    assert.deepEqual(h.logs.error, ['Failed to resolve whether the popup is hidden']);
});
