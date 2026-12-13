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
    readFileSync(path.join(main, file), 'utf8'),
    context,
    {filename: file},
);

const createContext = overrides => vm.createContext({
    URL,
    console,
    ...overrides,
});

test('HTTP URLs with underscores and edge hyphens remain eligible for scans', () => {
    const context = createContext({
        OspreyBrowserAPI: {safeRuntimeURL: path => `chrome-extension://test/${path}`},
    });
    load(context, 'platform/url-service.js');

    const urls = [
        'https://login_microsoft.evil.com/login',
        'https://-x.evil.com/',
        'https://x-.evil.com/',
    ];

    for (const url of urls) {
        assert.equal(context.OspreyUrlService.parseHttpUrl(url)?.href, url);
        assert.ok(context.OspreyUrlService.normalizeUrl(url));
    }

    assert.equal(context.OspreyUrlService.parseHttpUrl('https://a..evil.com/'), null);
    assert.equal(context.OspreyUrlService.parseHttpUrl('file:///popup.html'), null);
    assert.equal(context.OspreyUrlService.parseHttpUrl('chrome-extension://test/pages/popup/popup-page.html'), null);
});

test('provider engine evaluates managed protection for nonstandard DNS labels', async () => {
    const checked = [];
    const results = [];
    const context = createContext({
        AbortController,
        OspreyBrowserAPI: {safeRuntimeURL: path => `chrome-extension://test/${path}`},
        OspreyCacheService: {
            getManagedListDecision: async url => {
                checked.push(url.hostname);
                return {blocked: true};
            },
            clearProcessingByTab() {
            },
        },
        OspreyProtectionResult: {
            resultTypes: {MALICIOUS: 'malicious'},
            create: result => result,
        },
    });
    load(context, 'platform/url-service.js');
    load(context, 'providers/provider-engine.js');

    for (const host of ['login_microsoft.evil.com', '-x.evil.com']) {
        await context.OspreyProviderEngine.scanUrl({
            tabId: 1,
            url: `https://${host}/`,
            providers: [{id: 'managed', kind: 'managed_local'}],
            onResult: result => results.push(result.result),
        });
    }
    assert.deepEqual(checked, ['login_microsoft.evil.com', '-x.evil.com']);
    assert.deepEqual(results, ['malicious', 'malicious']);
});

test('managed popup-hiding policy cannot skip external URLs containing the popup path', async () => {
    const scanned = [];
    const context = createContext({
        OspreyBrowserAPI: {safeRuntimeURL: path => `chrome-extension://test/${path}`},
        OspreyBadgeService: {
            clear() {
            }
        },
        OspreyCacheService: {},
        OspreyEventLogService: {},
        OspreyMessageBus: {Messages: {}},
        OspreyProviderEngine: {
            scanUrl: async request => scanned.push(request.url),
            abortScan() {
            },
        },
        OspreyProviderRuntimeFactory: {
            createRuntime: async () => ({
                providers: [{state: {enabled: true}}],
                effectiveState: {app: {hideProviderControls: true, domainIntelMode: 'off'}},
            }),
        },
        OspreyResultAggregationService: {
            ensureHydrated: async () => {
            },
            startNavigation() {
            },
        },
    });
    load(context, 'platform/url-service.js');
    load(context, 'background/blocking-service.js');

    await context.OspreyBlockingService.handleNavigation({
        tabId: 1,
        url: 'https://evil.com/?x=/pages/popup/popup-page.html',
    });
    await context.OspreyBlockingService.handleNavigation({
        tabId: 1,
        url: 'https://evil.com/pages/popup/popup-page.html',
    });
    await context.OspreyBlockingService.handleNavigation({
        tabId: 1,
        url: 'https://login_microsoft.evil.com/',
    });

    assert.deepEqual(scanned, [
        'https://evil.com/?x=/pages/popup/popup-page.html',
        'https://evil.com/pages/popup/popup-page.html',
        'https://login_microsoft.evil.com/',
    ]);
});

// Browser events reach the real navigation, blocking, aggregation and engine services; only the
// provider's HTTP lookups, storage and the badge are fakes. The provider checks full URLs.
const navigationHarness = ({managedBlocklist = []} = {}) => {
    const listeners = new Map();
    const event = name => ({
        addListener: listener => listeners.set(name, listener),
    });
    const lookups = [];
    const navigated = [];
    const quiet = {debug() {}, info() {}, warn() {}, error() {}, log() {}};
    const runtime = {
        providers: [{id: 'urls', displayName: 'URL list', lookupTarget: 'url', responseRules: [], state: {enabled: true}}],
        effectiveState: {app: {domainIntelMode: 'off', notificationProtection: 'off', cacheExpirationSeconds: 60}},
        blockingProviderIdsByResult: {malicious: new Set(['urls'])},
        providersById: new Map([['urls', {}]]),
    };

    // As the runtime factory adds it when ManagedBlocklist has entries: it bypasses the threshold.
    if (managedBlocklist.length > 0) {
        const managed = {id: 'managed-blocklist', kind: 'managed_local', bypassBlockingThreshold: true, state: {enabled: true}};
        runtime.providers.push(managed);
        runtime.providersById.set(managed.id, managed);
        runtime.blockingProviderIdsByResult.malicious.add(managed.id);
    }
    const context = createContext({
        AbortController,
        console: quiet,
        fetch: (url, {signal}) => new Promise((resolve, reject) => {
            const target = new URL(url).searchParams.get('u');
            lookups.push({
                target,
                signal,
                respond: verdict => resolve({ok: true, status: 200, json: async () => ({verdict})}),
            });
            signal.addEventListener('abort', () => reject(signal.reason), {once: true});
        }),
        OspreyBrowserAPI: {
            api: {
                webNavigation: Object.fromEntries(['onBeforeNavigate', 'onCommitted', 'onCompleted',
                    'onHistoryStateUpdated', 'onReferenceFragmentUpdated'].map(name => [name, event(name)])),
                tabs: {onUpdated: event('tabs.onUpdated'), onRemoved: event('tabs.onRemoved')},
            },
            safeRuntimeURL: file => `chrome-extension://test/${file}`,
            storageGet: async () => ({}),
            storageSet: async () => undefined,
            tabsUpdate: async (tabId, {url}) => {
                navigated.push([tabId, url]);
            },
        },
        OspreyBadgeService: {clear() {}, syncWithContext() {}, reapply() {}},
        OspreyCacheService: {
            getManagedListDecision: async url => ({
                allowed: false, blocked: managedBlocklist.includes(new URL(String(url)).hostname),
            }),
            matchesGlobalPattern: async () => false,
            getAllowedEntry: async () => null,
            getBlockedEntry: async () => null,
            markBlocked: async () => undefined,
            markAllowed: async () => undefined,
            markProcessing() {},
            clearProcessing() {},
            clearProcessingByTab() {},
        },
        OspreyEventLogService: {recordDetection() {}, recordLocal() {}, recordOverride() {}},
        OspreyPolicyService: {getActionRestrictions: async () => ({})},
        OspreyProviderRuntimeFactory: {createRuntime: async () => runtime},
        OspreyRequestBuilder: {
            buildRequest: (provider, url) => ({
                url: `https://api.example/${provider.id}?u=${encodeURIComponent(url)}`, options: {}, timeoutMs: 1000,
            }),
        },
        OspreyResponseRuleEngine: {evaluateRules: body => body.verdict},
        OspreyTimedSignal: {create: signal => ({signal, cleanup() {}})},
    });

    for (const file of ['platform/message-bus.js', 'platform/url-service.js', 'platform/protection-result.js',
        'providers/provider-engine.js', 'background/result-aggregation-service.js', 'background/blocking-service.js',
        'background/navigation-service.js']) {
        load(context, file);
    }
    context.OspreyNavigationService.register();

    const settle = async () => {
        for (let i = 0; i < 30; i++) {
            await new Promise(resolve => setImmediate(resolve));
        }
    };
    const fire = async (name, url, tabId = 1) => {
        const listener = listeners.get(name);

        if (name.startsWith('tabs.')) {
            listener(tabId, {url});
        } else {
            listener({tabId, frameId: 0, url});
        }
        await settle();
    };
    // The page's own lookup that is still waiting for an answer.
    const openLookup = target => lookups.find(lookup => lookup.target === target && !lookup.signal.aborted);
    const warnedAbout = url => navigated.some(([, warning]) =>
        warning.startsWith('chrome-extension://test/') && new URL(warning).searchParams.get('url') === url);

    return {fire, settle, lookups, openLookup, navigated, warnedAbout};
};

const listedUrl = 'https://phish.example/login';

test('a listed page is blocked once its check answers, before or after it commits', async () => {
    for (const commitFirst of [false, true]) {
        const h = navigationHarness();
        await h.fire('onBeforeNavigate', listedUrl);

        if (commitFirst) {
            await h.fire('onCommitted', listedUrl);
        }
        h.openLookup(listedUrl).respond('malicious');
        await h.settle();
        assert.ok(h.warnedAbout(listedUrl), `commit first: ${commitFirst}`);
        assert.equal(h.lookups.length, 1);
    }
});

test('a navigation that never commits does not cancel the check of the page still shown', async () => {
    const h = navigationHarness();
    await h.fire('onBeforeNavigate', listedUrl);
    await h.fire('onCommitted', listedUrl);

    // The page starts a navigation that never commits (a 204, window.stop() or a host that never
    // answers), so the listed page stays on screen.
    await h.fire('onBeforeNavigate', 'https://elsewhere.example/');
    await h.fire('onBeforeNavigate', 'http://10.255.255.1/');

    h.openLookup(listedUrl)?.respond('malicious');
    await h.settle();
    assert.ok(h.warnedAbout(listedUrl), 'the listed page is blocked');
});

test('leaving for a listed URL and coming back while the first check runs still blocks it', async () => {
    const h = navigationHarness();
    await h.fire('onBeforeNavigate', listedUrl);
    await h.fire('onBeforeNavigate', 'http://10.255.255.1/');
    await h.fire('onBeforeNavigate', listedUrl);
    await h.fire('onCommitted', listedUrl);

    for (const lookup of h.lookups.filter(entry => entry.target === listedUrl && !entry.signal.aborted)) {
        lookup.respond('malicious');
    }
    await h.settle();
    assert.ok(h.warnedAbout(listedUrl), 'the listed page is blocked');
});

test('a page that changes its own URL with the history API is still blocked for the URL it loaded from', async () => {
    for (const [eventName, changed] of [
        ['onHistoryStateUpdated', 'https://phish.example/home'],
        ['onReferenceFragmentUpdated', `${listedUrl}#done`],
    ]) {
        const h = navigationHarness();
        await h.fire('onBeforeNavigate', listedUrl);
        await h.fire('onCommitted', listedUrl);
        await h.fire(eventName, changed);
        await h.fire('tabs.onUpdated', changed);

        h.openLookup(listedUrl)?.respond('malicious');
        await h.settle();
        assert.ok(h.warnedAbout(listedUrl), `${eventName}: the listed page is blocked`);
    }
});

test('a page the tab has left is not blocked by its late verdict', async () => {
    const h = navigationHarness();
    await h.fire('onBeforeNavigate', listedUrl);
    await h.fire('onCommitted', listedUrl);
    const late = h.openLookup(listedUrl);

    await h.fire('onBeforeNavigate', 'https://safe.example/');
    await h.fire('onCommitted', 'https://safe.example/');
    late.respond('malicious');
    await h.settle();
    assert.equal(h.warnedAbout(listedUrl), false);
    assert.equal(h.navigated.length, 0);
});

test('a page the tab left for a browser page is not blocked by its late verdict', async () => {
    const h = navigationHarness();
    await h.fire('onBeforeNavigate', listedUrl);
    await h.fire('onCommitted', listedUrl);
    const late = h.lookups.find(lookup => lookup.target === listedUrl);

    // The new tab page is never scanned, but it replaces the listed page all the same.
    await h.fire('onBeforeNavigate', 'chrome://newtab/');
    await h.fire('onCommitted', 'chrome://newtab/');
    late.respond('malicious');
    await h.settle();
    assert.equal(h.navigated.length, 0, 'the tab stays on the page the user opened');
});

test('a managed blocklist entry for an internal host blocks it without asking any provider', async () => {
    // A public host on the list is blocked as before; its provider lookup may still start.
    const listed = navigationHarness({managedBlocklist: ['listed.example']});
    await listed.fire('onBeforeNavigate', 'https://listed.example/');
    assert.ok(listed.navigated.some(([, warning]) => new URL(warning).searchParams.get('or') === 'managed-blocklist'));

    for (const url of ['http://10.0.0.5/admin', 'http://printer.local/', 'http://[fd00::1]/']) {
        const host = new URL(url).hostname;
        const h = navigationHarness({managedBlocklist: [host]});
        await h.fire('onBeforeNavigate', url);
        await h.fire('onCommitted', url);
        assert.ok(h.navigated.some(([, warning]) => new URL(warning).searchParams.get('or') === 'managed-blocklist'), url);
        assert.equal(h.lookups.length, 0, `${url}: internal hosts are never sent to providers`);
    }

    // An internal host the blocklist does not name is still neither blocked nor looked up.
    const h = navigationHarness({managedBlocklist: ['10.0.0.5']});
    await h.fire('onBeforeNavigate', 'http://10.0.0.6/');
    assert.deepEqual([h.navigated.length, h.lookups.length], [0, 0]);
});

test('navigation and alarm listeners are ready before startup storage resolves', async () => {
    const listeners = new Map();
    const event = name => ({
        addListener: listener => {
            const registered = listeners.get(name) || [];
            registered.push(listener);
            listeners.set(name, registered);
        },
    });
    let finishMigration;
    const migration = new Promise(resolve => {
        finishMigration = resolve;
    });
    const navigations = [];
    const alarms = [];
    let refreshes = 0;
    let flushes = 0;
    let heartbeats = 0;

    const api = {
        runtime: {
            id: 'test',
            onMessage: event('message'),
            onInstalled: event('installed'),
            onConnect: event('connect'),
            setUninstallURL: async () => {
            },
        },
        tabs: {
            onRemoved: event('removed'),
            onUpdated: event('updated'),
        },
        webNavigation: {
            onBeforeNavigate: event('beforeNavigate'),
        },
        alarms: {
            onAlarm: event('alarm'),
            create: name => alarms.push(name),
        },
    };
    const context = createContext({
        OspreyBrowserAPI: {api, safeRuntimeURL: path => `chrome-extension://test/${path}`},
        OspreyBadgeService: {},
        OspreyBlockingService: {
            handleNavigation: async details => navigations.push(details.url),
        },
        OspreyCacheService: {},
        OspreyEventLogService: {
            reportFlushAlarmName: 'flush',
            heartbeatAlarmName: 'heartbeat',
            reportFlushIntervalMinutes: 5,
            heartbeatIntervalMinutes: 5,
            flushToReporting: async () => {
                flushes++;
            },
            sendHeartbeat: async () => {
                heartbeats++;
            },
        },
        OspreyMessageBus: {Messages: {}, Ports: {}},
        OspreyPolicyService: {
            remoteConfigAlarmName: 'remote',
            remoteConfigRefreshMinutes: 5,
            getReportingConfig: async () => ({endpoint: 'https://report.example/collect'}),
            initRemoteConfig: async () => {
            },
            refreshRemoteConfig: async () => {
                refreshes++;
            },
            isUninstallSurveyDisabled: async () => true,
        },
        OspreyProviderCatalog: {},
        OspreyProviderEngine: {},
        OspreyProviderStateStore: {getState: () => migration},
        OspreyReportLinkBuilder: {},
        OspreyResultAggregationService: {},
    });
    load(context, 'platform/url-service.js');
    load(context, 'background/navigation-service.js');
    load(context, 'background.js');

    assert.equal(listeners.get('beforeNavigate')?.length, 1);
    assert.equal(listeners.get('updated')?.length, 1);
    assert.equal(listeners.get('alarm')?.length, 2);
    listeners.get('beforeNavigate')[0]({tabId: 1, frameId: 0, url: 'https://-x.evil.com/'});
    listeners.get('updated')[0](2, {url: 'https://x-.evil.com/'});
    for (const listener of listeners.get('alarm')) {
        for (const name of ['remote', 'flush', 'heartbeat']) {
            listener({name});
        }
    }
    await Promise.resolve();
    assert.deepEqual(navigations, ['https://-x.evil.com/', 'https://x-.evil.com/']);
    assert.equal(refreshes, 1);
    assert.equal(flushes, 1);
    assert.equal(heartbeats, 1);

    finishMigration({providers: {}});
    await new Promise(resolve => setImmediate(resolve));
    assert.ok(alarms.includes('remote'));
    assert.ok(alarms.includes('flush'));
    assert.ok(alarms.includes('heartbeat'));
});
