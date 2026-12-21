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
    const promise = new Promise(done => {
        resolve = done;
    });
    return {promise, resolve};
};
const tick = () => new Promise(resolve => setImmediate(resolve));

test('clearing during initial snapshot load removes persisted provider shards', async () => {
    const shardKey = 'osprey_cache::p::provider';
    const records = new Map([
        ['osprey_cache', {version: 3, providerIds: ['provider'], globalAllowPatterns: ['*.example.com']}],
        [shardKey, {allowed: {site: {exp: Date.now() + 60000, userAllowed: true}}, blocked: {}}],
    ]);
    const shardRequested = deferred();
    const releaseShard = deferred();
    const db = {
        objectStoreNames: {contains: () => true},
        transaction: () => {
            const tx = {
                objectStore: () => ({
                    get: key => {
                        const request = {result: records.get(key)};
                        const complete = () => {
                            request.onsuccess();
                            tx.oncomplete();
                        };
                        if (key === shardKey) {
                            shardRequested.resolve();
                            releaseShard.promise.then(complete);
                        } else {
                            queueMicrotask(complete);
                        }
                        return request;
                    },
                    put: (value, key) => {
                        records.set(key, value);
                        queueMicrotask(() => tx.oncomplete());
                    },
                    delete: key => {
                        records.delete(key);
                        queueMicrotask(() => tx.oncomplete());
                    },
                })
            };
            return tx;
        },
    };
    const context = vm.createContext({
        console, setTimeout, clearTimeout, setInterval: () => {
        },
        indexedDB: {
            open: () => {
                const request = {};
                queueMicrotask(() => {
                    request.result = db;
                    request.onsuccess();
                });
                return request;
            }
        },
        OspreyBrowserAPI: {},
        OspreyUrlService: {},
        OspreyProtectionResult: {blockingResults: new Set()},
        OspreyPolicyService: {getActionRestrictions: async () => ({})},
    });
    load(context, 'state/cache-service.js');
    const cache = context.OspreyCacheService;
    // The cache loads on first use.
    const reading = cache.getBlockedEntry('provider', 'site');
    await shardRequested.promise;
    const clearing = cache.clearAll();
    releaseShard.resolve();
    assert.equal((await clearing).ok, true);
    await reading;

    for (let i = 0; i < 10; i++) {
        await tick();
    }
    assert.deepEqual(Array.from(records.get('osprey_cache').providerIds), []);
    assert.equal(records.has(shardKey), false);
    assert.equal(await cache.getAllowedEntry('provider', 'site'), null);
});

test('managed allowlist hosts match exactly; managed blocklist hosts always cover subdomains', async () => {
    const config = {
        allowlist: ['sharepoint.com', '*.corp.example.com', 'https://apps.example.com/portal'],
        blocklist: ['bad.example.com', '*.malware.example'],
    };
    const context = vm.createContext({
        URL, console, setInterval: () => {
        },
        OspreyPolicyService: {getManagedListConfig: async () => config},
        OspreyBrowserAPI: {safeRuntimeURL: p => `chrome-extension://test/${p}`},
        OspreyProtectionResult: {resultTypes: {}},
    });
    load(context, 'platform/url-service.js');
    load(context, 'state/cache-service.js');
    const decide = context.OspreyCacheService.getManagedListDecision;

    assert.equal((await decide('https://sharepoint.com/')).allowed, true);
    assert.equal((await decide('https://attacker.sharepoint.com/')).allowed, false);
    assert.equal((await decide('https://corp.example.com/')).allowed, true);
    assert.equal((await decide('https://a.corp.example.com/')).allowed, true);
    assert.equal((await decide('https://apps.example.com/portal/login')).allowed, true);
    assert.equal((await decide('https://other.apps.example.com/portal/login')).allowed, false);
    assert.equal((await decide('https://bad.example.com/')).blocked, true);
    assert.equal((await decide('https://tenant.bad.example.com/')).blocked, true);
    assert.equal((await decide('https://notbad.example.com/')).blocked, false);
    assert.equal((await decide('https://sub.malware.example/')).blocked, true);
});

test('API keys persist for direct providers and all shared-request group members', async () => {
    const local = {};
    const definitions = [
        {id: 'direct', enabledByDefault: true},
        {id: 'group-a', sharedRequestGroup: 'shared', enabledByDefault: true},
        {id: 'group-b', sharedRequestGroup: 'shared', enabledByDefault: true},
    ];
    const context = vm.createContext({
        console,
        OspreyBrowserAPI: {
            storageGet: async (_, key) => ({[key]: local[key]}),
            storageSet: async (_, value) => Object.assign(local, value),
        },
        OspreyProviderCatalog: {
            getAllDefinitions: () => definitions,
            getDefinition: id => definitions.find(def => def.id === id) || null,
        },
    });
    load(context, 'state/provider-state-store.js');
    const store = context.OspreyProviderStateStore;
    await store.setProviderApiKey('direct', 'direct-key');
    await store.setProviderApiKey('group-a', 'group-key');
    const state = await store.getState({fresh: true});
    assert.equal(state.providers.direct.apiKey, 'direct-key');
    assert.equal(state.providers['group-a'].apiKey, 'group-key');
    assert.equal(state.providers['group-b'].apiKey, 'group-key');
});

const blockingFixture = ({managedAllowed = false, hideProceed = false, storageSet = null, badges = null} = {}) => {
    const navigated = [];
    const logged = [];
    const scans = [];
    const notificationUrls = [];
    const resetHosts = [];
    const allowedEntries = new Set();
    const contextByTab = new Map();
    const frameZeroByTab = new Map();
    const context = vm.createContext({
        URL, console, setTimeout, clearTimeout,
        OspreyBrowserAPI: {
            safeRuntimeURL: p => `chrome-extension://test/${p}`,
            tabsUpdate: async (_, value) => {
                navigated.push(value.url);
            },
        },
        OspreyBadgeService: {
            clear() {
            }, syncWithContext() {
            }
        },
        OspreyCacheService: {
            getManagedListDecision: async () => ({allowed: managedAllowed, blocked: false}),
            matchesGlobalPattern: async () => false,
            getAllowedEntry: async (providerId, lookupKey) => allowedEntries.has(`${providerId}::${lookupKey}`) ? {} : null,
            markAllowed: async (providerId, lookupKey) => {
                allowedEntries.add(`${providerId}::${lookupKey}`);
            },
            clearBlockedForProviderLookup: async () => {
            },
        },
        OspreyEventLogService: {
            recordOverride: event => logged.push(event),
            recordLocal: (type, event) => logged.push({type, ...event}),
        },
        OspreyNotificationService: {
            blockForUrl: async url => {
                notificationUrls.push(url);
            },
            resetForHost: async host => {
                resetHosts.push(host);
                return {ok: true};
            },
        },
        OspreyMessageBus: {Messages: {}},
        OspreyPolicyService: {getActionRestrictions: async () => ({hideWarningProceedButton: hideProceed})},
        OspreyProviderEngine: {
            abortTab: async () => {
            }, abortScan() {
            }, scanUrl: async request => {
                scans.push(request);
            }
        },
        OspreyProviderRuntimeFactory: {
            createRuntime: async () => ({
                providers: [{id: 'provider', lookupTarget: 'url', state: {enabled: true}}],
                effectiveState: {
                    app: {
                        domainIntelMode: 'block', protectedDomains: ['ups.com'],
                        notificationProtection: 'on', cacheExpirationSeconds: 60
                    }
                },
                blockingProviderIdsByResult: {},
            })
        },
        OspreyResultAggregationService: {
            ensureHydrated: async () => {
            },
            getBlockedContext: tabId => contextByTab.get(tabId),
            getOriginalUrl: () => '',
            removeOrigin: (tabId, origin) => {
                const current = contextByTab.get(tabId);
                const remaining = current.origins.filter(id => id !== origin);
                if (!remaining.length) {
                    contextByTab.delete(tabId);
                    return null;
                }
                const next = {...current, origins: remaining, primaryOrigin: remaining[0]};
                contextByTab.set(tabId, next);
                return next;
            },
            persist: async () => {
            },
            retire: tabId => {
                contextByTab.delete(tabId);
                frameZeroByTab.delete(tabId);
            },
            clear: tabId => {
                contextByTab.delete(tabId);
                frameZeroByTab.delete(tabId);
            },
            recordBlockingResult: (tabId, url, origin, result) => contextByTab.set(tabId,
                {url, origins: [origin], primaryOrigin: origin, primaryResult: result}),
            getFrameZeroUrl: tabId => frameZeroByTab.get(tabId) ?? '',
            getBlockedUrl: tabId => contextByTab.get(tabId)?.url ?? '',
            verdictScope: (tabId, url) => url && frameZeroByTab.get(tabId) === url ? 'page' : null,
            isRetired: () => false,
            isRedirected: () => false,
            markRedirected() {
            },
            startNavigation: (tabId, url) => frameZeroByTab.set(tabId, url),
            setFrameZeroUrl: (tabId, url) => frameZeroByTab.set(tabId, url),
        },
        OspreyProtectionResult: {create: value => ({...value, isBlocking: true})},
    });
    load(context, 'platform/url-service.js');
    load(context, 'platform/domain-intel.js');

    // With a storageSet, the real aggregation service replaces the stub, persisting through it.
    if (storageSet) {
        context.OspreyBrowserAPI.storageGet = async () => ({});
        context.OspreyBrowserAPI.storageSet = storageSet;
        context.OspreyEventLogService.recordDetection = () => undefined;
        context.OspreyProtectionResult.severityRank = () => 0;
        load(context, 'background/result-aggregation-service.js');
    }

    // With a badges map, the real badge service replaces the stub and records each tab's text in it.
    if (badges) {
        const ignored = async () => undefined;
        context.OspreyBrowserAPI.actionSetBadgeText = async ({tabId, text}) => {
            badges.set(tabId, text);
        };
        context.OspreyBrowserAPI.actionSetBadgeBackgroundColor = ignored;
        context.OspreyBrowserAPI.actionSetBadgeTextColor = ignored;
        load(context, 'background/badge-service.js');
    }

    load(context, 'background/blocking-service.js');
    return {
        context, contextByTab, navigated, logged, scans, notificationUrls, resetHosts,
        service: context.OspreyBlockingService
    };
};

test('domain intel warn records findings and an analysis failure still scans providers', async () => {
    const fixture = blockingFixture();
    fixture.context.OspreyProviderRuntimeFactory.createRuntime = async () => ({
        providers: [{id: 'provider', state: {enabled: true}}],
        effectiveState: {app: {domainIntelMode: 'warn', protectedDomains: ['examplebank.com']}},
    });
    await fixture.service.handleNavigation({tabId: 10, url: 'https://examplebark.com/'});
    assert.equal(fixture.logged[0].type, 'domain_intel');
    assert.equal(fixture.logged[0].kind, 'protected_lookalike');
    assert.equal(fixture.scans.length, 1);

    fixture.context.OspreyDomainIntel = {
        analyze: () => {
            throw new RangeError('invalid code point');
        }
    };
    await fixture.service.handleNavigation({tabId: 11, url: 'https://another.example/'});
    assert.equal(fixture.scans.length, 2);
    fixture.context.OspreyProviderRuntimeFactory.createRuntime = async () => ({
        providers: [{id: 'provider', state: {enabled: true}}],
        effectiveState: {app: {domainIntelMode: 'block', protectedDomains: ['examplebank.com']}},
    });
    await fixture.service.handleNavigation({tabId: 13, url: 'https://third.example/'});
    assert.equal(fixture.scans.length, 3);
});

test('notification blocking uses the original origin and allowing resets the host it allowlists', async () => {
    const fixture = blockingFixture();
    fixture.context.OspreyProviderRuntimeFactory.createRuntime = async () => ({
        providers: [{id: 'provider', state: {enabled: true}}],
        effectiveState: {app: {domainIntelMode: '', notificationProtection: 'on'}},
        blockingProviderIdsByResult: {malicious: new Set(['provider'])},
        providersById: new Map([['provider', {}]]),
    });
    const url = 'https://www.example.com:8443/attack';
    await fixture.service.handleNavigation({tabId: 12, url});
    await fixture.scans[0].onResult({isBlocking: true, origin: 'provider', result: 'malicious'});
    assert.deepEqual(fixture.notificationUrls, [url]);
    fixture.context.OspreyCacheService.allowPattern = async () => ({ok: true});
    fixture.context.OspreyCacheService.clearBlockedForLookup = async () => {
    };
    await fixture.service.allowWebsite(12, url);
    assert.deepEqual(fixture.resetHosts, ['example.com']);
    // A failed notification reset is best-effort: the allowlist entry is already saved, so the
    // action still succeeds and navigates instead of reporting a failure for an allowed site.
    fixture.context.OspreyNotificationService.resetForHost = async () => ({ok: false});
    const count = fixture.navigated.length;
    assert.equal((await fixture.service.allowWebsite(12, url)).ok, true);
    assert.equal(fixture.navigated.length, count + 1);
    fixture.context.OspreyNotificationService.resetForHost = async () => {
        throw new Error('contentSettings unavailable');
    };
    assert.equal((await fixture.service.allowWebsite(12, url)).ok, true);
});

test('allowing a www page reverts the notification block of every host its allowlist entry covers', async () => {
    const fixture = blockingFixture();
    let registry = {
        'https://example.com/*': 1, 'https://www.example.com:8443/*': 2, 'https://login.example.com/*': 3,
        'https://other.example/*': 4,
    };
    fixture.context.chrome = {
        storage: {
            local: {
                get: (_, callback) => callback({osprey_notification_origins: registry}),
                set: (data, callback) => {
                    registry = data.osprey_notification_origins;
                    callback();
                },
            },
        },
        contentSettings: {notifications: {set: (_, callback) => callback()}},
    };
    load(fixture.context, 'state/notification-service.js');
    const patterns = [];
    fixture.context.OspreyCacheService.allowPattern = async pattern => {
        patterns.push(pattern);
        return {ok: true};
    };
    fixture.context.OspreyCacheService.clearBlockedForLookup = async () => {
    };

    assert.equal((await fixture.service.allowWebsite(12, 'https://www.example.com:8443/attack')).ok, true);
    assert.deepEqual(patterns, ['*.example.com']);
    // The allowlist entry covers example.com and all its subdomains, so none of them keeps a block.
    assert.deepEqual(Object.keys(registry), ['https://other.example/*']);
});

test('notification service records unsupported browsers and resets only tracked origins', async () => {
    const recorded = [];
    const settings = [];
    let registry = {};
    const context = vm.createContext({
        URL, console,
        chrome: {
            storage: {
                local: {
                    get: (_, callback) => callback({osprey_notification_origins: registry}),
                    set: (data, callback) => {
                        registry = data.osprey_notification_origins;
                        callback();
                    },
                }
            }
        },
        OspreyEventLogService: {
            recordLocal: async type => {
                recorded.push(type);
            }
        },
    });
    load(context, 'state/notification-service.js');
    const service = context.OspreyNotificationService;
    assert.equal((await service.blockForUrl('https://www.example.com:8443/path')).reason, 'unsupported');
    assert.deepEqual(recorded, ['notification_protection_unavailable']);
    context.chrome.contentSettings = {
        notifications: {
            set: (entry, callback) => {
                settings.push(entry);
                callback();
            },
        }
    };
    await service.blockForUrl('https://www.example.com:8443/path');
    assert.equal(settings[0].primaryPattern, 'https://www.example.com:8443/*');
    await service.resetForHost('ample.com');
    assert.equal(settings.length, 1);
    await service.resetForHost('www.example.com');
    assert.equal(settings[1].setting, 'ask');
    assert.equal(settings[1].primaryPattern, settings[0].primaryPattern);
});

test('local domain findings persist without being sent to the reporting endpoint', async () => {
    const saved = new Map();
    const indexedDB = {
        open: () => {
            const request = {};
            const db = {
                objectStoreNames: {contains: () => false},
                createObjectStore() {
                },
                transaction: () => {
                    const tx = {
                        objectStore: () => ({
                            get: key => {
                                const operation = {result: saved.get(key)};
                                queueMicrotask(() => {
                                    operation.onsuccess();
                                    tx.oncomplete();
                                });
                                return operation;
                            },
                            put: (value, key) => {
                                saved.set(key, value);
                                queueMicrotask(() => tx.oncomplete());
                            },
                        }),
                    };
                    return tx;
                },
            };
            queueMicrotask(() => {
                request.result = db;
                request.onupgradeneeded();
                request.onsuccess();
            });
            return request;
        }
    };
    const sent = [];
    const context = vm.createContext({
        indexedDB, console, crypto: require('node:crypto').webcrypto,
        AbortController, setTimeout, clearTimeout,
        fetch: async (_, options) => {
            sent.push(JSON.parse(options.body));
            return {ok: true};
        },
        OspreyBrowserAPI: {api: {runtime: {getManifest: () => ({version: 'test'})}}},
        OspreyPolicyService: {
            getEndpointIdentity: async () => ({deviceTag: '', siteId: ''}),
            getReportingConfig: async () => ({endpoint: 'https://report.example/', authToken: ''}),
        },
    });
    load(context, 'state/event-log-service.js');
    const log = context.OspreyEventLogService;
    await log.recordLocal('domain_intel', {
        url: 'https://example.test/', kind: 'protected_lookalike',
        target: 'example.com', detail: 'homograph'
    });
    assert.equal((await log.getEvents())[0].kind, 'protected_lookalike');
    await log.recordDetection({url: 'https://blocked.test/', providerId: 'provider', verdict: 'malicious'});
    assert.equal((await log.flushToReporting()).sent, 1);
    assert.equal(sent[0].events.length, 1);
    assert.equal(sent[0].events[0].type, 'block');
    assert.equal((await log.getEvents())[0].type, 'domain_intel');
});

test('short protected-domain typos remain signals, while longer lookalikes block and can be continued', async () => {
    const fixture = blockingFixture();
    const {context, contextByTab, navigated, service} = fixture;
    assert.equal(context.OspreyDomainIntel.analyze('ubs.com', ['ups.com']).detail, 'edit_distance');
    assert.equal(context.OspreyDomainIntel.analyze('ample.com', ['apple.com']).detail, 'edit_distance');
    await service.handleNavigation({tabId: 1, url: 'https://ubs.com/'});
    assert.equal(navigated.length, 0);
    assert.equal(contextByTab.has(1), false);

    const runtime = context.OspreyProviderRuntimeFactory.createRuntime;
    context.OspreyProviderRuntimeFactory.createRuntime = async () => {
        const result = await runtime();
        result.effectiveState.app.protectedDomains = ['examplebank.com'];
        return result;
    };
    await service.handleNavigation({tabId: 2, url: 'https://examplebark.com/'});
    assert.ok(navigated[0].includes('warning-page.html'));
    assert.deepEqual(Array.from(contextByTab.get(2).origins), ['osprey']);
    assert.equal((await service.continueToWebsite(2, 'https://examplebark.com/', 'osprey')).navigated, true);
    assert.equal(navigated[1], 'https://examplebark.com/');

    // Continuing past the warning is remembered, so the same lookalike is not blocked again.
    await service.handleNavigation({tabId: 3, url: 'https://examplebark.com/'});
    assert.equal(navigated.length, 2);
});

test('a protected domain is never blocked as a lookalike of another protected domain', async () => {
    const withProtectedDomains = (fixture, protectedDomains) => {
        const runtime = fixture.context.OspreyProviderRuntimeFactory.createRuntime;
        fixture.context.OspreyProviderRuntimeFactory.createRuntime = async () => {
            const result = await runtime();
            result.effectiveState.app.protectedDomains = protectedDomains;
            return result;
        };
    };

    // Each visited host is itself on the list, behind an entry it is an edit or a homograph of.
    for (const [host, protectedDomains] of [
        ['northwinds.com', ['northwind.com', 'northwinds.com']],
        ['www.northwinds.com', ['northwind.com', 'northwinds.com']],
        ['dear.com', ['clear.com', 'dear.com']],
    ]) {
        const fixture = blockingFixture();
        withProtectedDomains(fixture, protectedDomains);
        await fixture.service.handleNavigation({tabId: 1, url: `https://${host}/`});
        assert.deepEqual(fixture.navigated, [], host);
        assert.deepEqual(fixture.logged, [], host);
        assert.equal(fixture.scans.length, 1, host);
    }

    // A real lookalike of either entry still blocks, whatever the list order.
    for (const protectedDomains of [['northwind.com', 'northwinds.com'], ['northwinds.com', 'northwind.com']]) {
        const fixture = blockingFixture();
        withProtectedDomains(fixture, protectedDomains);
        await fixture.service.handleNavigation({tabId: 2, url: 'https://northwimd.com/'});
        assert.ok(fixture.navigated[0]?.includes('warning-page.html'), protectedDomains.join());
    }
});

test('a late verdict for the previous page never redirects the tab after another page commits', async () => {
    // One supporting provider meets the threshold alone; one of four does not (threshold 2).
    for (const [supporting, navigateAway] of [[['a'], false], [['a'], true], [['a', 'b', 'c', 'd'], true]]) {
        const label = `${supporting.length} supporting, navigate away: ${navigateAway}`;
        let hold = null;
        const fixture = blockingFixture({storageSet: () => hold ? hold.promise : Promise.resolve()});
        fixture.context.OspreyProviderRuntimeFactory.createRuntime = async () => ({
            providers: supporting.map(id => ({id, state: {enabled: true}})),
            effectiveState: {app: {domainIntelMode: '', notificationProtection: 'off', cacheExpirationSeconds: 60}},
            blockingProviderIdsByResult: {malicious: new Set(supporting)},
            providersById: new Map(supporting.map(id => [id, {}])),
        });
        await fixture.service.handleNavigation({tabId: 1, url: 'https://first.example/'});
        await fixture.context.OspreyResultAggregationService.persist();

        // The verdict's session-storage write is still pending when the user clicks to another page.
        hold = deferred();
        const late = fixture.scans[0].onResult({isBlocking: true, origin: 'a', result: 'malicious'});
        await tick();

        if (navigateAway) {
            await fixture.service.handleNavigation({tabId: 1, url: 'https://second.example/'});
            await fixture.service.handleNavigationCommitted({tabId: 1, frameId: 0, url: 'https://second.example/'});
        }

        hold.resolve();
        await late;

        if (navigateAway) {
            assert.deepEqual(fixture.navigated, [], label);
        } else {
            assert.ok(fixture.navigated[0]?.includes('warning-page.html'), label);
        }
    }
});

test('a badge set before the page commits is shown again once the browser resets it on commit', async () => {
    const badges = new Map();
    const fixture = blockingFixture({storageSet: async () => undefined, badges});
    const supporting = ['a', 'b', 'c', 'd'];
    fixture.context.OspreyProviderRuntimeFactory.createRuntime = async () => ({
        providers: supporting.map(id => ({id, state: {enabled: true}})),
        effectiveState: {app: {domainIntelMode: '', notificationProtection: 'off', cacheExpirationSeconds: 60}},
        blockingProviderIdsByResult: {malicious: new Set(supporting)},
        providersById: new Map(supporting.map(id => [id, {}])),
    });
    const listeners = {};
    const webNavigation = Object.fromEntries(
        ['onBeforeNavigate', 'onCommitted', 'onCompleted', 'onHistoryStateUpdated', 'onReferenceFragmentUpdated']
            .map(name => [name, {addListener: listener => (listeners[name] ??= []).push(listener)}]),
    );
    fixture.context.OspreyBrowserAPI.api = {webNavigation};
    load(fixture.context, 'background/navigation-service.js');
    fixture.context.OspreyNavigationService.register();
    const fire = (name, details) => (listeners[name] ?? []).forEach(listener => listener({frameId: 0, ...details}));
    const coalesced = () => new Promise(resolve => setTimeout(resolve, 80));

    // A cached verdict from one of four providers (below the threshold of two) arrives before the commit.
    fire('onBeforeNavigate', {tabId: 1, url: 'https://first.example/'});
    await tick();
    await tick();
    await fixture.scans[0].onResult({isBlocking: true, origin: 'a', result: 'malicious'});
    await coalesced();
    assert.equal(badges.get(1), '1');

    // The browser drops tab-specific badge text when the navigation commits.
    badges.set(1, '');
    fire('onCommitted', {tabId: 1, url: 'https://first.example/'});
    await coalesced();
    assert.equal(badges.get(1), '1');

    // A page that is never scanned must not inherit the previous page's count.
    badges.set(1, '');
    fire('onBeforeNavigate', {tabId: 1, url: 'chrome://newtab/'});
    fire('onCommitted', {tabId: 1, url: 'chrome://newtab/'});
    await coalesced();
    assert.equal(badges.get(1), '');
});

test('administrator approval resumes a blocked URL even when Continue is hidden, without writing an exclusion', async () => {
    const fixture = blockingFixture({managedAllowed: true, hideProceed: true});
    fixture.contextByTab.set(3, {
        url: 'https://approved.example/', origins: ['provider'],
        primaryOrigin: 'provider', primaryResult: 'malicious',
    });
    const result = await fixture.service.continueToWebsite(3, 'https://approved.example/', 'provider');
    assert.equal(result.navigated, true);
    assert.deepEqual(fixture.navigated, ['https://approved.example/']);
    assert.deepEqual(fixture.logged.map(event => event.type), ['admin_approval']);
    assert.equal((await fixture.service.continueToWebsite(3, 'https://different.example/', 'provider')).ok, false);
    assert.equal(fixture.navigated.length, 1);
});

test('administrator approval clears every provider block without recording a user override', async () => {
    const fixture = blockingFixture({managedAllowed: true, hideProceed: true});
    fixture.contextByTab.set(9, {
        url: 'https://approved.example/', origins: ['provider', 'second-provider'],
        primaryOrigin: 'provider', primaryResult: 'malicious',
    });
    const result = await fixture.service.continueToWebsite(9, 'https://approved.example/', 'provider');
    assert.equal(result.navigated, true);
    assert.equal(result.context, null);
    assert.equal(fixture.contextByTab.has(9), false);
    assert.deepEqual(fixture.logged.map(event => event.type), ['admin_approval']);
});

test('warning support link omits sensitive fields and approval watch resumes through the managed path', async () => {
    const blockedUrl = 'https://blocked.example/private?token=private-value';
    const createElement = () => {
        const attributes = new Map();
        const listeners = new Map();
        return {
            children: [], textContent: '', title: '', hidden: false, disabled: false,
            classList: {
                contains: () => false, toggle() {
                }, add() {
                }, remove() {
                }
            },
            setAttribute: (name, value) => attributes.set(name, value),
            getAttribute: name => attributes.get(name) ?? null,
            hasAttribute: name => attributes.has(name),
            removeAttribute: name => attributes.delete(name),
            addEventListener: (name, fn) => listeners.set(name, fn),
            appendChild(child) {
                this.children.push(child);
            },
            replaceChildren(...nodes) {
                this.children = nodes;
                this.textContent = nodes.map(node => node.textContent).join('');
            },
            listeners,
        };
    };
    const elements = new Map();
    let watch;
    let stopped = false;
    const sent = [];
    const document = {
        URL: `chrome-extension://test/warning-page.html?url=${encodeURIComponent(blockedUrl)}&or=provider&rs=malicious`,
        readyState: 'loading', visibilityState: 'hidden',
        documentElement: {style: {}},
        getElementById: id => {
            if (!elements.has(id)) elements.set(id, createElement());
            return elements.get(id);
        },
        querySelector: () => createElement(),
        createElement,
        createTextNode: text => ({textContent: text}),
        addEventListener() {
        },
    };
    const lang = new Proxy({
        applyLogoAlt() {
        }, setWarningMessageOverride() {
        },
        getWarningMessage: () => 'Warning', format: () => 'Provider',
    }, {get: (target, key) => target[key] ?? String(key)});
    const messages = {RECHECK_BLOCKED_URL: 'recheck', CONTINUE_TO_WEBSITE: 'continue'};
    const context = vm.createContext({
        URL, URLSearchParams, document, LangUtil: lang,
        console: {
            warn() {
            }
        }, setTimeout: () => 1,
        setInterval: fn => {
            watch = fn;
            return 1;
        },
        clearInterval: () => {
            stopped = true;
        },
        addEventListener() {
        },
        OspreyBrowserAPI: {
            runtimeSendMessage: async message => {
                sent.push(message);
                return message.messageType === 'recheck' ? {ok: true, allowed: true} : {ok: true, navigated: true};
            }
        },
        OspreyMessageBus: {Messages: messages, Ports: {}},
        OspreyProtectionResult: {
            Origin: {UNKNOWN: 'unknown'}, resultTypes: {FAILED: 'failed'},
            normalize: value => value, messageKeys: {malicious: 'malicious', failed: 'failed'},
            isKnown: value => value === 'malicious' || value === 'failed',
        },
        OspreyProviderCatalog: {getDefinition: () => null},
        OspreyProviderStateStore: {getState: async () => ({})},
        OspreyPolicyService: {
            ensureCustomProviders: async () => {
            },
            applyToAppState: async () => ({
                effectiveApp: {
                    hideWarningProceedButton: true,
                    supportUrl: 'http://support.example/ask?topic=unblock',
                    userEmail: 'person@example.com',
                }
            }),
        },
        OspreyReportLinkBuilder: {},
    });
    load(context, 'pages/warning/warning-page.js');
    context.WarningSingleton.initialize();
    await tick();
    const link = elements.get('supportContact').children.find(child => child.listeners?.has('click'));
    assert.equal(link.getAttribute('href'), 'http://support.example/ask?topic=unblock');
    link.listeners.get('click')();
    // The watch checks only while the tab is shown.
    document.visibilityState = 'visible';
    await watch();
    assert.deepEqual(sent.map(message => message.messageType), ['recheck', 'continue']);
    assert.equal(sent[1].blockedUrl, blockedUrl);
    assert.equal(stopped, true);
});

test('unsafe regex rules are rejected at validation and evaluation boundaries', () => {
    const context = vm.createContext({
        URL, console: {
            warn() {
            }
        }, OspreyProviderGroups: {feeds: {}}
    });
    load(context, 'catalog/catalog-validator.js');
    load(context, 'platform/response-rule-engine.js');
    const safe = context.OspreyCatalogValidator.isSafeRegexPattern;
    const definition = {
        id: 'test-feed', kind: 'direct_static', group: 'feeds', displayName: 'Test Feed',
        enabledByDefault: true, lookupTarget: 'url', icon: 'icon.svg', tags: [],
        report: {type: 'none'}, request: {urlTemplate: 'https://feed.example/check', headers: []},
        responseRules: [{path: 'value', operator: 'regex', value: '^bad[a-z]+$', result: 'BLOCKED'}],
    };
    assert.equal(context.OspreyCatalogValidator.validateCustom([definition], []).valid.length, 1);
    assert.equal(safe('^bad[a-z]+$'), true);
    for (const pattern of ['(a+)+$', '(a|aa)+$', 'a*a*$', '(a)\\1', 'a{1,100}b']) {
        assert.equal(safe(pattern), false, pattern);
        definition.responseRules[0].value = pattern;
        assert.equal(context.OspreyCatalogValidator.validateCustom([definition], []).valid.length, 0);
        assert.equal(context.OspreyResponseRuleEngine.evaluateRules({value: 'a'.repeat(32) + '!'},
            [{path: 'value', operator: 'regex', value: pattern, result: 'BLOCKED'}]), 'ALLOWED');
    }
    const rule = [{path: 'value', operator: 'regex', value: '^bad[a-z]+$', result: 'BLOCKED'}];
    assert.equal(context.OspreyResponseRuleEngine.evaluateRules({value: 'badsite'}, rule), 'BLOCKED');
    assert.equal(context.OspreyResponseRuleEngine.evaluateRules({value: 'a'.repeat(1025)}, rule), 'ALLOWED');
});

test('custom providers cannot join a shared request group, which scores every member as the first', () => {
    const context = vm.createContext({URL, console: {warn() {}}, OspreyProviderGroups: {feeds: {}}});
    load(context, 'catalog/catalog-validator.js');
    const base = {
        group: 'feeds', enabledByDefault: true, lookupTarget: 'url', icon: 'icon.svg', tags: [], report: {type: 'none'},
    };
    const proxy = id => ({
        ...base, id, kind: 'proxy_builtin', displayName: id, proxyBaseUrl: 'https://proxy.example', endpoint: id,
    });
    const direct = id => ({
        ...base, id, kind: 'direct_static', displayName: id,
        request: {urlTemplate: `https://${id}.example/check`, headers: []},
        responseRules: [{path: 'verdict', operator: 'equals', value: 'bad', result: 'MALICIOUS'}],
    });
    const validate = definitions => context.OspreyCatalogValidator.validateCustom(definitions, []);

    // Without the field, each definition is checked on its own request and response path.
    assert.equal(validate([proxy('msp-a'), direct('msp-b')]).valid.length, 2);

    // With it, the engine would send one request built from the first member and score a proxy member
    // with direct-provider rules, caching ALLOWED for every URL.
    const grouped = [proxy('msp-a'), proxy('msp-b'), direct('msp-c')].map(definition => ({...definition, sharedRequestGroup: 'msp'}));
    const {valid, errors} = validate(grouped);
    assert.deepEqual(Array.from(valid, definition => definition.id), []);
    assert.deepEqual(Array.from(errors, error => error.id), ['msp-a', 'msp-b', 'msp-c']);
});

test('concurrent reporting flushes and heartbeats share one request per operation', async () => {
    const pendingPosts = [];
    const context = vm.createContext({
        console, AbortController, setTimeout, clearTimeout,
        fetch: async (_, options) => {
            const request = deferred();
            pendingPosts.push({body: JSON.parse(options.body), request});
            return request.promise;
        },
        OspreyBrowserAPI: {api: {runtime: {getManifest: () => ({version: 'test'})}}},
        OspreyPolicyService: {
            getEndpointIdentity: async () => ({deviceTag: '', siteId: ''}),
            getReportingConfig: async () => ({endpoint: 'https://report.example/', authToken: ''}),
            getProxyOrigin: async () => '',
        },
    });
    const saved = new Map();
    context.indexedDB = {
        open: () => {
            const request = {};
            const db = {
                objectStoreNames: {contains: () => false}, createObjectStore() {
                },
                transaction: () => {
                    const tx = {
                        objectStore: () => ({
                            get: key => {
                                const operation = {result: saved.get(key)};
                                queueMicrotask(() => {
                                    operation.onsuccess();
                                    tx.oncomplete();
                                });
                                return operation;
                            },
                            put: (value, key) => {
                                saved.set(key, value);
                                queueMicrotask(() => tx.oncomplete());
                            },
                        })
                    };
                    return tx;
                },
            };
            queueMicrotask(() => {
                request.result = db;
                request.onupgradeneeded();
                request.onsuccess();
            });
            return request;
        }
    };
    load(context, 'state/event-log-service.js');
    context.OspreyProviderRuntimeFactory = {
        createRuntime: async () => ({
            effectiveState: {app: {}}, providers: [{state: {enabled: true}}],
        })
    };
    const log = context.OspreyEventLogService;
    await log.recordDetection({url: 'https://blocked.example/', providerId: 'provider'});
    const flushes = [log.flushToReporting(), log.flushToReporting()];
    const heartbeats = [log.sendHeartbeat(), log.sendHeartbeat()];
    await tick();
    assert.equal(pendingPosts.length, 2);
    assert.deepEqual(pendingPosts.map(item => item.body.kind).sort(), ['events', 'heartbeat']);
    for (const post of pendingPosts) post.request.resolve({ok: true});
    assert.deepEqual((await Promise.all(flushes)).map(result => result.sent), [1, 1]);
    assert.deepEqual((await Promise.all(heartbeats)).map(result => result.ok), [true, true]);
    assert.equal(pendingPosts.length, 2);
    const next = log.flushToReporting();
    assert.equal((await next).sent, 0);
});

test('managed blocks cannot be continued, even for lookalike origins', async () => {
    const fixture = blockingFixture();
    fixture.context.OspreyCacheService.getManagedListDecision = async () => ({allowed: true, blocked: true});
    fixture.contextByTab.set(4, {
        url: 'https://blocked.example/', origins: ['osprey'],
        primaryOrigin: 'osprey', primaryResult: 'lookalike',
    });
    assert.equal((await fixture.service.continueToWebsite(4, 'https://blocked.example/', 'osprey')).ok, false);
    assert.equal(fixture.navigated.length, 0);
});

test('heartbeat reflects effective global disable and provider availability', async () => {
    const bodies = [];
    const runtime = {
        effectiveState: {app: {disableAllProviders: false}},
        providers: [{state: {enabled: true}}]
    };
    const context = vm.createContext({
        AbortController, setTimeout, clearTimeout,
        console, fetch: async (_, options) => {
            bodies.push(JSON.parse(options.body));
            return {ok: true};
        },
        OspreyBrowserAPI: {api: {runtime: {getManifest: () => ({version: '1.0'})}}},
        OspreyPolicyService: {
            getReportingConfig: async () => ({endpoint: 'https://report.example/', authToken: ''}),
            getEndpointIdentity: async () => ({deviceTag: '', siteId: ''}),
            getProxyOrigin: async () => '',
        },
    });
    load(context, 'state/event-log-service.js');
    context.OspreyProviderRuntimeFactory = {createRuntime: async () => runtime};
    const send = context.OspreyEventLogService.sendHeartbeat;
    await send();
    runtime.effectiveState.app.disableAllProviders = true;
    await send();
    runtime.effectiveState.app.disableAllProviders = false;
    runtime.providers[0].state.enabled = false;
    await send();
    assert.deepEqual(bodies.map(body => body.enabled), [true, false, false]);
    assert.equal(bodies.every(body => body.installed === true), true);
});
