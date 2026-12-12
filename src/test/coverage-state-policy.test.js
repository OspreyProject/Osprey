/*
 * Copyright (C) 2024-2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
'use strict';

const assert = require('node:assert/strict');
const {webcrypto} = require('node:crypto');
const {readFileSync} = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const main = path.join(__dirname, '..', 'main');
const load = (context, file) => vm.runInContext(
    readFileSync(path.join(main, file), 'utf8'), context, {filename: file},
);

// Objects built inside a vm context have other-realm prototypes; copy them out before deep comparisons.
const copy = value => JSON.parse(JSON.stringify(value));
const settle = async (rounds = 5) => {
    for (let i = 0; i < rounds; i++) {
        await new Promise(resolve => setImmediate(resolve));
    }
};

const makeConsole = logs => ({
    warn: (...args) => logs.warn.push(args.map(String).join(' ')),
    error: (...args) => logs.error.push(args.map(String).join(' ')),
    log() {
    },
});

// ---------------------------------------------------------------------------------------------
// notification-service.js
// ---------------------------------------------------------------------------------------------

const registryKey = 'osprey_notification_origins';

const loadNotification = globals => {
    const context = vm.createContext({URL, ...globals});
    load(context, 'state/notification-service.js');
    return context.OspreyNotificationService;
};

// Callback-style chrome APIs with call recording.
const chromeNotification = ({registry = {}, contentSet, storageGet, storageSet} = {}) => {
    const settings = [];
    const writes = [];
    const runtime = {};
    const local = {
        get: storageGet || ((key, done) => done({[key]: registry})),
        set: storageSet || ((value, done) => {
            writes.push(copy(value[registryKey]));
            done();
        }),
    };
    const globals = {
        chrome: {
            runtime,
            contentSettings: {
                notifications: {
                    set: contentSet || ((details, done) => {
                        settings.push([details.primaryPattern, details.setting]);
                        done();
                    }),
                },
            },
            storage: {local},
        },
    };
    return {globals, settings, writes, runtime, local};
};

test('notification: blocks a flagged origin once and records it in the registry', async () => {
    const {globals, settings, writes} = chromeNotification();
    const service = loadNotification(globals);

    assert.deepEqual(copy(await service.blockForUrl('https://scam.example/path?q=1')), {ok: true});
    assert.deepEqual(settings, [['https://scam.example/*', 'block']]);
    assert.equal(writes.length, 1);
    assert.equal(typeof writes[0]['https://scam.example/*'], 'number');
});

test('notification: an origin already in the registry is not blocked again', async () => {
    const {globals, settings, writes} = chromeNotification({registry: {'https://scam.example/*': 1}});
    const service = loadNotification(globals);

    assert.deepEqual(copy(await service.blockForUrl('https://scam.example/')), {ok: true, already: true});
    assert.deepEqual(settings, []);
    assert.deepEqual(writes, []);
});

test('notification: uses browser.contentSettings and promise-style storage when chrome has none', async () => {
    const settings = [];
    const stored = {};
    const service = loadNotification({
        browser: {
            contentSettings: {
                notifications: {
                    set: details => {
                        settings.push([details.primaryPattern, details.setting]);
                        return Promise.resolve();
                    },
                },
            },
            storage: {
                local: {
                    // A promise-style get that resolves nothing reads as an empty registry.
                    get: () => Promise.resolve(undefined),
                    set: value => {
                        Object.assign(stored, copy(value));
                        return Promise.resolve();
                    },
                },
            },
        },
    });

    assert.deepEqual(copy(await service.blockForUrl('http://scam.example:8080/x')), {ok: true});
    assert.deepEqual(settings, [['http://scam.example:8080/*', 'block']]);
    assert.deepEqual(Object.keys(stored[registryKey]), ['http://scam.example:8080/*']);
});

test('notification: keeps its registry in chrome.storage.local next to the real browser API wrapper', async () => {
    const settings = [];
    let written = null;
    const context = vm.createContext({
        URL,
        chrome: {
            runtime: {},
            contentSettings: {
                notifications: {
                    set: (details, done) => {
                        settings.push(details.setting);
                        done();
                    },
                },
            },
            storage: {
                local: {
                    // A callback get that yields nothing reads as an empty registry.
                    get: (_, done) => done(undefined),
                    set: (value, done) => {
                        written = copy(value);
                        done();
                    },
                },
            },
        },
    });
    // Production loads the wrapper first; the service must not depend on a storage area it lacks.
    load(context, 'shared/browser-api.js');
    load(context, 'state/notification-service.js');
    const service = context.OspreyNotificationService;

    assert.deepEqual(copy(await service.blockForUrl('https://scam.example/')), {ok: true});
    assert.deepEqual(settings, ['block']);
    assert.ok(written[registryKey]['https://scam.example/*']);
});

test('notification: reports unsupported once when the browser has no contentSettings API', async () => {
    const recorded = [];
    const service = loadNotification({
        chrome: {runtime: {}},
        OspreyEventLogService: {recordLocal: async name => recorded.push(name)},
    });

    assert.deepEqual(copy(await service.blockForUrl('https://scam.example/')), {ok: false, reason: 'unsupported'});
    assert.deepEqual(copy(await service.blockForUrl('https://other.example/')), {ok: false, reason: 'unsupported'});
    assert.deepEqual(recorded, ['notification_protection_unavailable']);

    // Without an event log service the result is the same.
    const bare = loadNotification({});
    assert.deepEqual(copy(await bare.blockForUrl('https://scam.example/')), {ok: false, reason: 'unsupported'});
});

test('notification: only http and https URLs produce an origin pattern', async () => {
    const {globals, settings} = chromeNotification();
    const service = loadNotification(globals);

    assert.equal(service.originPattern('https://a.example/x'), 'https://a.example/*');
    assert.equal(service.originPattern('ftp://a.example/x'), null);
    assert.equal(service.originPattern('not a url'), null);
    assert.deepEqual(copy(await service.blockForUrl('file:///etc/passwd')), {ok: false, reason: 'unsupported_scheme'});
    assert.deepEqual(copy(await service.blockForUrl('%%%')), {ok: false, reason: 'unsupported_scheme'});
    assert.deepEqual(settings, []);
});

test('notification: never blocks when the registry cannot be read', async () => {
    const cases = {
        'no storage at all': () => ({storage: undefined}),
        'callback get with lastError': runtime => ({
            get: (_, done) => {
                runtime.lastError = {message: 'quota'};
                done({});
                delete runtime.lastError;
            },
        }),
        'promise get that rejects': () => ({get: () => Promise.reject(new Error('io'))}),
        'get that throws': () => ({
            get: () => {
                throw new Error('sync failure');
            },
        }),
    };

    for (const [name, build] of Object.entries(cases)) {
        const settings = [];
        const runtime = {};
        const local = build(runtime);
        const globals = {
            chrome: {
                runtime,
                contentSettings: {
                    notifications: {
                        set: (details, done) => {
                            settings.push(details.setting);
                            done();
                        },
                    },
                },
                ...local.storage === undefined && 'storage' in local ? {} : {storage: {local}},
            },
        };
        const service = loadNotification(globals);

        assert.deepEqual(copy(await service.blockForUrl('https://scam.example/')),
            {ok: false, reason: 'registry_unavailable'}, name);
        assert.deepEqual(copy(await service.resetForHost('scam.example')),
            {ok: false, reason: 'registry_unavailable'}, name);
        assert.deepEqual(settings, [], name);
    }
});

test('notification: a non-object registry entry is read as empty', async () => {
    const {globals, settings, writes} = chromeNotification({
        storageGet: (key, done) => done({[key]: 'corrupt'}),
    });
    const service = loadNotification(globals);

    assert.deepEqual(copy(await service.blockForUrl('https://scam.example/')), {ok: true});
    assert.deepEqual(settings, [['https://scam.example/*', 'block']]);
    assert.deepEqual(Object.keys(writes[0]), ['https://scam.example/*']);
});

test('notification: a block that cannot be recorded is undone', async () => {
    const cases = {
        'storage without set': () => undefined,
        'callback set with lastError': runtime => (value, done) => {
            runtime.lastError = {message: 'quota'};
            done();
            delete runtime.lastError;
        },
        'promise set that rejects': () => () => Promise.reject(new Error('io')),
        'set that throws': () => () => {
            throw new Error('sync failure');
        },
    };

    for (const [name, build] of Object.entries(cases)) {
        const fixture = chromeNotification();
        fixture.local.set = build(fixture.runtime);
        const service = loadNotification(fixture.globals);

        assert.deepEqual(copy(await service.blockForUrl('https://scam.example/')),
            {ok: false, reason: 'registry_unavailable'}, name);
        // The block is reverted to the browser default 'ask'.
        assert.deepEqual(fixture.settings, [['https://scam.example/*', 'block'], ['https://scam.example/*', 'ask']], name);
    }
});

test('notification: a promise-style registry write that resolves records the block', async () => {
    const fixture = chromeNotification();
    let written = null;
    fixture.local.set = value => {
        written = copy(value);
        return Promise.resolve();
    };
    const service = loadNotification(fixture.globals);

    assert.deepEqual(copy(await service.blockForUrl('https://scam.example/')), {ok: true});
    assert.ok(written[registryKey]['https://scam.example/*']);
});

test('notification: a block the browser refuses is reported and never recorded', async () => {
    const cases = {
        'lastError in callback': runtime => (details, done) => {
            runtime.lastError = {message: 'denied'};
            done();
            delete runtime.lastError;
        },
        'promise rejection': () => () => Promise.reject(new Error('denied')),
        'throws': () => () => {
            throw new Error('denied');
        },
    };

    for (const [name, build] of Object.entries(cases)) {
        const fixture = chromeNotification();
        fixture.globals.chrome.contentSettings.notifications.set = build(fixture.runtime);
        const service = loadNotification(fixture.globals);

        assert.deepEqual(copy(await service.blockForUrl('https://scam.example/')), {ok: false}, name);
        assert.deepEqual(fixture.writes, [], name);
    }

    // contentSettings exists but exposes no notifications setter.
    const fixture = chromeNotification();
    fixture.globals.chrome.contentSettings = {};
    const service = loadNotification(fixture.globals);
    assert.deepEqual(copy(await service.blockForUrl('https://scam.example/')), {ok: false});
    assert.deepEqual(fixture.writes, []);
});

test('notification: resetForHost with no host clears nothing and never reads the registry', async () => {
    let reads = 0;
    const fixture = chromeNotification({
        storageGet: (key, done) => {
            reads++;
            done({});
        },
    });
    const service = loadNotification(fixture.globals);

    assert.deepEqual(copy(await service.resetForHost('')), {ok: true, cleared: 0});
    assert.deepEqual(copy(await service.resetForHost(null)), {ok: true, cleared: 0});
    assert.equal(reads, 0);
});

test('notification: resetForHost reverts only registry entries for the host and its subdomains', async () => {
    const fixture = chromeNotification({
        registry: {
            'garbage': 1,
            'https://a.example/*': 1,
            'https://login.a.example/*': 1,
            'https://evil-a.example/*': 1,
        },
    });
    const service = loadNotification(fixture.globals);

    assert.deepEqual(copy(await service.resetForHost('A.Example')), {ok: true, cleared: 2});
    assert.deepEqual(fixture.settings.map(([pattern]) => pattern).sort(),
        ['https://a.example/*', 'https://login.a.example/*']);
    assert.ok(fixture.settings.every(([, setting]) => setting === 'ask'));
    assert.deepEqual(Object.keys(fixture.writes[0]).sort(), ['garbage', 'https://evil-a.example/*']);
});

test('notification: resetForHost keeps entries the browser refused to revert', async () => {
    let refuse = 'https://a.example/*';
    const fixture = chromeNotification({
        registry: {'https://a.example/*': 1, 'https://b.a.example/*': 1},
        contentSet: (details, done) => {
            if (refuse === null || details.primaryPattern === refuse) {
                throw new Error('denied');
            }
            done();
        },
    });
    const service = loadNotification(fixture.globals);

    assert.deepEqual(copy(await service.resetForHost('a.example')), {ok: false, cleared: 1});
    assert.deepEqual(Object.keys(fixture.writes[0]), ['https://a.example/*']);

    // When nothing is reverted the registry is not rewritten.
    refuse = null;
    const unchanged = chromeNotification({
        registry: {'https://a.example/*': 1},
        contentSet: () => {
            throw new Error('denied');
        },
    });
    const second = loadNotification(unchanged.globals);
    assert.deepEqual(copy(await second.resetForHost('a.example')), {ok: false, cleared: 0});
    assert.deepEqual(unchanged.writes, []);
});

test('notification: a reset whose registry write fails keeps the origin blocked and reports the failure', async () => {
    // Storage hands out a copy on every read, so a failed write leaves the stored registry unchanged.
    const stored = {'https://scam.example/*': 1, 'https://login.scam.example/*': 2};
    const fixture = chromeNotification({storageGet: (key, done) => done({[key]: copy(stored)})});
    fixture.local.set = (value, done) => {
        fixture.runtime.lastError = {message: 'quota'};
        done();
        delete fixture.runtime.lastError;
    };
    const service = loadNotification(fixture.globals);
    const lastSetting = pattern => fixture.settings.filter(([entry]) => entry === pattern).at(-1)?.[1];

    const reset = copy(await service.resetForHost('scam.example'));

    // A later verdict finds the origin still recorded, so the browser must still be blocking it.
    const block = copy(await service.blockForUrl('https://scam.example/'));
    assert.equal(lastSetting('https://scam.example/*'), 'block', 'notifications stay blocked for the flagged origin');
    assert.equal(lastSetting('https://login.scam.example/*'), 'block');
    assert.deepEqual(block, {ok: true, already: true});
    assert.deepEqual(reset, {ok: false, reason: 'registry_unavailable', cleared: 0});
});

test('notification: a failed registry task does not stall later updates', async () => {
    const fixture = chromeNotification();
    const service = loadNotification(fixture.globals);
    const hostile = {
        toString() {
            throw new Error('bad host');
        },
    };

    await assert.rejects(service.resetForHost(hostile), /bad host/);
    assert.deepEqual(copy(await service.blockForUrl('https://scam.example/')), {ok: true});
});

test('notification: concurrent blocks are serialized so neither entry is lost', async () => {
    const registry = {};
    const fixture = chromeNotification({
        storageGet: (key, done) => setImmediate(() => done({[key]: {...registry}})),
        storageSet: (value, done) => setImmediate(() => {
            Object.assign(registry, value[registryKey]);
            done();
        }),
    });
    const service = loadNotification(fixture.globals);

    await Promise.all([
        service.blockForUrl('https://one.example/'),
        service.blockForUrl('https://two.example/'),
    ]);
    assert.deepEqual(Object.keys(registry).sort(), ['https://one.example/*', 'https://two.example/*']);
});

// ---------------------------------------------------------------------------------------------
// provider-state-store.js
// ---------------------------------------------------------------------------------------------

const storeDefinitions = () => [
    {
        id: 'alpha',
        aliases: ['alphaLegacy'],
        enabledByDefault: true,
        bypassBlockingThreshold: false,
        blockCategories: [{key: 'malware', defaultEnabled: true}, {key: 'adult'}],
    },
    {id: 'beta', aliases: [], enabledByDefault: false, bypassBlockingThreshold: true, blockCategories: []},
    {id: 'gamma', enabledByDefault: false, sharedRequestGroup: 'g'},
    {id: 'delta', enabledByDefault: false, sharedRequestGroup: 'g'},
];

const createStore = ({definitions = storeDefinitions(), local = {}, locks, get, set, noApi = false} = {}) => {
    const listeners = [];
    const logs = {warn: [], error: []};
    const browser = {
        api: noApi ? undefined : {storage: {onChanged: {addListener: fn => listeners.push(fn)}}},
        storageGet: get || (async (_, key) => {
            const name = Array.isArray(key) ? key[0] : key;
            return {[name]: local[name]};
        }),
        storageSet: set || (async (_, entries) => {
            Object.assign(local, entries);
        }),
    };
    const context = vm.createContext({
        console: makeConsole(logs),
        OspreyBrowserAPI: browser,
        OspreyProviderCatalog: {
            getAllDefinitions: () => definitions,
            getDefinition: id => definitions.find(def => def.id === id),
        },
    });

    if (locks) {
        context.OspreyPolicyService = {getEffectiveAppLocks: async () => locks};
    }

    load(context, 'state/provider-state-store.js');
    return {
        store: context.OspreyProviderStateStore,
        local,
        logs,
        definitions,
        fire: (changes, area) => listeners.forEach(listener => listener(changes, area)),
    };
};

const deferred = () => {
    let resolve;
    let reject;
    const promise = new Promise((res, rej) => {
        resolve = res;
        reject = rej;
    });
    return {promise, resolve, reject};
};

test('store: normalizes stored state with second-generation legacy app keys and validates fields', async () => {
    const {store} = createStore({
        local: {
            osprey_state: {
                app: {
                    hideContinueButtons: true,
                    hideReportButton: true,
                    lockSettings: true,
                    hidePopupPanel: true,
                    disableClearAllowedWebsites: true,
                    disableResetButtons: true,
                    cacheExpirationSeconds: 30,
                    proxyBaseUrl: 'https://proxy.example',
                    deviceTag: 'tag',
                    siteId: 'site',
                    disableUserAllowlist: true,
                    managedAllowlist: ['a.example', 5],
                    managedBlocklist: ['b.example', null],
                },
                providers: {
                    alpha: {
                        enabled: false,
                        apiKey: 'key',
                        bypassBlockingThreshold: true,
                        blockCategories: {malware: false, adult: 'yes'},
                        requestTimeoutMs: 5000,
                    },
                    beta: {requestTimeoutMs: 500},
                },
            },
        },
    });
    const state = copy(await store.getState());

    assert.deepEqual(state.app, {
        hideWarningProceedButton: true,
        hideWarningReportButton: true,
        lockProviderSettings: true,
        hideProviderControls: true,
        lockUserAllowlist: true,
        disableSettingsReset: true,
        disableAllProviders: false,
        cacheExpirationSeconds: 604800,
        proxyBaseUrl: 'https://proxy.example',
        deviceTag: 'tag',
        siteId: 'site',
        disableUserAllowlist: true,
        managedAllowlist: ['a.example'],
        managedBlocklist: ['b.example'],
    });
    assert.deepEqual(state.providers.alpha, {
        enabled: false,
        apiKey: 'key',
        bypassBlockingThreshold: true,
        // A non-boolean stored category falls back to its declared default.
        blockCategories: {malware: false, adult: false},
        requestTimeoutMs: 5000,
    });
    assert.deepEqual(state.providers.beta,
        {enabled: false, apiKey: '', bypassBlockingThreshold: true, blockCategories: {}, requestTimeoutMs: 0});
});

test('store: normalizes third-generation legacy keys, a valid cache lifetime, and malformed providers', async () => {
    const {store} = createStore({
        local: {
            osprey_state: {
                app: {lockProtectionOptions: true, hideProtectionOptions: true, cacheExpirationSeconds: 3600},
                providers: 'not an object',
            },
        },
    });
    const state = copy(await store.getState());

    assert.equal(state.app.lockProviderSettings, true);
    assert.equal(state.app.hideProviderControls, true);
    assert.equal(state.app.hideWarningProceedButton, false);
    assert.equal(state.app.cacheExpirationSeconds, 3600);
    assert.deepEqual(state.providers.alpha.blockCategories, {malware: true, adult: false});
    assert.equal(state.providers.alpha.enabled, true);

    const withNullCategories = createStore({
        local: {osprey_state: {app: 5, providers: {alpha: {blockCategories: null}}}},
    });
    const second = copy(await withNullCategories.store.getState());
    assert.equal(second.app.lockProviderSettings, false);
    assert.deepEqual(second.providers.alpha.blockCategories, {malware: true, adult: false});
});

test('store: a non-object stored state reads as catalog defaults', async () => {
    const {store} = createStore({local: {osprey_state: 'corrupt'}});
    assert.deepEqual(copy(await store.getState()), copy(store.getDefaultState()));
});

test('store: migrates legacy settings through provider aliases and persists the result', async () => {
    const {store, local} = createStore({
        local: {
            Settings: {
                hideContinueButtons: true,
                lockProtectionOptions: true,
                hidePopupPanel: true,
                disableAllProviders: true,
                cacheExpirationSeconds: 120,
                alphaLegacyEnabled: false,
                alphaLegacyApiKey: 'old-key',
                betaEnabled: true,
                gammaApiKey: 'gamma-key',
            },
        },
    });
    const state = copy(await store.getState());

    assert.equal(state.app.hideWarningProceedButton, true);
    assert.equal(state.app.lockProviderSettings, true);
    assert.equal(state.app.hideProviderControls, true);
    assert.equal(state.app.disableAllProviders, true);
    assert.equal(state.app.cacheExpirationSeconds, 120);
    assert.equal(state.providers.alpha.enabled, false);
    assert.equal(state.providers.alpha.apiKey, 'old-key');
    assert.equal(state.providers.beta.enabled, true);
    assert.equal(state.providers.gamma.apiKey, 'gamma-key');
    await settle();
    assert.deepEqual(copy(local.osprey_state), state);
});

test('store: no stored or legacy state yields defaults', async () => {
    const {store} = createStore();
    assert.deepEqual(copy(await store.getState()), copy(store.getDefaultState()));
});

test('store: a failed write of migrated state is logged and the migrated state is still used', async () => {
    const {store, logs} = createStore({
        local: {Settings: {betaEnabled: true}},
        set: async () => {
            throw new Error('quota');
        },
    });

    assert.equal((await store.getState()).providers.beta.enabled, true);
    await settle();
    assert.ok(logs.error.some(line => line.includes('failed to persist migrated legacy state')));
});

test('store: a failed legacy read rejects strict callers and gives defaults to others', async () => {
    const {store, logs} = createStore({
        get: async (_, key) => {
            if (Array.isArray(key)) {
                throw new Error('legacy read failed');
            }
            return {};
        },
    });

    await assert.rejects(store.getState({strict: true}), /legacy read failed/);
    assert.ok(logs.error.some(line => line.includes('failed to load legacy state')));
    assert.deepEqual(copy(await store.getState()), copy(store.getDefaultState()));
    assert.ok(logs.warn.some(line => line.includes('using default settings')));
});

test('store: a caller joining an in-flight read gets its own fallback behavior', async () => {
    let pending = deferred();
    const {store} = createStore({get: () => pending.promise});

    const first = store.getState();
    const joinedStrict = store.getState({strict: true});
    const joinedLenient = store.getState();
    pending.reject(new Error('read failed'));

    await assert.rejects(joinedStrict, /read failed/);
    assert.equal((await first).version, 2);
    assert.equal((await joinedLenient).version, 2);

    // A fresh read after a failure retries storage and caches the result.
    pending = deferred();
    const retried = store.getState({strict: true});
    pending.resolve({osprey_state: {app: {disableAllProviders: true}}});
    assert.equal((await retried).app.disableAllProviders, true);
});

test('store: setProviderEnabled honors unsafe ids and user and policy locks', async () => {
    const open = createStore();
    await open.store.setProviderEnabled('beta', 1);
    assert.equal(open.local.osprey_state.providers.beta.enabled, true);

    await open.store.setProviderEnabled('__proto__', true);
    await open.store.setProviderEnabled(42, true);
    assert.equal(Object.getPrototypeOf(open.local.osprey_state.providers), null);

    // A provider the catalog does not define is never stored.
    await open.store.setProviderEnabled('omega', true);
    assert.equal(open.local.osprey_state.providers.omega, undefined);

    const userLocked = createStore({local: {osprey_state: {app: {lockProviderSettings: true}}}});
    await userLocked.store.setProviderEnabled('beta', true);
    assert.equal(userLocked.local.osprey_state.providers.beta.enabled, false);

    const policyLocked = createStore({locks: {lockProviderSettings: true}});
    await policyLocked.store.setProviderEnabled('beta', true);
    assert.equal(policyLocked.local.osprey_state.providers.beta.enabled, false);
});

test('store: setDisableAllProviders sets the master switch unless provider settings are locked', async () => {
    const open = createStore();
    await open.store.setDisableAllProviders('yes');
    assert.equal(open.local.osprey_state.app.disableAllProviders, true);

    const locked = createStore({locks: {lockProviderSettings: true}});
    await locked.store.setDisableAllProviders(true);
    assert.equal(locked.local.osprey_state.app.disableAllProviders, false);

    const userLocked = createStore({local: {osprey_state: {app: {lockSettings: true}}}});
    await userLocked.store.setDisableAllProviders(true);
    assert.equal(userLocked.local.osprey_state.app.disableAllProviders, false);
});

test('store: setProviderApiKey shares a key across a request group, including members added later', async () => {
    const fixture = createStore();
    await fixture.store.getState();
    fixture.definitions.push({id: 'epsilon', enabledByDefault: false, sharedRequestGroup: 'g'});

    await fixture.store.setProviderApiKey('gamma', 'shared-key');
    const providers = fixture.local.osprey_state.providers;
    assert.equal(providers.gamma.apiKey, 'shared-key');
    assert.equal(providers.delta.apiKey, 'shared-key');
    assert.equal(providers.epsilon.apiKey, 'shared-key');
    assert.equal(providers.alpha.apiKey, '');

    await fixture.store.setProviderApiKey('alpha', null);
    assert.equal(fixture.local.osprey_state.providers.alpha.apiKey, '');
    await fixture.store.setProviderApiKey('alpha', 'alpha-key');
    assert.equal(fixture.local.osprey_state.providers.alpha.apiKey, 'alpha-key');
    assert.equal(fixture.local.osprey_state.providers.gamma.apiKey, 'shared-key');

    await fixture.store.setProviderApiKey('omega', 'k');
    assert.equal(fixture.local.osprey_state.providers.omega, undefined);
});

test('store: setProviderApiKey is refused for unsafe ids and locked settings', async () => {
    const fixture = createStore();
    await fixture.store.setProviderApiKey('constructor', 'k');
    assert.equal(Object.hasOwn(fixture.local.osprey_state.providers, 'constructor'), false);

    const locked = createStore({locks: {lockProviderSettings: true}});
    await locked.store.setProviderApiKey('alpha', 'k');
    assert.equal(locked.local.osprey_state.providers.alpha.apiKey, '');
});

test('store: setBypassBlockingThreshold stores the flag unless refused', async () => {
    const fixture = createStore();
    await fixture.store.getState();
    fixture.definitions.push({id: 'zeta', enabledByDefault: false});

    // zeta goes first, while the cached state still predates its definition.
    await fixture.store.setBypassBlockingThreshold('zeta', true);
    await fixture.store.setBypassBlockingThreshold('alpha', 1);
    assert.equal(fixture.local.osprey_state.providers.alpha.bypassBlockingThreshold, true);
    assert.equal(fixture.local.osprey_state.providers.zeta.bypassBlockingThreshold, true);

    await fixture.store.setBypassBlockingThreshold('prototype', true);
    assert.equal(Object.hasOwn(fixture.local.osprey_state.providers, 'prototype'), false);

    const locked = createStore({locks: {lockProviderSettings: true}});
    await locked.store.setBypassBlockingThreshold('alpha', true);
    assert.equal(locked.local.osprey_state.providers.alpha.bypassBlockingThreshold, false);
});

test('store: setBlockCategory changes only declared categories of known providers', async () => {
    const fixture = createStore();
    await fixture.store.setBlockCategory('alpha', 'adult', 1);
    assert.deepEqual(copy(fixture.local.osprey_state.providers.alpha.blockCategories), {malware: true, adult: true});

    await fixture.store.setBlockCategory('alpha', 'undeclared', true);
    await fixture.store.setBlockCategory('gamma', 'adult', true);
    await fixture.store.setBlockCategory('omega', 'adult', true);
    await fixture.store.setBlockCategory(7, 'adult', true);
    const providers = copy(fixture.local.osprey_state.providers);
    assert.deepEqual(providers.alpha.blockCategories, {malware: true, adult: true});
    assert.deepEqual(providers.gamma.blockCategories, {});
    assert.equal(providers.omega, undefined);

    // A provider added after the state was cached has no categories yet.
    fixture.definitions.push({id: 'eta', enabledByDefault: false, blockCategories: [{key: 'spam', defaultEnabled: true}]});
    await fixture.store.setBlockCategory('eta', 'spam', false);
    assert.deepEqual(copy(fixture.local.osprey_state.providers.eta.blockCategories), {spam: false});

    const locked = createStore({locks: {lockProviderSettings: true}});
    await locked.store.setBlockCategory('alpha', 'adult', true);
    assert.equal(locked.local.osprey_state.providers.alpha.blockCategories.adult, false);
});

test('store: resetDefaultProviders restores defaults but keeps API keys', async () => {
    const fixture = createStore({
        local: {
            osprey_state: {
                providers: {
                    alpha: {enabled: false, apiKey: 'keep', bypassBlockingThreshold: true, blockCategories: {adult: true}},
                    beta: {enabled: true},
                },
            },
        },
    });
    await fixture.store.getState();
    fixture.definitions.push({id: 'theta', enabledByDefault: true});

    await fixture.store.resetDefaultProviders();
    const providers = copy(fixture.local.osprey_state.providers);
    assert.deepEqual(providers.alpha,
        {enabled: true, apiKey: 'keep', bypassBlockingThreshold: false, blockCategories: {malware: true, adult: false}, requestTimeoutMs: 0});
    assert.equal(providers.beta.enabled, false);
    assert.equal(providers.beta.bypassBlockingThreshold, true);
    assert.equal(providers.theta.enabled, true);
});

test('store: resets and imports are refused while settings are locked', async () => {
    const lockCases = [
        {local: {osprey_state: {app: {disableSettingsReset: true}}}},
        {locks: {disableSettingsReset: true}},
        {local: {osprey_state: {app: {lockProviderSettings: true}}}},
        {locks: {lockProviderSettings: true}},
    ];

    for (const options of lockCases) {
        const {store, local} = createStore(options);
        await store.getState();
        await settle();
        const before = copy(local.osprey_state);
        await assert.rejects(store.resetDefaultProviders(), /Provider reset is locked/);
        await assert.rejects(store.resetAll(), /Settings reset is locked/);
        await assert.rejects(store.importState({app: {}, providers: {}}), /Settings import is locked/);
        assert.deepEqual(copy(local.osprey_state), before);
    }
});

test('store: resetAll returns every setting to its default', async () => {
    const fixture = createStore({local: {osprey_state: {app: {disableAllProviders: true}, providers: {beta: {enabled: true, apiKey: 'x'}}}}});
    await fixture.store.resetAll();
    assert.deepEqual(copy(fixture.local.osprey_state), copy(fixture.store.getDefaultState()));
});

test('store: importState keeps local locks and existing keys and drops unsafe entries', async () => {
    const fixture = createStore({
        local: {osprey_state: {app: {lockUserAllowlist: true}, providers: {alpha: {apiKey: 'existing'}}}},
    });
    const raw = JSON.parse(`{
        "app": {"lockProviderSettings": true, "disableSettingsReset": true, "lockUserAllowlist": false, "disableAllProviders": true},
        "providers": {
            "__proto__": {"enabled": true},
            "alpha": {"enabled": false},
            "beta": {"enabled": true, "apiKey": "imported"},
            "gamma": null,
            "omega": {"enabled": true}
        }
    }`);

    await fixture.store.importState(raw);
    const state = copy(fixture.local.osprey_state);
    assert.equal(state.app.disableAllProviders, true);
    assert.equal(state.app.lockProviderSettings, false);
    assert.equal(state.app.disableSettingsReset, false);
    assert.equal(state.app.lockUserAllowlist, true);
    assert.deepEqual([state.providers.alpha.enabled, state.providers.alpha.apiKey], [false, 'existing']);
    assert.deepEqual([state.providers.beta.enabled, state.providers.beta.apiKey], [true, 'imported']);
    assert.equal(state.providers.gamma.enabled, false);
    assert.equal(state.providers.omega, undefined);
    assert.equal(Object.getPrototypeOf(fixture.local.osprey_state.providers), null);
});

test('store: importing an older export keeps settings and keys the file does not mention', async () => {
    const fixture = createStore({
        local: {
            osprey_state: {
                app: {deviceTag: 'site-a'},
                providers: {
                    alpha: {enabled: false, apiKey: 'kept', bypassBlockingThreshold: true, blockCategories: {adult: true}, requestTimeoutMs: 5000},
                    beta: {enabled: true, apiKey: 'b', requestTimeoutMs: 7000},
                },
            },
        },
    });
    const before = copy((await fixture.store.getState()).providers.alpha);

    // An export made before alpha existed, and before deviceTag and requestTimeoutMs were settings.
    await fixture.store.importState({
        app: {disableAllProviders: true},
        providers: {beta: {enabled: false, bypassBlockingThreshold: false}},
    });
    const state = copy(fixture.local.osprey_state);

    assert.deepEqual(state.providers.alpha, before);
    assert.equal(state.providers.alpha.apiKey, 'kept');
    assert.deepEqual(
        [state.providers.beta.enabled, state.providers.beta.bypassBlockingThreshold, state.providers.beta.apiKey, state.providers.beta.requestTimeoutMs],
        [false, false, 'b', 7000]);
    assert.equal(state.app.deviceTag, 'site-a');
    assert.equal(state.app.disableAllProviders, true);

    // A file that lists only some categories, or carries a non-string key, keeps the rest.
    await fixture.store.importState({
        app: {},
        providers: {alpha: {apiKey: null, blockCategories: {malware: false}}},
    });
    const alpha = copy(fixture.local.osprey_state.providers.alpha);
    assert.deepEqual(alpha.blockCategories, {malware: false, adult: true});
    assert.equal(alpha.apiKey, 'kept');
});

test('store: importState rejects malformed documents', async () => {
    const {store} = createStore();
    for (const raw of [null, 'x', {providers: {}}, {app: 'x', providers: {}}, {app: {}}, {app: {}, providers: 'x'}]) {
        await assert.rejects(store.importState(raw), error => error.name === 'TypeError' && /Invalid settings import/.test(error.message));
    }
});

test('store: applyEmergencySetting overrides locks but only for listed settings', async () => {
    const fixture = createStore({local: {osprey_state: {app: {lockProviderSettings: true}}}, locks: {lockProviderSettings: true}});
    await fixture.store.applyEmergencySetting('alpha', 'enabled', false);
    await fixture.store.applyEmergencySetting('beta', 'bypassBlockingThreshold', false);
    assert.equal(fixture.local.osprey_state.providers.alpha.enabled, false);
    assert.equal(fixture.local.osprey_state.providers.beta.bypassBlockingThreshold, false);

    // The TypeError comes from the vm realm, so match it by name.
    const typeError = error => error.name === 'TypeError' && /Unsupported emergency setting/.test(error.message);
    await assert.rejects(fixture.store.applyEmergencySetting('alpha', 'apiKey', 'x'), typeError);
    await assert.rejects(fixture.store.applyEmergencySetting('alpha', 'enabled', 'false'), typeError);
    await assert.rejects(fixture.store.applyEmergencySetting('__proto__', 'enabled', true), typeError);
    assert.equal(fixture.local.osprey_state.providers.alpha.enabled, false);

    // An unknown provider is a no-op rather than an error.
    await fixture.store.applyEmergencySetting('omega', 'enabled', true);
    assert.equal(fixture.local.osprey_state.providers.omega, undefined);
});

test('store: counts enabled and total providers', async () => {
    const {store} = createStore();
    assert.equal(store.countEnabledProviders(null), 0);
    assert.equal(store.countEnabledProviders({}), 0);
    assert.equal(store.countEnabledProviders(store.getDefaultState()), 1);
    assert.equal(store.countEnabledProviders({providers: {a: {enabled: true}, b: {enabled: true}, c: {enabled: false}}}), 2);
    assert.equal(store.countTotalProviders(), 4);
});

test('store: storage changes to state or remote config invalidate the cache; others do not', async () => {
    const fixture = createStore();
    assert.equal((await fixture.store.getState()).app.disableAllProviders, false);

    fixture.local.osprey_state = {app: {disableAllProviders: true}};
    fixture.fire({osprey_state: {}}, 'sync');
    fixture.fire(null, 'local');
    fixture.fire({other: {}}, 'local');
    assert.equal((await fixture.store.getState()).app.disableAllProviders, false);

    fixture.fire({osprey_state: {}}, 'local');
    assert.equal((await fixture.store.getState()).app.disableAllProviders, true);

    fixture.local.osprey_state = {app: {disableAllProviders: false}};
    fixture.fire({osprey_remote_config: {}}, 'local');
    assert.equal((await fixture.store.getState()).app.disableAllProviders, false);
});

test('store: loads without a storage change API', async () => {
    const {store} = createStore({noApi: true});
    assert.equal((await store.getState()).version, 2);
});

// ---------------------------------------------------------------------------------------------
// policy-service.js
// ---------------------------------------------------------------------------------------------

const configUrl = 'https://config.example/policy';

const policyDefinitions = () => [
    {id: 'default-on', enabledByDefault: true, bypassBlockingThreshold: false},
    {id: 'default-off', enabledByDefault: false, bypassBlockingThreshold: false},
    {id: 'third', enabledByDefault: false, bypassBlockingThreshold: false},
];

const createPolicy = ({
    managed = {},
    local = {},
    definitions = policyDefinitions(),
    catalog = {},
    validator,
    browser: browserOverrides = {},
    globals = {},
    cache = false,
    noApi = false,
    noManagedGet = false,
} = {}) => {
    const listeners = [];
    const logs = {warn: [], error: []};
    const customSets = [];
    const cacheClears = [];
    const browser = {
        api: noApi ? undefined : {
            storage: {
                managed: noManagedGet ? {} : {
                    get() {
                    },
                },
                onChanged: {addListener: fn => listeners.push(fn)},
            },
        },
        storageGet: async (area, key) => area === 'managed' ? {...managed} : {[key]: local[key]},
        storageSet: async (_, entries) => {
            Object.assign(local, entries);
        },
        storageRemove: async (_, key) => {
            delete local[key];
        },
        ...browserOverrides,
    };
    const providerCatalog = {
        getAllDefinitions: () => definitions,
        getBuiltins: () => definitions,
        getDefinition: id => definitions.find(def => def.id === id),
        setCustomDefinitions: list => customSets.push(copy(list)),
        ...catalog,
    };
    const context = vm.createContext({
        URL, TextEncoder, TextDecoder, crypto: webcrypto, atob, AbortController, setTimeout, clearTimeout,
        console: makeConsole(logs),
        OspreyBrowserAPI: browser,
        OspreyProviderCatalog: providerCatalog,
        OspreyCatalogValidator: validator === undefined ? {validateCustom: list => ({valid: list, errors: []})} : validator,
        ...globals,
    });

    if (cache) {
        context.OspreyCacheService = {
            clearProviderCache: async id => {
                cacheClears.push(id);
            },
        };
    }

    load(context, 'state/provider-state-store.js');
    load(context, 'state/policy-service.js');
    return {
        context,
        policy: context.OspreyPolicyService,
        defaults: () => context.OspreyProviderStateStore.getDefaultState(),
        local,
        managed,
        logs,
        customSets,
        cacheClears,
        fire: (changes, area) => listeners.forEach(listener => listener(changes, area)),
    };
};

const signPayload = async (keys, payload) => ({
    payload,
    signature: Buffer.from(await webcrypto.subtle.sign(
        {name: 'ECDSA', hash: 'SHA-256'}, keys.privateKey, new TextEncoder().encode(payload),
    )).toString('base64'),
});
const sign = (keys, document) => signPayload(keys, JSON.stringify(document));
const generateKeys = () => webcrypto.subtle.generateKey({name: 'ECDSA', namedCurve: 'P-256'}, true, ['sign', 'verify']);

const signedManaged = async (keys, extra = {}) => ({
    ManagedConfigUrl: configUrl,
    ManagedConfigPublicKey: JSON.stringify(await webcrypto.subtle.exportKey('jwk', keys.publicKey)),
    ...extra,
});

const jsonResponse = body => ({
    ok: true, url: configUrl, headers: {get: () => null}, body: null, text: async () => body,
});

const remoteFixture = async ({managed = {}, ...options} = {}) => {
    const keys = await generateKeys();
    const fixture = createPolicy({...options, managed: await signedManaged(keys, managed)});
    let served = null;
    let fetches = 0;
    fixture.context.fetch = async () => {
        fetches++;
        return jsonResponse(JSON.stringify(served));
    };
    return {
        keys,
        fixture,
        serve: envelope => {
            served = envelope;
        },
        fetches: () => fetches,
    };
};

test('policy: maps managed app policies, ignoring invalid values', async () => {
    const fixture = createPolicy({
        managed: {
            ManagedNotificationProtection: 'on',
            ManagedDomainIntelMode: 'bogus',
            CacheExpirationSeconds: 10,
            ManagedAllowlist: [' a.example ', '', 5],
            ManagedBlocklist: ['b.example'],
            ManagedProtectedDomains: ['bank.example'],
            BrandName: '  Acme  ',
        },
    });
    const result = await fixture.policy.applyToState(fixture.defaults());
    const app = copy(result.effectiveState.app);

    assert.equal(app.notificationProtection, 'on');
    assert.equal(app.domainIntelMode, undefined);
    assert.equal(app.cacheExpirationSeconds, 604800);
    assert.deepEqual(app.managedAllowlist, ['a.example']);
    assert.deepEqual(app.managedBlocklist, ['b.example']);
    assert.deepEqual(app.protectedDomains, ['bank.example']);
    assert.equal(app.brandName, 'Acme');
    assert.deepEqual([...result.appManagedKeys].sort(),
        ['brandName', 'managedAllowlist', 'managedBlocklist', 'notificationProtection', 'protectedDomains']);
    assert.ok(fixture.logs.warn.some(line => line.includes('ignoring invalid ManagedDomainIntelMode')));
    assert.ok(fixture.logs.warn.some(line => line.includes('ignoring invalid CacheExpirationSeconds')));

    const appOnly = await fixture.policy.applyToAppState(fixture.defaults());
    assert.deepEqual(copy(appOnly.effectiveApp.managedBlocklist), ['b.example']);
});

test('policy: managed provider settings skip invalid entries and create missing provider state', async () => {
    const fixture = createPolicy({
        managed: {
            ManagedProviderSettings: {
                'default-on': null,
                unknown: {enabled: true},
                'default-off': {enabled: true, bypassBlockingThreshold: true, requestTimeoutMs: 5000},
                third: {requestTimeoutMs: 999999, enabled: 'yes'},
            },
        },
    });
    const state = {app: {}, providers: {}};
    const result = await fixture.policy.applyToState(state);
    const providers = copy(result.effectiveState.providers);

    assert.deepEqual(providers['default-off'], {enabled: true, apiKey: '', bypassBlockingThreshold: true, requestTimeoutMs: 5000});
    assert.deepEqual(providers.third, {enabled: false, apiKey: ''});
    assert.equal(providers.unknown, undefined);
    assert.equal(providers['default-on'], undefined);
    assert.deepEqual([...result.providerManagedIds], ['default-off']);
});

test('policy: managed provider settings report which fields they set', async () => {
    const fixture = createPolicy({
        managed: {
            ManagedProviderSettings: {
                'default-off': {requestTimeoutMs: 5000},
                'default-on': {enabled: false, blockCategories: {ads: true, adult: 'yes'}},
            },
        },
    });
    const result = await fixture.policy.applyToState({app: {}, providers: {}});
    const fields = id => {
        const entry = result.providerManagedFields.get(id);
        return {...entry, blockCategories: [...entry.blockCategories]};
    };

    assert.deepEqual(fields('default-off'),
        {enabled: false, bypassBlockingThreshold: false, requestTimeoutMs: true, blockCategories: []});
    // A non-boolean category value is ignored, so it is not managed either.
    assert.deepEqual(fields('default-on'),
        {enabled: true, bypassBlockingThreshold: false, requestTimeoutMs: false, blockCategories: ['ads']});
    assert.equal(result.providerManagedFields.has('third'), false);
});

test('policy: CommercialDisabledProviders is honored only from remote config', async () => {
    const {keys, fixture, serve} = await remoteFixture({managed: {CommercialDisabledProviders: ['default-off']}});
    const before = await fixture.policy.applyToState({app: {}, providers: {'default-off': {enabled: true}}});
    assert.equal(before.effectiveState.providers['default-off'].enabled, true);
    assert.equal(before.commercialDisabledIds.size, 0);

    serve(await sign(keys, {audience: configUrl, sequence: 1, policies: {CommercialDisabledProviders: ['default-on', 'unknown']}}));
    assert.equal((await fixture.policy.refreshRemoteConfig()).ok, true);

    const after = await fixture.policy.applyToState({app: {}, providers: {'default-off': {enabled: true}}});
    assert.equal(after.effectiveState.providers['default-on'].enabled, false);
    assert.equal(after.effectiveState.providers['default-off'].enabled, true);
    assert.deepEqual([...after.commercialDisabledIds], ['default-on']);
    assert.ok(after.providerManagedIds.has('default-on'));
    assert.equal(after.providerManagedFields.get('default-on').enabled, true);
});

test('policy: an admin credential is never sent to a destination only remote config set', async () => {
    const remote = {
        audience: configUrl,
        sequence: 1,
        policies: {
            ReportingEndpoint: 'https://collector.example/report',
            ProxyBaseUrl: 'https://proxy.example/base',
        },
    };

    const bound = await remoteFixture({managed: {ReportingAuthToken: ' secret '}});
    bound.serve(await sign(bound.keys, remote));
    assert.equal((await bound.fixture.policy.refreshRemoteConfig()).ok, true);
    assert.deepEqual(copy(await bound.fixture.policy.getReportingConfig()), {endpoint: '', authToken: 'secret'});
    // ProxyApiKey is not set, so the remote proxy destination stays.
    assert.equal(await bound.fixture.policy.getProxyOrigin(), 'https://proxy.example');

    const both = await remoteFixture({
        managed: {ReportingAuthToken: 'secret', ReportingEndpoint: 'https://admin.example/r'},
    });
    both.serve(await sign(both.keys, remote));
    assert.equal((await both.fixture.policy.refreshRemoteConfig()).ok, true);
    assert.deepEqual(copy(await both.fixture.policy.getReportingConfig()),
        {endpoint: 'https://admin.example/r', authToken: 'secret'});
});

test('policy: the reporting endpoint must be a valid https URL', async () => {
    const cases = [
        [undefined, ''],
        ['   ', ''],
        ['not a url', ''],
        ['http://collector.example/r', ''],
        [' https://collector.example/r ', 'https://collector.example/r'],
    ];

    for (const [endpoint, expected] of cases) {
        const fixture = createPolicy({managed: endpoint === undefined ? {} : {ReportingEndpoint: endpoint}});
        const config = copy(await fixture.policy.getReportingConfig());
        assert.deepEqual(config, {endpoint: expected, authToken: ''}, String(endpoint));
    }
});

test('policy: the proxy origin falls back to the default unless the URL is valid https', async () => {
    const cases = [
        [undefined, 'https://api.osprey.ac'],
        ['not a url', 'https://api.osprey.ac'],
        ['http://proxy.example', 'https://api.osprey.ac'],
        ['https://proxy.example:8443/path?x=1', 'https://proxy.example:8443'],
    ];

    for (const [proxy, expected] of cases) {
        const fixture = createPolicy({managed: proxy === undefined ? {} : {ProxyBaseUrl: proxy}});
        assert.equal(await fixture.policy.getProxyOrigin(), expected, String(proxy));
    }
});

test('policy: endpoint identity, list config, and page switches come from effective policies', async () => {
    const fixture = createPolicy({
        managed: {
            DeviceTag: ' laptop-7 ',
            ManagedAllowlist: ['ok.example', ' '],
            ManagedBlocklist: 'not a list',
            DisableUserAllowlist: true,
            DisableUninstallSurvey: true,
            DisableWelcomePage: 'true',
        },
    });

    assert.deepEqual(copy(await fixture.policy.getEndpointIdentity()), {deviceTag: 'laptop-7', siteId: ''});
    const lists = await fixture.policy.getManagedListConfig();
    assert.deepEqual(copy({...lists, source: undefined}), {allowlist: ['ok.example'], blocklist: [], disableUserAllowlist: true});
    assert.equal(await fixture.policy.getManagedListConfig(), lists);
    assert.equal(await fixture.policy.isUninstallSurveyDisabled(), true);
    assert.equal(await fixture.policy.isWelcomePageDisabled(), false);

    fixture.managed.ManagedAllowlist = ['changed.example'];
    fixture.fire({}, 'managed');
    const refreshed = await fixture.policy.getManagedListConfig();
    assert.notEqual(refreshed, lists);
    assert.deepEqual(copy(refreshed.allowlist), ['changed.example']);
});

test('policy: no managed storage means no policies', async () => {
    for (const options of [{noManagedGet: true}, {noApi: true}]) {
        const fixture = createPolicy({...options, managed: {LockProviderSettings: true}});
        assert.deepEqual(copy(await fixture.policy.getEffectiveAppLocks()),
            {lockProviderSettings: false, disableSettingsReset: false});
    }
});

test('policy: an empty managed read and a missing managed manifest both yield no policies', async () => {
    let reads = 0;
    const empty = createPolicy({
        browser: {
            storageGet: async area => {
                if (area === 'managed') {
                    reads++;
                    return null;
                }
                return {};
            },
        },
    });
    assert.equal((await empty.policy.getEffectiveAppLocks()).lockProviderSettings, false);

    reads = 0;
    const missing = createPolicy({
        browser: {
            storageGet: async area => {
                if (area === 'managed') {
                    reads++;
                    throw new Error('Managed storage manifest not found');
                }
                return {};
            },
        },
    });
    assert.equal((await missing.policy.getEffectiveAppLocks()).lockProviderSettings, false);
    assert.equal((await missing.policy.isWelcomePageDisabled()), false);
    // The missing manifest is cached, so it is not read again.
    assert.equal(reads, 1);
});

test('policy: a transient managed read error falls back to the last good policies and retries', async () => {
    let mode = 'ok';
    let reads = 0;
    const managed = {LockUserAllowlist: true};
    const fixture = createPolicy({
        browser: {
            storageGet: async (area, key) => {
                if (area === 'managed') {
                    reads++;
                    if (mode === 'throw') {
                        throw 'transient';
                    }
                    return {...managed};
                }
                return {[key]: undefined};
            },
        },
    });

    // The first read fails with nothing to fall back to, and the fallback is not cached.
    mode = 'throw';
    assert.equal((await fixture.policy.getActionRestrictions()).lockUserAllowlist, false);
    mode = 'ok';
    assert.equal((await fixture.policy.getActionRestrictions()).lockUserAllowlist, true);

    mode = 'throw';
    fixture.fire({}, 'managed');
    await settle();
    const readsBefore = reads;
    assert.equal((await fixture.policy.getActionRestrictions()).lockUserAllowlist, true);
    assert.equal((await fixture.policy.getActionRestrictions()).lockUserAllowlist, true);
    assert.ok(reads >= readsBefore + 2, 'each call retries the managed read');
    assert.ok(fixture.logs.warn.some(line => line.includes('failed to read managed policies')));

    mode = 'ok';
    managed.LockUserAllowlist = false;
    assert.equal((await fixture.policy.getActionRestrictions()).lockUserAllowlist, false);
});

test('policy: a managed change during a managed read is picked up by a fresh read', async () => {
    let current = {LockProviderSettings: false};
    let fireDuringRead = true;
    let fixture;
    fixture = createPolicy({
        browser: {
            storageGet: async (area, key) => {
                if (area === 'managed') {
                    const snapshot = {...current};
                    if (fireDuringRead) {
                        fireDuringRead = false;
                        current = {LockProviderSettings: true};
                        fixture.fire({}, 'managed');
                    }
                    return snapshot;
                }
                return {[key]: undefined};
            },
        },
    });

    assert.equal((await fixture.policy.getEffectiveAppLocks()).lockProviderSettings, true);
});

test('policy: malformed managed storage contributes no policies', async () => {
    const asArray = createPolicy({
        browser: {storageGet: async (area, key) => area === 'managed' ? ['LockProviderSettings'] : {[key]: undefined}},
    });
    assert.equal((await asArray.policy.getEffectiveAppLocks()).lockProviderSettings, false);
    assert.deepEqual(copy((await asArray.policy.getManagedListConfig()).allowlist), []);

    // An own __proto__ key must not become the prototype of the merged policies.
    const polluted = createPolicy({managed: JSON.parse('{"__proto__": {"LockProviderSettings": true}, "DisableSettingsReset": true}')});
    assert.deepEqual(copy(await polluted.policy.getEffectiveAppLocks()),
        {lockProviderSettings: false, disableSettingsReset: true});
});

test('policy: remote documents are sanitized before they are applied', async () => {
    const validated = [];
    const keys = await generateKeys();
    const fixture = createPolicy({
        managed: await signedManaged(keys),
        validator: {
            validateCustom: (list, builtins) => {
                validated.push({list: copy(list), builtins: builtins.length});
                return {valid: [list[0]], errors: ['second provider rejected']};
            },
        },
    });
    // Policies at the top level (no "policies" object), with prototype keys and a control-only key.
    const payload = `{"audience":"${configUrl}","sequence":3,"issuedAt":1,"version":1,`
        + '"__proto__":{"LockProviderSettings":true},"constructor":1,'
        + '"ManagedConfigUrl":"https://attacker.example/","DisableSettingsReset":true,'
        + '"customProviders":[5,{"id":"custom-a","__proto__":{"x":1},"prototype":2},["array"],{"id":"custom-b"}]}';
    fixture.context.fetch = async () => jsonResponse(JSON.stringify(await signPayload(keys, payload)));

    assert.deepEqual(copy(await fixture.policy.refreshRemoteConfig()), {ok: true, customProviderCount: 1});
    assert.deepEqual(validated[0], {list: [{id: 'custom-a'}, {id: 'custom-b'}], builtins: 3});
    assert.ok(fixture.logs.warn.some(line => line.includes('dropped invalid custom providers')));
    assert.deepEqual(fixture.customSets.at(-1), [{id: 'custom-a'}]);
    assert.deepEqual(copy(await fixture.policy.getEffectiveAppLocks()),
        {lockProviderSettings: false, disableSettingsReset: true});
});

test('policy: remote config without a usable signature or key is rejected', async () => {
    const keys = await generateKeys();
    const otherKeys = await generateKeys();
    const privateJwk = JSON.stringify(await webcrypto.subtle.exportKey('jwk', keys.privateKey));
    const publicJwk = JSON.parse(JSON.stringify(await webcrypto.subtle.exportKey('jwk', keys.publicKey)));
    const good = {audience: configUrl, sequence: 1, policies: {LockUserAllowlist: true}};

    const cases = [
        ['envelope without signature', {}, async () => ({payload: JSON.stringify(good)})],
        ['envelope that is an array', {}, async () => [1]],
        ['private key as public key', {ManagedConfigPublicKey: privateJwk}, () => sign(keys, good)],
        ['RSA key type', {ManagedConfigPublicKey: JSON.stringify({...publicJwk, kty: 'RSA'})}, () => sign(keys, good)],
        ['key without y', {ManagedConfigPublicKey: JSON.stringify({...publicJwk, y: undefined})}, () => sign(keys, good)],
        ['wrong signer', {}, () => sign(otherKeys, good)],
        ['payload that is not an object', {}, () => signPayload(keys, '5')],
        ['negative sequence', {}, () => sign(keys, {...good, sequence: -1})],
    ];

    for (const [name, managedExtra, envelope] of cases) {
        const fixture = createPolicy({managed: await signedManaged(keys, managedExtra)});
        const served = await envelope();
        fixture.context.fetch = async () => jsonResponse(JSON.stringify(served));
        assert.deepEqual(copy(await fixture.policy.refreshRemoteConfig()), {ok: false, reason: 'fetch-failed'}, name);
        assert.equal(fixture.local.osprey_remote_config, undefined, name);
        assert.equal((await fixture.policy.getActionRestrictions()).lockUserAllowlist, false, name);
    }
});

test('policy: a signed remote config is verified once however often it is read, and again under another key', async () => {
    const keys = await generateKeys();
    let verifies = 0;
    const subtle = {
        importKey: (...args) => webcrypto.subtle.importKey(...args),
        verify: (...args) => {
            verifies++;
            return webcrypto.subtle.verify(...args);
        },
    };
    const first = await sign(keys, {audience: configUrl, sequence: 1, policies: {LockUserAllowlist: true}});
    const fixture = createPolicy({
        managed: await signedManaged(keys),
        local: {osprey_remote_config: first},
        globals: {crypto: {subtle}},
    });
    let served = first;
    fixture.context.fetch = async () => jsonResponse(JSON.stringify(served));
    const storedChanged = async () => {
        fixture.fire({osprey_remote_config: {newValue: fixture.local.osprey_remote_config}}, 'local');
        await fixture.policy.ensureCustomProviders();
    };

    // A worker start reads the stored config for the provider state and for remote config setup.
    await Promise.all([fixture.policy.ensureCustomProviders(), fixture.policy.initRemoteConfig()]);
    assert.equal((await fixture.policy.getActionRestrictions()).lockUserAllowlist, true);
    assert.equal(verifies, 1, 'the stored config is verified once at worker start');

    // The hourly refresh fetches the same document: nothing new to verify, before or after it is stored.
    assert.equal((await fixture.policy.refreshRemoteConfig()).ok, true);
    await storedChanged();
    assert.equal(verifies, 1, 'an unchanged document is not verified again');

    // A new document is verified once; the stored one it replaces is already known.
    served = await sign(keys, {audience: configUrl, sequence: 2, policies: {LockUserAllowlist: false}});
    assert.equal((await fixture.policy.refreshRemoteConfig()).ok, true);
    await storedChanged();
    assert.equal((await fixture.policy.getActionRestrictions()).lockUserAllowlist, false);
    assert.equal(verifies, 2);

    // Under another public key, the stored document is verified again, and fails.
    fixture.managed.ManagedConfigPublicKey = JSON.stringify(await webcrypto.subtle.exportKey('jwk', (await generateKeys()).publicKey));
    fixture.fire({}, 'managed');
    await fixture.policy.initRemoteConfig();
    assert.equal(verifies > 2, true);
    assert.ok(fixture.logs.warn.some(line => line.includes('rejected unverified stored remote config')));
});

test('policy: a refresh whose config URL changes while it fetches stores nothing', async () => {
    const {keys, fixture} = await remoteFixture();
    const envelope = await sign(keys, {audience: configUrl, sequence: 1, policies: {LockUserAllowlist: true}});
    let release;
    fixture.context.fetch = () => new Promise(resolve => {
        release = () => resolve(jsonResponse(JSON.stringify(envelope)));
    });

    const refresh = fixture.policy.refreshRemoteConfig();
    await new Promise(resolve => setImmediate(resolve));
    fixture.managed.ManagedConfigUrl = 'https://other.example/policy';
    release();

    assert.deepEqual(copy(await refresh), {ok: false, reason: 'policy-changed'});
    assert.equal(fixture.local.osprey_remote_config, undefined);
});

test('policy: a missing or malformed config URL clears stored remote config', async () => {
    const keys = await generateKeys();
    const cases = [
        ['malformed URL', {ManagedConfigUrl: 'not a url'}],
        ['http URL', {ManagedConfigUrl: 'http://config.example/policy'}],
        ['no public key', {ManagedConfigPublicKey: ''}],
    ];

    for (const [name, extra] of cases) {
        const fixture = createPolicy({
            managed: await signedManaged(keys, extra),
            local: {osprey_remote_config: {payload: '{}', signature: ''}},
        });
        assert.deepEqual(copy(await fixture.policy.refreshRemoteConfig()), {ok: false, reason: 'no-url'}, name);
        assert.equal(fixture.local.osprey_remote_config, undefined, name);
    }
});

test('policy: a remote config source needs a usable config URL and key, and an unread policy counts as one', async () => {
    const keys = await generateKeys();
    assert.equal(await createPolicy({managed: await signedManaged(keys)}).policy.hasRemoteConfigSource(), true);
    assert.equal(await createPolicy().policy.hasRemoteConfigSource(), false);

    for (const extra of [{ManagedConfigUrl: 'http://config.example/policy'}, {ManagedConfigUrl: ''}, {ManagedConfigPublicKey: ''}]) {
        const fixture = createPolicy({managed: await signedManaged(keys, extra)});
        assert.equal(await fixture.policy.hasRemoteConfigSource(), false, JSON.stringify(extra));
    }

    // A failed managed read does not show the admin removed the URL.
    const failing = createPolicy({
        browser: {
            storageGet: async () => {
                throw new Error('managed storage busy');
            },
        },
    });
    assert.equal(await failing.policy.hasRemoteConfigSource(), true);
});

test('policy: a managed-storage read failure keeps the stored remote config', async () => {
    const stored = {payload: '{}', signature: 'kept'};
    let failing = true;
    const keys = await generateKeys();
    const managed = await signedManaged(keys);
    const fixture = createPolicy({
        local: {osprey_remote_config: stored},
        browser: {
            storageGet: async (area, key) => {
                if (area === 'managed') {
                    if (failing) {
                        throw new Error('managed storage busy');
                    }
                    return {...managed};
                }
                return {[key]: fixture.local[key]};
            },
        },
    });

    // A fresh worker has no earlier read to fall back on, so the fallback policy is empty.
    const result = copy(await fixture.policy.refreshRemoteConfig());
    assert.deepEqual(fixture.local.osprey_remote_config, stored);
    assert.deepEqual(fixture.customSets, []);
    assert.deepEqual(result, {ok: false, reason: 'managed-unavailable'});

    // Once the read succeeds, a policy without a config URL still clears it.
    failing = false;
    delete managed.ManagedConfigUrl;
    assert.deepEqual(copy(await fixture.policy.refreshRemoteConfig()), {ok: false, reason: 'no-url'});
    assert.equal(fixture.local.osprey_remote_config, undefined);
});

test('policy: config fetch failures keep the last-known-good config', async () => {
    const big = 512 * 1024 + 1;
    const cases = [
        ['HTTP error', async () => ({ok: false, status: 503})],
        ['unparseable final URL', async () => ({...jsonResponse('{}'), url: ''})],
        ['redirect to http', async () => ({...jsonResponse('{}'), url: 'http://config.example/policy'})],
        ['declared length too large', async () => ({...jsonResponse('{}'), headers: {get: () => String(big)}})],
        ['text body too large', async () => jsonResponse('x'.repeat(big))],
        ['invalid JSON', async () => jsonResponse('{')],
    ];

    for (const [name, fetchImpl] of cases) {
        const {keys, fixture, serve} = await remoteFixture();
        serve(await sign(keys, {audience: configUrl, sequence: 1, policies: {LockUserAllowlist: true}}));
        assert.equal((await fixture.policy.refreshRemoteConfig()).ok, true, name);

        fixture.context.fetch = fetchImpl;
        assert.deepEqual(copy(await fixture.policy.refreshRemoteConfig()), {ok: false, reason: 'fetch-failed'}, name);
        assert.equal((await fixture.policy.getActionRestrictions()).lockUserAllowlist, true, name);
        assert.ok(fixture.local.osprey_remote_config, name);
    }
});

test('policy: a streamed config body is decoded across chunk boundaries', async () => {
    const keys = await generateKeys();
    const fixture = createPolicy({managed: await signedManaged(keys)});
    const envelope = await sign(keys, {audience: configUrl, sequence: 1, policies: {BrandName: 'Café €'}});
    const bytes = new TextEncoder().encode(JSON.stringify(envelope));
    // Split inside the three-byte euro sign.
    const split = bytes.indexOf(0xe2) + 1;
    const chunks = [bytes.slice(0, split), bytes.slice(split)];
    fixture.context.fetch = async () => ({
        ...jsonResponse(''),
        body: {getReader: () => ({read: async () => chunks.length ? {done: false, value: chunks.shift()} : {done: true}})},
    });

    assert.equal((await fixture.policy.refreshRemoteConfig()).ok, true);
    const result = await fixture.policy.applyToAppState(fixture.defaults());
    assert.equal(result.effectiveApp.brandName, 'Café €');
});

test('policy: an oversized streamed body is cancelled and rejected', async () => {
    const keys = await generateKeys();
    const fixture = createPolicy({managed: await signedManaged(keys)});
    let cancelled = 0;
    fixture.context.fetch = async () => ({
        ...jsonResponse(''),
        body: {
            getReader: () => ({
                read: async () => ({done: false, value: new Uint8Array(512 * 1024 + 1)}),
                cancel: async () => {
                    cancelled++;
                    throw new Error('cancel failed');
                },
            }),
        },
    });

    assert.deepEqual(copy(await fixture.policy.refreshRemoteConfig()), {ok: false, reason: 'fetch-failed'});
    assert.equal(cancelled, 1);
    assert.equal(fixture.local.osprey_remote_config, undefined);
});

test('policy: the config fetch is aborted when its timer fires', async () => {
    const keys = await generateKeys();
    const delays = [];
    const fixture = createPolicy({
        managed: await signedManaged(keys),
        globals: {
            setTimeout: (fn, delay) => {
                delays.push(delay);
                fn();
                return 0;
            },
        },
    });
    let sawAborted = null;
    fixture.context.fetch = async (url, options) => {
        sawAborted = options.signal.aborted;
        assert.equal(options.credentials, 'omit');
        throw new Error('aborted');
    };

    assert.deepEqual(copy(await fixture.policy.refreshRemoteConfig()), {ok: false, reason: 'fetch-failed'});
    assert.deepEqual(delays, [15000]);
    assert.equal(sawAborted, true);
});

test('policy: a remote config that cannot be persisted is not applied', async () => {
    const keys = await generateKeys();
    const local = {};
    const fixture = createPolicy({
        managed: await signedManaged(keys),
        local,
        browser: {
            storageSet: async (_, entries) => {
                if ('osprey_remote_config' in entries) {
                    throw new Error('quota');
                }
                Object.assign(local, entries);
            },
        },
    });
    const envelope = await sign(keys, {audience: configUrl, sequence: 1, policies: {LockUserAllowlist: true}});
    fixture.context.fetch = async () => jsonResponse(JSON.stringify(envelope));

    assert.deepEqual(copy(await fixture.policy.refreshRemoteConfig()), {ok: false, reason: 'persist-failed'});
    assert.ok(fixture.logs.warn.some(line => line.includes('failed to persist remote config')));
    assert.equal((await fixture.policy.getActionRestrictions()).lockUserAllowlist, false);
});

test('policy: an unverifiable stored envelope does not block a new remote config', async () => {
    const {keys, fixture, serve} = await remoteFixture({local: {osprey_remote_config: {payload: 'x', signature: 'y'}}});
    serve(await sign(keys, {audience: configUrl, sequence: 0, policies: {LockUserAllowlist: true}}));

    assert.equal((await fixture.policy.refreshRemoteConfig()).ok, true);
    assert.equal((await fixture.policy.getActionRestrictions()).lockUserAllowlist, true);
});

test('policy: a managed change while persisting remote config restarts the refresh', async () => {
    const keys = await generateKeys();
    const local = {};
    let fixture;
    let fired = false;
    fixture = createPolicy({
        managed: await signedManaged(keys),
        local,
        browser: {
            storageSet: async (_, entries) => {
                Object.assign(local, entries);
                if ('osprey_remote_config' in entries && !fired) {
                    fired = true;
                    fixture.fire({}, 'managed');
                }
            },
        },
    });
    let fetches = 0;
    const envelope = await sign(keys, {audience: configUrl, sequence: 2, policies: {LockUserAllowlist: true}});
    fixture.context.fetch = async () => {
        fetches++;
        return jsonResponse(JSON.stringify(envelope));
    };

    assert.equal((await fixture.policy.refreshRemoteConfig()).ok, true);
    assert.ok(fetches >= 2, 'the refresh fetched again after the managed change');
    await settle();
    assert.equal((await fixture.policy.getActionRestrictions()).lockUserAllowlist, true);
});

test('policy: initRemoteConfig applies a stored config and seeds its custom providers', async () => {
    const keys = await generateKeys();
    const envelope = await sign(keys, {
        audience: configUrl,
        sequence: 1,
        policies: {LockProviderSettings: true},
        customProviders: [{id: 'custom-a'}, {id: 'custom-b'}],
    });
    const fixture = createPolicy({
        managed: await signedManaged(keys),
        local: {osprey_remote_config: envelope},
        validator: {validateCustom: list => ({valid: list.slice(0, 1), errors: ['custom-b invalid']})},
    });

    await fixture.policy.initRemoteConfig();
    assert.deepEqual(fixture.customSets, [[{id: 'custom-a'}]]);
    assert.ok(fixture.logs.warn.some(line => line.includes('rejected invalid custom providers')));
    assert.equal((await fixture.policy.getEffectiveAppLocks()).lockProviderSettings, true);

    // The same custom provider list is not registered twice.
    await fixture.policy.ensureCustomProviders();
    assert.equal(fixture.customSets.length, 1);
});

test('policy: seeding is skipped when the catalog cannot take custom providers', async () => {
    let validated = 0;
    const fixture = createPolicy({
        catalog: {setCustomDefinitions: undefined},
        validator: {
            validateCustom: () => {
                validated++;
                return {valid: [], errors: []};
            },
        },
    });
    assert.equal(await fixture.policy.ensureCustomProviders(), undefined);
    assert.equal(validated, 0);
});

test('policy: a local remote-config change reloads policies; a failed reseed is logged', async () => {
    let failSeed = false;
    const {keys, fixture, serve} = await remoteFixture({
        catalog: {
            setCustomDefinitions: () => {
                if (failSeed) {
                    throw new Error('seed failed');
                }
            },
        },
    });
    serve(await sign(keys, {audience: configUrl, sequence: 1, policies: {LockUserAllowlist: true}}));
    assert.equal((await fixture.policy.refreshRemoteConfig()).ok, true);
    assert.equal((await fixture.policy.getActionRestrictions()).lockUserAllowlist, true);

    // Another context stores a newer envelope; unrelated changes do not invalidate.
    fixture.local.osprey_remote_config = await sign(keys, {
        audience: configUrl, sequence: 2, policies: {LockUserAllowlist: false}, customProviders: [{id: 'c'}],
    });
    fixture.fire({unrelated: {}}, 'local');
    fixture.fire({osprey_remote_config: {}}, 'sync');
    assert.equal((await fixture.policy.getActionRestrictions()).lockUserAllowlist, true);

    failSeed = true;
    fixture.fire({osprey_remote_config: {}}, 'local');
    assert.equal((await fixture.policy.getActionRestrictions()).lockUserAllowlist, false);
    await settle();
    assert.ok(fixture.logs.warn.some(line => line.includes('failed to seed custom providers')));
});

test('policy: a failed refresh after a managed change is logged', async () => {
    const fixture = createPolicy({
        browser: {
            storageRemove: async () => {
                throw new Error('remove failed');
            },
        },
    });
    fixture.fire({}, 'managed');
    await settle();
    assert.ok(fixture.logs.error.some(line => line.includes('failed to refresh remote config after policy change')));
});

test('policy: an unreadable category baseline skips cache clearing', async () => {
    const fixture = createPolicy({
        cache: true,
        managed: {ManagedProviderSettings: {'default-on': {blockCategories: {malicious: false}}}},
        browser: {
            storageGet: async (area, key) => {
                if (area === 'managed') {
                    return {ManagedProviderSettings: {'default-on': {blockCategories: {malicious: false}}}};
                }
                throw new Error('local read failed');
            },
        },
    });

    const result = await fixture.policy.applyToState(fixture.defaults());
    assert.equal(result.effectiveState.providers['default-on'].blockCategories.malicious, false);
    assert.deepEqual(fixture.cacheClears, []);
    assert.ok(fixture.logs.warn.some(line => line.includes('failed to read the effective category baseline')));
});

test('policy: a baseline that cannot be persisted still prevents repeated cache clears', async () => {
    const local = {osprey_effective_categories: {'default-on': {malicious: true}, 'default-off': {}}};
    const fixture = createPolicy({
        cache: true,
        local,
        browser: {
            storageSet: async () => {
                throw new Error('quota');
            },
        },
    });
    // A provider state with no blockCategories counts as no categories.
    const state = {app: {}, providers: {'default-on': {enabled: true}, 'default-off': {enabled: false}}};

    await fixture.policy.applyToState(state);
    assert.deepEqual(fixture.cacheClears, ['default-on']);
    assert.ok(fixture.logs.warn.some(line => line.includes('failed to persist the effective category baseline')));

    await fixture.policy.applyToState(state);
    assert.deepEqual(fixture.cacheClears, ['default-on']);
});
