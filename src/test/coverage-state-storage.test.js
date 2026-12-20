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

// Copies a value out of the vm realm (and drops undefined fields, as IndexedDB's structured clone keeps
// them but the assertions here do not care about them).
const plain = value => (value === undefined ? undefined : JSON.parse(JSON.stringify(value)));
const settle = async (rounds = 12) => {
    for (let i = 0; i < rounds; i++) {
        await new Promise(resolve => setImmediate(resolve));
    }
};

const T0 = 1_700_000_000_000;
const DAY = 24 * 60 * 60 * 1000;
const metaKey = 'osprey_cache';
const shardKey = id => `osprey_cache::p::${id}`;
const bucketKeyPattern = /^osprey_cache::b\d+::(.*)$/;

// Bucket records holding the provider's entries, in either layout's records.
const providerBuckets = (records, id) => Array.from(records)
    .filter(([key]) => key.match(bucketKeyPattern)?.[1] === id)
    .map(([, value]) => value);

// The provider's stored entries in the old one-record layout or merged from its buckets; undefined
// when nothing is stored for it and the index does not name it.
const storedProvider = (records, id) => {
    if (records.has(shardKey(id))) {
        return records.get(shardKey(id));
    }

    const buckets = providerBuckets(records, id);

    if (buckets.length === 0 && !records.get(metaKey)?.providerIds?.includes(id)) {
        return undefined;
    }
    return {
        allowed: Object.assign({}, ...buckets.map(bucket => bucket.allowed)),
        blocked: Object.assign({}, ...buckets.map(bucket => bucket.blocked)),
    };
};
const hasStoredProvider = (records, id) => storedProvider(records, id) !== undefined;
const logKey = 'osprey_event_log';

// Timers the test fires by hand, so backoff delays can be read and long waits skipped.
const createTimers = () => {
    let nextId = 1;
    const pending = new Map();
    const fired = [];
    return {
        setTimeout: (fn, ms = 0) => {
            const id = nextId++;
            pending.set(id, {fn, ms});
            return id;
        },
        clearTimeout: id => {
            pending.delete(id);
        },
        delays: () => Array.from(pending.values(), timer => timer.ms).sort((a, b) => a - b),
        fired,
        fire(predicate = () => true) {
            const due = Array.from(pending).filter(([, timer]) => predicate(timer.ms));

            for (const [id, timer] of due) {
                if (pending.delete(id)) {
                    fired.push(timer.ms);
                    timer.fn();
                }
            }
            return due.length;
        },
    };
};

// Settles the operation, firing every pending timer (retry sleeps, abort timeouts) whenever it stalls.
const drive = async (promise, timers) => {
    let done = false;
    const tracked = promise.finally(() => {
        done = true;
    });

    for (let i = 0; i < 50 && !done; i++) {
        await settle();

        if (!done) {
            timers.fire();
        }
    }

    assert.equal(done, true, 'operation did not settle');
    return tracked;
};

// A fake IndexedDB with one 'kv' store whose opens and transactions can be made to fail.
const createFakeIdb = ({records = new Map(), upgrade = false, hasStore = true} = {}) => {
    const ctl = {
        records, upgrade, hasStore,
        opens: [], openFailures: [], txFailures: [], createdStores: [], dbs: [], modes: [], puts: [], gets: [],
        lastOpenError: null,
    };

    const makeDb = () => {
        const db = {
            closed: false,
            objectStoreNames: {contains: name => ctl.hasStore && name === 'kv'},
            createObjectStore: name => {
                ctl.createdStores.push(name);
            },
            close: () => {
                db.closed = true;
            },
            transaction: (storeName, mode) => {
                assert.equal(storeName, 'kv');
                ctl.modes.push(mode);
                const index = ctl.txFailures.findIndex(failure => failure.mode === mode);
                const failure = index === -1 ? null : ctl.txFailures.splice(index, 1)[0];
                const tx = {
                    error: failure?.error ?? null,
                    objectStore: () => ({
                        get: key => {
                            ctl.gets.push(key);
                            const request = {result: records.has(key) ? plain(records.get(key)) : undefined};
                            queueMicrotask(() => request.onsuccess?.());
                            return request;
                        },
                        put: (value, key) => {
                            if (!failure) {
                                records.set(key, plain(value));
                                ctl.puts.push([key, plain(value)]);
                            }
                        },
                        delete: key => {
                            if (!failure) {
                                records.delete(key);
                            }
                        },
                    }),
                };

                setImmediate(() => {
                    if (!failure) {
                        tx.oncomplete?.();
                    } else if (failure.kind === 'abort') {
                        tx.onabort?.();
                    } else {
                        tx.onerror?.();
                    }
                });
                return tx;
            },
        };
        return db;
    };

    const indexedDB = {
        open: (name, version) => {
            ctl.opens.push([name, version]);
            const request = {};
            const failure = ctl.openFailures.shift();

            queueMicrotask(() => {
                if (failure === 'error') {
                    request.error = new Error('open failed');
                    ctl.lastOpenError = request.error;
                    request.onerror();
                    return;
                }

                if (failure === 'blocked') {
                    request.onblocked();
                    return;
                }

                const db = makeDb();
                ctl.dbs.push(db);
                request.result = db;

                if (ctl.upgrade) {
                    request.onupgradeneeded();
                }

                request.onsuccess();
            });
            return request;
        },
    };
    return {indexedDB, ctl};
};

const createConsole = () => {
    const logs = {error: [], warn: []};
    return {
        logs,
        console: {
            error: (...args) => logs.error.push(args),
            warn: (...args) => logs.warn.push(args),
            info() {
            },
            debug() {
            },
            log() {
            },
        },
    };
};

// ---------------------------------------------------------------------------------------------------------
// state/cache-service.js
// ---------------------------------------------------------------------------------------------------------

const createCache = ({
    records = new Map(), idb = {}, openFailures = [], txFailures = [], local = {}, storage = {},
    managed = null, restrictions = {}, policy = true, notification, wrapUrlService,
} = {}) => {
    const fake = createFakeIdb({records, ...idb});
    fake.ctl.openFailures.push(...openFailures);
    fake.ctl.txFailures.push(...txFailures);
    const timers = createTimers();
    const clock = {now: T0};
    const {logs, console} = createConsole();
    const intervals = [];
    const localStore = new Map(Object.entries(local));
    const storageCalls = [];

    const browserAPI = {
        storageGet: async (area, keys) => {
            storageCalls.push(['get', area, plain(keys)]);

            if (storage.get) {
                return storage.get(keys);
            }

            const out = {};

            for (const key of Array.isArray(keys) ? keys : [keys]) {
                if (localStore.has(key)) {
                    out[key] = localStore.get(key);
                }
            }
            return out;
        },
        storageRemove: async (area, keys) => {
            storageCalls.push(['remove', area, plain(keys)]);

            if (storage.remove) {
                return storage.remove(keys);
            }

            for (const key of keys) {
                localStore.delete(key);
            }
        },
    };

    const policyState = {managed, restrictions: {disableUserAllowlist: false, lockUserAllowlist: false, ...restrictions}};
    const context = vm.createContext({
        console,
        URL,
        Date: {now: () => clock.now},
        setTimeout: timers.setTimeout,
        clearTimeout: timers.clearTimeout,
        setInterval: (fn, ms) => {
            intervals.push({fn, ms});
            return intervals.length;
        },
        indexedDB: fake.indexedDB,
        OspreyBrowserAPI: browserAPI,
        OspreyProtectionResult: {
            resultTypes: {FAILED: 'failed', ALLOWED: 'allowed'},
            blockingResults: new Set(['malicious', 'phishing']),
        },
        OspreyPolicyService: policy ? {
            getManagedListConfig: async () => policyState.managed,
            getActionRestrictions: async () => ({...policyState.restrictions}),
        } : undefined,
        OspreyNotificationService: notification,
    });
    load(context, 'platform/url-service.js');

    if (wrapUrlService) {
        context.OspreyUrlService = wrapUrlService(context.OspreyUrlService);
    }

    load(context, 'state/cache-service.js');
    return {
        cache: context.OspreyCacheService, ctl: fake.ctl, records, timers, clock, logs, intervals,
        localStore, storageCalls, policyState, context,
    };
};

const v3 = (providerIds = [], globalAllowPatterns = []) => ({version: 3, providerIds, globalAllowPatterns});
// The cache loads on first use; this loads it and lets what the load started settle.
const loadCache = async h => {
    await h.cache.listExclusions();
    await settle();
};

// Loads the cache and lets the one-time rewrite of old-layout records into buckets finish.
const settleMigration = async h => {
    await loadCache(h);
    h.timers.fire();
    await settle();
};

// The index record a flush writes, which names the bucket layout.
const stored3 = (providerIds = [], globalAllowPatterns = []) => ({...v3(providerIds, globalAllowPatterns), layout: 2});

// Cache entries in the records a flush put, skipping the index record.
const writtenEntries = puts => puts.reduce((sum, [key, value]) => key === metaKey ? sum :
    sum + Object.keys(value?.allowed ?? {}).length + Object.keys(value?.blocked ?? {}).length, 0);

test('cache: a removed entry rewrites only its bucket, and a bucket left empty is deleted', async () => {
    const h = createCache();
    await settle();
    const keys = Array.from({length: 40}, (_, i) => `k${i}`);

    for (const key of keys) {
        await h.cache.markBlocked('a', key, 'malicious', 60);
    }

    h.timers.fire();
    await settle();
    const bucketsBefore = providerBuckets(h.records, 'a').length;
    assert.ok(bucketsBefore > 1);

    h.ctl.puts.length = 0;
    await h.cache.clearBlockedForProviderLookup('a', 'k0');
    h.timers.fire();
    await settle();
    assert.ok(h.ctl.puts.length <= 1, 'at most the one bucket holding k0 is rewritten');
    assert.deepEqual(Object.keys(storedProvider(h.records, 'a').blocked).sort(), keys.slice(1).sort());

    // Removing every entry leaves the provider indexed with no bucket records.
    for (const key of keys.slice(1)) {
        await h.cache.clearBlockedForProviderLookup('a', key);
    }

    h.timers.fire();
    await settle();
    assert.deepEqual(providerBuckets(h.records, 'a'), []);
    assert.deepEqual(h.records.get(metaKey), stored3(['a']));
});

test('cache: new verdicts rewrite only a small part of each provider\'s stored entries', async t => {
    const providerIds = Array.from({length: 19}, (_, i) => `p${i}`);
    const allowed = Object.fromEntries(Array.from({length: 500}, (_, i) => [`https://site${i}.example/`, {exp: T0 + DAY}]));
    const records = new Map([[metaKey, v3(providerIds)], ...providerIds.map(id => [shardKey(id), {allowed, blocked: {}}])]);
    const h = createCache({records});
    await loadCache(h);
    // Let any write the load started (a cleanup or a format migration) finish first.
    h.timers.fire();
    await settle();
    h.ctl.puts.length = 0;

    // One navigation to an uncached URL: every provider stores one verdict.
    await h.cache.storeOutcomes(providerIds.map(providerId =>
        ({providerId, lookupKey: 'https://new.example/', outcome: 'malicious'})), 60);
    h.timers.fire();
    await settle();
    const written = writtenEntries(h.ctl.puts);
    const bytes = h.ctl.puts.reduce((sum, [, value]) => sum + JSON.stringify(value).length, 0);
    t.diagnostic(`19 providers x 500 entries, one new verdict each: ${written} entries, ${bytes} bytes written`);
    assert.ok(written >= providerIds.length && written <= providerIds.length * 80, `wrote ${written} entries`);

    // Nothing was lost: a fresh start reads every old entry and the new verdicts.
    const reloaded = createCache({records: h.records});
    await settle();

    for (const id of providerIds) {
        assert.equal((await reloaded.cache.getBlockedEntry(id, 'https://new.example/'))?.result, 'malicious', id);
        assert.ok(await reloaded.cache.getAllowedEntry(id, 'https://site0.example/'), id);
        assert.ok(await reloaded.cache.getAllowedEntry(id, 'https://site499.example/'), id);
    }
});

test('cache: the store is created only when missing, and a closed or replaced connection is reopened', async () => {
    const h = createCache({idb: {upgrade: true, hasStore: false}});
    await loadCache(h);
    assert.deepEqual(h.ctl.createdStores, ['kv']);
    assert.deepEqual(h.ctl.opens, [['osprey_cache', 1]]);

    await h.cache.markBlocked('a', 'k1', 'malicious', 60);
    h.ctl.dbs[0].onclose();
    h.timers.fire();
    await settle();
    assert.equal(h.ctl.opens.length, 2);
    assert.equal(storedProvider(h.records, 'a').blocked.k1.result, 'malicious');

    h.ctl.dbs[1].onversionchange();
    assert.equal(h.ctl.dbs[1].closed, true);
    await h.cache.markBlocked('a', 'k2', 'phishing', 60);
    h.timers.fire();
    await settle();
    assert.equal(h.ctl.opens.length, 3);
    assert.equal(storedProvider(h.records, 'a').blocked.k2.result, 'phishing');

    const existing = createCache({idb: {upgrade: true, hasStore: true}});
    await loadCache(existing);
    assert.deepEqual(existing.ctl.createdStores, []);
});

for (const failure of ['error', 'blocked']) {
    test(`cache: an open that reports ${failure} fails the load, and the next read retries it`, async () => {
        const records = new Map([
            [metaKey, v3(['a'])],
            [shardKey('a'), {allowed: {}, blocked: {k: {exp: T0 + 60000, result: 'malicious'}}}],
        ]);
        const h = createCache({records, openFailures: [failure, failure]});
        await assert.rejects(h.cache.getBlockedEntry('a', 'k'));

        const loadError = h.logs.error.find(args => args[0] === 'OspreyCacheService failed to load cache snapshot');
        assert.ok(loadError);

        if (failure === 'error') {
            assert.equal(loadError[1], h.ctl.lastOpenError);
        } else {
            assert.equal(loadError[1].message, 'IndexedDB open blocked');
        }

        // The unreadable database was not mistaken for an empty one: nothing was migrated or written.
        assert.deepEqual(h.storageCalls, []);
        assert.equal(h.ctl.modes.includes('readwrite'), false);

        assert.equal((await h.cache.getBlockedEntry('a', 'k')).result, 'malicious');
        assert.equal(h.ctl.opens.length, 3);
    });
}

test('cache: a failed write keeps every change dirty and retries with capped exponential backoff', async () => {
    const h = createCache();
    await settle();
    await h.cache.markBlocked('a', 'k', 'malicious', 60);
    assert.deepEqual(h.timers.delays(), [500]);

    const failures = [
        {kind: 'abort', error: new Error('quota')},
        {kind: 'abort'},
        {kind: 'error', error: new Error('constraint')},
        {kind: 'error'},
    ];
    const messages = ['quota', 'IndexedDB transaction aborted', 'constraint', 'IndexedDB transaction error'];

    for (let i = 0; i < failures.length; i++) {
        h.ctl.txFailures.push({mode: 'readwrite', ...failures[i]});
        h.timers.fire();
        await settle();
        const last = h.logs.error.at(-1);
        assert.equal(last[0], 'OspreyCacheService failed to persist cache snapshot');
        assert.equal(last[1].message, messages[i]);
        assert.equal(h.records.size, 0);
        assert.deepEqual(h.timers.delays(), [500 * 2 ** (i + 1)]);
    }

    for (let i = 0; i < 6; i++) {
        h.ctl.txFailures.push({mode: 'readwrite', kind: 'abort'});
        h.timers.fire();
        await settle();
    }

    // 500 * 2^10 would be 512 seconds; the delay is capped at five minutes.
    assert.deepEqual(h.timers.delays(), [300000]);

    h.timers.fire();
    await settle();
    assert.deepEqual(h.records.get(metaKey), stored3(['a']));
    assert.equal(storedProvider(h.records, 'a').blocked.k.result, 'malicious');
    assert.deepEqual(h.timers.delays(), []);

    // A successful write resets the backoff.
    await h.cache.markBlocked('a', 'k2', 'malicious', 60);
    assert.deepEqual(h.timers.delays(), [500]);
});

// Timers that fire when the harness clock passes their due time, so steady activity can be modeled.
const clockTimers = h => {
    let nextId = 1;
    const pending = new Map();
    h.context.setTimeout = (fn, ms = 0) => {
        const id = nextId++;
        pending.set(id, {fn, due: h.clock.now + ms});
        return id;
    };
    h.context.clearTimeout = id => {
        pending.delete(id);
    };
    return async ms => {
        h.clock.now += ms;

        for (const [id, timer] of [...pending]) {
            if (timer.due <= h.clock.now && pending.delete(id)) {
                timer.fn();
            }
        }
        await settle();
    };
};

test('cache: changes arriving faster than the flush delay are still written within it', async () => {
    const h = createCache();
    await settle();
    const advance = clockTimers(h);
    await h.cache.markBlocked('quiet', 'k', 'malicious', 60);
    await advance(500);
    assert.equal(storedProvider(h.records, 'quiet')?.blocked.k?.result, 'malicious', 'a lone change is written');

    // A change every 400 ms, each one sooner than the 500 ms flush delay.
    for (let i = 0; i < 5; i++) {
        await h.cache.markBlocked('a', `k${i}`, 'malicious', 60);
        await advance(400);
    }
    assert.equal(storedProvider(h.records, 'a')?.blocked.k0?.result, 'malicious');
});

test('cache: clearAll waits for a running flush, then cancels the pending timer and writes the cleared state', async () => {
    const h = createCache();
    await settle();
    await h.cache.markBlocked('a', 'k', 'malicious', 60);
    h.timers.fire();
    await h.cache.markBlocked('b', 'k', 'malicious', 60);
    assert.deepEqual(h.timers.delays(), [500]);

    assert.deepEqual(plain(await h.cache.clearAll()), {ok: true});
    assert.deepEqual(h.timers.delays(), []);
    assert.deepEqual(h.records.get(metaKey), stored3([]));
    assert.equal(hasStoredProvider(h.records, 'a'), false);
    assert.equal(hasStoredProvider(h.records, 'b'), false);
    assert.equal(await h.cache.getBlockedEntry('a', 'k'), null);
});

test('cache: clearAll refuses under a locked allowlist, skips an empty cache, and reports a failed write', async () => {
    const records = new Map([
        [metaKey, v3(['a'], ['*.x.example'])],
        [shardKey('a'), {allowed: {u: {exp: T0 + 60000, userAllowed: true}}, blocked: {}}],
    ]);
    const h = createCache({records, restrictions: {lockUserAllowlist: true}});
    await settle();
    assert.deepEqual(plain(await h.cache.clearAll()), {ok: false, reason: 'managed'});
    assert.equal((await h.cache.getAllowedEntry('a', 'u')).userAllowed, true);

    h.policyState.restrictions.lockUserAllowlist = false;
    h.ctl.txFailures.push({mode: 'readwrite', kind: 'abort', error: new Error('disk full')});
    assert.deepEqual(plain(await h.cache.clearAll()), {ok: false, reason: 'storage'});
    assert.equal(storedProvider(h.records, 'a').allowed.u.userAllowed, true);
    assert.equal(h.timers.delays().length, 1);
    h.timers.fire();
    await settle();
    assert.deepEqual(h.records.get(metaKey), stored3([]));
    assert.equal(hasStoredProvider(h.records, 'a'), false);

    const writes = h.ctl.modes.filter(mode => mode === 'readwrite').length;
    assert.deepEqual(plain(await h.cache.clearAll()), {ok: true});
    assert.equal(h.ctl.modes.filter(mode => mode === 'readwrite').length, writes);

    // Only lookups in flight remain: they are still cleared.
    h.cache.markProcessing('a', 'k', 3);
    assert.deepEqual(plain(await h.cache.clearAll()), {ok: true});
    assert.equal(h.cache.isProcessing('a', 'k'), false);
    assert.equal(h.ctl.modes.filter(mode => mode === 'readwrite').length, writes + 1);
});

test('cache: clearAll called while the cache is still loading clears what was loaded', async () => {
    const records = new Map([
        [metaKey, v3(['a'])],
        [shardKey('a'), {allowed: {}, blocked: {k: {exp: T0 + 60000, result: 'malicious'}}}],
    ]);
    const h = createCache({records});
    const pending = h.cache.getBlockedEntry('a', 'k');
    assert.deepEqual(plain(await h.cache.clearAll()), {ok: true});
    assert.equal(await h.cache.getBlockedEntry('a', 'k'), null);
    assert.equal(hasStoredProvider(h.records, 'a'), false);
    // A read that started before the clear still saw the loaded state.
    assert.equal((await pending)?.result, 'malicious');
});

test('cache: a legacy cache in storage.local moves into IndexedDB', async () => {
    const exp = T0 + 60000;
    const h = createCache({
        local: {
            [metaKey]: {version: 3, providerIds: ['a', '', 5, 'b'], globalAllowPatterns: ['*.legacy.example']},
            [shardKey('a')]: {allowed: {}, blocked: {k: {exp, result: 'malicious'}}},
        },
    });
    await loadCache(h);
    assert.deepEqual(h.records.get(metaKey), {version: 3, providerIds: ['a', '', 5, 'b'], globalAllowPatterns: ['*.legacy.example']});
    // Copied as-is, in the old layout; the first flush rewrites it as buckets.
    assert.deepEqual(h.records.get(shardKey('a')), {allowed: {}, blocked: {k: {exp, result: 'malicious'}}});
    assert.equal(h.records.has(shardKey('b')), false);
    assert.deepEqual(h.storageCalls, [
        ['get', 'local', metaKey],
        ['get', 'local', [shardKey('a'), shardKey('b')]],
        ['remove', 'local', [metaKey, shardKey('a'), shardKey('b')]],
    ]);
    assert.equal(h.localStore.size, 0);
    assert.equal((await h.cache.getBlockedEntry('a', 'k')).result, 'malicious');
    assert.equal(await h.cache.matchesGlobalPattern('https://www.legacy.example/'), true);
});

test('cache: legacy migration is skipped when IndexedDB already has a cache or storage.local cannot be read', async () => {
    const stored = createCache({
        records: new Map([[metaKey, v3([])]]),
        local: {[metaKey]: v3(['old'])},
    });
    await loadCache(stored);
    assert.deepEqual(stored.storageCalls, []);
    assert.equal(stored.localStore.has(metaKey), true);

    const unreadable = createCache({
        local: {[metaKey]: v3(['old'])},
        storage: {
            get: () => {
                throw new Error('storage unavailable');
            },
        },
    });
    await loadCache(unreadable);
    assert.equal(unreadable.records.has(metaKey), false);
    assert.equal(unreadable.localStore.has(metaKey), true);
    assert.deepEqual(plain(await unreadable.cache.listExclusions()), {globalAllowPatterns: [], providers: {}});

    const empty = createCache();
    await loadCache(empty);
    assert.deepEqual(empty.storageCalls, [['get', 'local', metaKey]]);

    // The IndexedDB read failed once: migration is skipped, the load itself retries and succeeds.
    const failedRead = createCache({
        records: new Map([[metaKey, v3([], ['*.kept.example'])]]),
        local: {[metaKey]: v3(['old'])},
        openFailures: ['error'],
    });
    await loadCache(failedRead);
    assert.deepEqual(failedRead.storageCalls, []);
    assert.equal(await failedRead.cache.matchesGlobalPattern('https://kept.example/'), true);
});

test('cache: legacy migration handles odd metadata, missing shards, and failed writes or removals', async () => {
    const noIds = createCache({local: {[metaKey]: {version: 3, globalAllowPatterns: []}}});
    await loadCache(noIds);
    assert.deepEqual(noIds.records.get(metaKey), {version: 3, globalAllowPatterns: []});
    assert.deepEqual(noIds.storageCalls.at(-1), ['remove', 'local', [metaKey]]);
    assert.equal(noIds.storageCalls.length, 2);

    const nullMeta = createCache({local: {[metaKey]: null}});
    await loadCache(nullMeta);
    assert.equal(nullMeta.records.get(metaKey), null);
    assert.equal(nullMeta.localStore.size, 0);
    assert.deepEqual(plain(await nullMeta.cache.listExclusions()), {globalAllowPatterns: [], providers: {}});

    const nullShards = createCache({
        local: {[metaKey]: v3(['a'])},
        storage: {get: keys => (Array.isArray(keys) ? null : {[metaKey]: v3(['a'])})},
    });
    await loadCache(nullShards);
    assert.deepEqual(nullShards.records.get(metaKey), v3(['a']));
    assert.equal(nullShards.records.has(shardKey('a')), false);

    // A failed shard read does not stop the service from loading, and keeps the legacy copy for the next attempt.
    const failedShards = createCache({
        local: {[metaKey]: v3(['a'], ['*.x.example']), [shardKey('a')]: {allowed: {}, blocked: {}}},
        storage: {
            get: keys => {
                if (Array.isArray(keys)) {
                    throw new Error('shard read failed');
                }
                return {[metaKey]: v3(['a'])};
            },
        },
    });
    await loadCache(failedShards);
    assert.equal(failedShards.logs.error.length, 0);
    assert.equal(failedShards.localStore.has(metaKey), true);
    assert.equal(failedShards.localStore.has(shardKey('a')), true);
    assert.equal(failedShards.storageCalls.some(call => call[0] === 'remove'), false);
    assert.equal(failedShards.records.has(metaKey), false);
    assert.ok(failedShards.logs.warn.some(args =>
        args[0] === 'OspreyCacheService failed to read legacy cache shards; keeping them for the next attempt'));
    assert.deepEqual(plain(await failedShards.cache.listExclusions()), {globalAllowPatterns: [], providers: {}});

    const failedWrite = createCache({
        local: {[metaKey]: v3(['a'], ['*.x.example']), [shardKey('a')]: {allowed: {}, blocked: {}}},
        txFailures: [{mode: 'readwrite', kind: 'abort', error: new Error('quota')}],
    });
    await loadCache(failedWrite);
    const warning = failedWrite.logs.warn.find(args =>
        args[0] === 'OspreyCacheService failed to migrate legacy local cache to IndexedDB');
    assert.equal(warning[1].message, 'quota');
    assert.equal(failedWrite.records.has(metaKey), false);
    // The legacy copy is kept for the next attempt.
    assert.equal(failedWrite.localStore.has(metaKey), true);
    assert.equal(failedWrite.localStore.has(shardKey('a')), true);
    assert.equal(failedWrite.storageCalls.some(call => call[0] === 'remove'), false);

    const failedRemove = createCache({
        local: {[metaKey]: v3([], ['*.x.example'])},
        storage: {
            remove: () => {
                throw new Error('remove failed');
            },
        },
    });
    await loadCache(failedRemove);
    assert.equal(failedRemove.logs.warn.find(args =>
        args[0] === 'OspreyCacheService failed to migrate legacy local cache to IndexedDB')[1].message, 'remove failed');
    assert.deepEqual(failedRemove.records.get(metaKey), v3([], ['*.x.example']));
    assert.equal(await failedRemove.cache.matchesGlobalPattern('https://x.example/'), true);
});

test('cache: a whole-snapshot record from an old version is split into shards, keeping only user exclusions', async () => {
    const future = T0 + 60000;
    const records = new Map([[metaKey, {
        version: 2,
        globalAllowPatterns: ['*.ok.example', 'bad.example', 7],
        providers: {
            a: {
                allowed: {cached: {exp: future}, user: {exp: future, userAllowed: true}, junk: 'x', empty: null},
                blocked: {b: {exp: future, result: 'malicious'}, noexp: {result: 'malicious'}},
            },
            c: {allowed: [], blocked: 'nope'},
        },
    }]]);
    const h = createCache({records});
    await settle();

    assert.equal(await h.cache.getAllowedEntry('a', 'cached'), null);
    assert.equal((await h.cache.getAllowedEntry('a', 'user')).userAllowed, true);
    assert.equal(await h.cache.getAllowedEntry('a', 'junk'), null);
    assert.equal((await h.cache.getBlockedEntry('a', 'b')).result, 'malicious');
    assert.equal(await h.cache.getBlockedEntry('a', 'noexp'), null);
    assert.deepEqual(plain(await h.cache.listExclusions()), {
        globalAllowPatterns: ['*.ok.example'],
        providers: {a: [{lookupKey: 'user', exp: future}]},
    });

    // The load dropped the entry without an expiry, and the next flush writes the new layout.
    assert.deepEqual(h.timers.delays(), [500]);
    h.timers.fire();
    await settle();
    assert.deepEqual(h.records.get(metaKey), stored3(['a', 'c'], ['*.ok.example']));
    assert.deepEqual(storedProvider(h.records, 'a'), {
        allowed: {user: {exp: future, userAllowed: true}},
        blocked: {b: {exp: future, result: 'malicious'}},
    });
    assert.deepEqual(storedProvider(h.records, 'c'), {allowed: {}, blocked: {}});
});

test('cache: whole-snapshot records at version 3 keep cached verdicts, and an array of providers yields none', async () => {
    const future = T0 + 60000;
    const current = createCache({
        records: new Map([[metaKey, {version: 3, providers: {a: {allowed: {cached: {exp: future}}}}}]]),
    });
    await settle();
    assert.deepEqual(plain(await current.cache.getAllowedEntry('a', 'cached')), {exp: future});
    assert.deepEqual(current.timers.delays(), [500]);
    current.timers.fire();
    await settle();
    assert.deepEqual(current.records.get(metaKey), stored3(['a']));
    assert.deepEqual(storedProvider(current.records, 'a'), {allowed: {cached: {exp: future}}, blocked: {}});

    const arrayProviders = createCache({records: new Map([[metaKey, {version: 3, providers: [{allowed: {}}]}]])});
    await loadCache(arrayProviders);
    arrayProviders.timers.fire();
    await settle();
    assert.deepEqual(arrayProviders.records.get(metaKey), stored3([]));
});

test('cache: sharded records from old versions drop cached verdicts, and current ones load as stored', async () => {
    const future = T0 + 60000;
    const legacy = createCache({
        records: new Map([
            [metaKey, {version: 2, providerIds: ['a', '', 9, 'missing'], globalAllowPatterns: 'nope'}],
            [shardKey('a'), {allowed: {cached: {exp: future}, user: {exp: future, userAllowed: true}}, blocked: {}}],
        ]),
    });
    await settle();
    assert.equal(await legacy.cache.getAllowedEntry('a', 'cached'), null);
    assert.equal((await legacy.cache.getAllowedEntry('a', 'user')).userAllowed, true);
    assert.deepEqual(legacy.timers.delays(), [500]);
    legacy.timers.fire();
    await settle();
    assert.deepEqual(legacy.records.get(metaKey), stored3(['a', 'missing']));
    assert.deepEqual(storedProvider(legacy.records, 'a'), {allowed: {user: {exp: future, userAllowed: true}}, blocked: {}});
    assert.deepEqual(storedProvider(legacy.records, 'missing'), {allowed: {}, blocked: {}});

    const current = createCache({
        records: new Map([
            [metaKey, v3(['a'])],
            [shardKey('a'), {allowed: {cached: {exp: future}}, blocked: {}}],
        ]),
    });
    await settle();
    assert.deepEqual(plain(await current.cache.getAllowedEntry('a', 'cached')), {exp: future});

    // The one-record-per-provider layout is rewritten once as buckets, and its record removed.
    assert.deepEqual(current.timers.delays(), [500]);
    current.timers.fire();
    await settle();
    assert.deepEqual(current.records.get(metaKey), stored3(['a']));
    assert.equal(current.records.has(shardKey('a')), false);
    assert.deepEqual(providerBuckets(current.records, 'a'), [{allowed: {cached: {exp: future}}, blocked: {}}]);

    // The bucket layout loads as stored, with nothing to rewrite.
    const bucketed = createCache({records: new Map(current.records)});
    await settle();
    assert.deepEqual(plain(await bucketed.cache.getAllowedEntry('a', 'cached')), {exp: future});
    assert.deepEqual(bucketed.timers.delays(), []);

    const noIds = createCache({records: new Map([[metaKey, {version: 3, globalAllowPatterns: ['*.a.example']}]])});
    await loadCache(noIds);
    assert.deepEqual(noIds.timers.delays(), [500]);
    assert.equal(await noIds.cache.matchesGlobalPattern('https://a.example/'), true);

    // A corrupt metadata record is replaced by a valid empty one.
    const corrupt = createCache({records: new Map([[metaKey, 'corrupt']])});
    await loadCache(corrupt);
    corrupt.timers.fire();
    await settle();
    assert.deepEqual(corrupt.records.get(metaKey), stored3([]));
});

// The records a flush writes for the entries `write` stores, each in the bucket the service files it under.
const seedRecords = async write => {
    const seed = createCache();
    await write(seed.cache);
    seed.timers.fire();
    await settle();
    return seed.records;
};

test('cache: a worker start that never uses the cache reads nothing, and the first use reads the index once', async () => {
    const records = await seedRecords(async cache => {
        await cache.markBlocked('a', 'old', 'malicious', 1);
        await cache.markBlocked('a', 'live', 'malicious', 60);
    });
    const h = createCache({records});
    h.clock.now = T0 + 2000;
    await settle();
    assert.deepEqual(h.ctl.gets, [], 'loading the script reads nothing');

    // The periodic cleanup does not load a cache nothing has read yet.
    h.intervals[0].fn();
    await settle();
    assert.deepEqual(h.ctl.gets, []);

    assert.equal((await h.cache.getBlockedEntry('a', 'live')).result, 'malicious');
    assert.equal(h.ctl.gets.filter(key => key === metaKey).length, 1, 'the index record is read once');

    // The first load prunes expired verdicts and writes the change on the next flush.
    await settle();
    h.timers.fire();
    await settle();
    assert.deepEqual(Object.keys(storedProvider(h.records, 'a').blocked), ['live']);
});

test('cache: a managed list decision canonicalizes the URL host once, however long the lists are', async () => {
    let canonicalized = 0;
    const h = createCache({
        managed: {
            allowlist: [...Array.from({length: 1000}, (_, i) => `a${i}.example/path`), '*.wild.example', 'a500.example/second'],
            blocklist: Array.from({length: 1000}, (_, i) => `b${i}.example`),
            disableUserAllowlist: false,
        },
        wrapUrlService: real => ({
            ...real,
            canonicalizeHostname: host => {
                canonicalized++;
                return real.canonicalizeHostname(host);
            },
        }),
    });
    // The lists are parsed on the first decision.
    assert.equal((await h.cache.getManagedListDecision('https://www.x.b999.example/a')).blocked, true);

    canonicalized = 0;
    const decide = async url => plain(await h.cache.getManagedListDecision(url));
    assert.deepEqual(await decide('https://x.b5.example/a'), {blocked: true, allowed: false});
    assert.ok(canonicalized <= 1, `canonicalized ${canonicalized} times for one decision`);

    // Blocklist entries cover subdomains; allowlist entries match their exact host and path prefix.
    assert.deepEqual(await decide('https://b5.example/'), {blocked: true, allowed: false});
    assert.deepEqual(await decide('https://b5.example.evil.test/'), {blocked: false, allowed: false});
    assert.deepEqual(await decide('https://a500.example/path/x'), {blocked: false, allowed: true});
    assert.deepEqual(await decide('https://a500.example/other'), {blocked: false, allowed: false});
    // A second entry for the same host is matched too.
    assert.deepEqual(await decide('https://a500.example/second/z'), {blocked: false, allowed: true});
    assert.deepEqual(await decide('https://sub.a500.example/path'), {blocked: false, allowed: false});
    assert.deepEqual(await decide('https://deep.sub.wild.example/'), {blocked: false, allowed: true});
    assert.deepEqual(await decide('https://wild.example/'), {blocked: false, allowed: true});
    assert.deepEqual(await decide('https://notwild.example/'), {blocked: false, allowed: false});
});

test('cache: inserting into a full map sweeps for expired entries only once one can have expired', async () => {
    const blocked = Object.fromEntries(Array.from({length: 460}, (_, i) => [`old${i}`, {exp: T0 + DAY, result: 'malicious'}]));
    const h = createCache({records: new Map([[metaKey, v3(['a'])], [shardKey('a'), {allowed: {}, blocked}]])});
    await loadCache(h);
    vm.runInContext(`globalThis.sweeps = 0;
        const entries = Map.prototype.entries;
        Map.prototype.entries = function () { globalThis.sweeps++; return entries.call(this); };`, h.context);
    const sweeps = () => vm.runInContext('globalThis.sweeps', h.context);

    for (let i = 0; i < 10; i++) {
        await h.cache.markBlocked('a', `k${i}`, 'malicious', 60);
    }
    await h.cache.markBlocked('a', 'short', 'malicious', 1);
    assert.equal(sweeps(), 0, 'nothing can have expired yet');

    // The entry added with a one-second lifetime has expired: the next insert sweeps it out.
    h.clock.now = T0 + 2000;
    await h.cache.markBlocked('a', 'next', 'malicious', 3600);
    assert.equal(sweeps(), 1);
    h.timers.fire();
    await settle();
    const stored = Object.keys(storedProvider(h.records, 'a').blocked);
    assert.equal(stored.includes('short'), false);
    assert.equal(stored.length, 471);

    // Once the loaded entries expire, an insert sweeps them out too.
    h.clock.now = T0 + DAY + 1;
    await h.cache.markBlocked('a', 'last', 'malicious', 60);
    h.timers.fire();
    await settle();
    assert.deepEqual(Object.keys(storedProvider(h.records, 'a').blocked), ['last']);
});

test('cache: managed allow and block lists parse hosts, ports, paths, and wildcards', async () => {
    const config = {
        allowlist: [
            'https://Shop.Example.com:8443/Path/', '*.corp.example', 'bad host!', '', '   ', 42,
            'example.net/?q=1', 'root.example/', 'slashes.example/a//',
        ],
        blocklist: ['evil.example', 'evil2.example/a?b', 'http://'],
        disableUserAllowlist: false,
    };
    const h = createCache({managed: config});
    await settle();
    const decide = async url => plain(await h.cache.getManagedListDecision(url));

    assert.deepEqual(await decide('not a url'), {blocked: false, allowed: false});
    assert.deepEqual(await decide('https://shop.example.com/path'), {blocked: false, allowed: true});
    assert.deepEqual(await decide('https://shop.example.com/Path/sub'), {blocked: false, allowed: true});
    assert.deepEqual(await decide('https://www.shop.example.com/path'), {blocked: false, allowed: true});
    assert.deepEqual(await decide('https://shop.example.com/pathology'), {blocked: false, allowed: false});
    assert.deepEqual(await decide('https://shop.example.com/'), {blocked: false, allowed: false});
    assert.deepEqual(await decide('https://other.shop.example.com/path'), {blocked: false, allowed: false});
    assert.deepEqual(await decide('https://a.corp.example/'), {blocked: false, allowed: true});
    assert.deepEqual(await decide('https://corp.example/x'), {blocked: false, allowed: true});
    assert.deepEqual(await decide('https://example.net/'), {blocked: false, allowed: false});
    assert.deepEqual(await decide('https://root.example/anything'), {blocked: false, allowed: true});
    assert.deepEqual(await decide('https://slashes.example/a/b'), {blocked: false, allowed: true});
    assert.deepEqual(await decide('https://slashes.example/ab'), {blocked: false, allowed: false});
    assert.deepEqual(await decide('https://x.evil.example/'), {blocked: true, allowed: false});
    assert.deepEqual(await decide('https://evil2.example/a/x'), {blocked: true, allowed: false});
    assert.deepEqual(await decide('https://evil2.example/b'), {blocked: false, allowed: false});

    const ignored = () => h.logs.warn.filter(args =>
        args[0] === 'OspreyCacheService ignoring managed allowlist entry with a query or fragment').length;
    // The same policy object is parsed once.
    assert.equal(ignored(), 1);
    h.policyState.managed = {...config, allowlist: ['example.net/#frag']};
    assert.deepEqual(await decide('https://example.net/'), {blocked: false, allowed: false});
    assert.equal(ignored(), 2);
});

test('cache: managed lists match IPv6-literal and Unicode (IDN) hosts and report invalid entries', async () => {
    const h = createCache({
        managed: {
            // URL parsing would read the last two as hosts other than the entry shows, or drop its path.
            allowlist: ['[2001:db8::2]:8443/app', 'пример.рф', 'bad host!', 'wide.example\\path', 'user@wide.example'],
            blocklist: ['[2001:DB8:0::1]', 'https://bücher.example/', '[not-an-address]'],
            disableUserAllowlist: false,
        },
    });
    await settle();
    const decide = async url => plain(await h.cache.getManagedListDecision(url));

    assert.deepEqual(await decide('http://[2001:db8::1]/'), {blocked: true, allowed: false});
    assert.deepEqual(await decide('http://[2001:db8::3]/'), {blocked: false, allowed: false});
    assert.deepEqual(await decide('https://bücher.example/x'), {blocked: true, allowed: false});
    assert.deepEqual(await decide('https://shop.bücher.example/'), {blocked: true, allowed: false});
    assert.deepEqual(await decide('https://[2001:db8::2]/app/x'), {blocked: false, allowed: true});
    assert.deepEqual(await decide('https://[2001:db8::2]/other'), {blocked: false, allowed: false});
    assert.deepEqual(await decide('https://пример.рф/'), {blocked: false, allowed: true});
    assert.deepEqual(await decide('https://wide.example/'), {blocked: false, allowed: false});
    assert.equal(h.logs.warn.filter(args => args[0] === 'OspreyCacheService ignoring invalid managed list entry').length, 4);
});

test('cache: managed path prefixes match the encoded paths of spaced and non-ASCII URLs', async () => {
    const h = createCache({
        managed: {
            allowlist: ['example.com/Café', 'spaced.example/my page', 'dots.example/a/../b'],
            // URL parsing would drop a tab or newline, so the entry would match a path it does not show.
            // Without a host, URL parsing would read "x.example" as one.
            // A host URL parsing accepts but bare host patterns do not ("$") is still refused.
            blocklist: ['tab.example/a\tb', '/x.example', ':8080/x.example', 'a$b.example'],
            disableUserAllowlist: false,
        },
    });
    await settle();
    const decide = async url => plain(await h.cache.getManagedListDecision(url));

    assert.deepEqual(await decide('https://example.com/café/menu'), {blocked: false, allowed: true});
    assert.deepEqual(await decide('https://example.com/cafe'), {blocked: false, allowed: false});
    assert.deepEqual(await decide('https://spaced.example/my page'), {blocked: false, allowed: true});
    assert.deepEqual(await decide('https://spaced.example/my%20page/x'), {blocked: false, allowed: true});
    assert.deepEqual(await decide('https://dots.example/b'), {blocked: false, allowed: true});
    assert.deepEqual(await decide('https://tab.example/ab'), {blocked: false, allowed: false});
    assert.deepEqual(await decide('https://x.example/'), {blocked: false, allowed: false});
    assert.deepEqual(await decide('https://a$b.example/'), {blocked: false, allowed: false});
    assert.equal(h.logs.warn.filter(args => args[0] === 'OspreyCacheService ignoring invalid managed list entry').length, 4);
});

test('cache: without a policy service no URL is managed', async () => {
    const h = createCache({policy: false});
    await settle();
    assert.deepEqual(plain(await h.cache.getManagedListDecision('https://x.example/')), {blocked: false, allowed: false});
});

test('cache: global allow patterns match subdomains, honor DisableUserAllowlist, and persist', async () => {
    const h = createCache({records: new Map([[metaKey, v3([], ['*.example.com'])]])});
    await settle();
    const matches = url => h.cache.matchesGlobalPattern(url);

    assert.equal(await matches('not a url'), false);
    assert.equal(await matches('https://deep.sub.example.com/'), true);
    assert.equal(await matches('https://example.com/'), true);
    assert.equal(await matches('https://example.org/'), false);
    assert.equal(await matches('https://localhost/'), false);

    h.policyState.managed = {allowlist: [], blocklist: [], disableUserAllowlist: true};
    assert.equal(await matches('https://example.com/'), false);
    h.policyState.managed = null;

    for (const restrictions of [{disableUserAllowlist: true}, {lockUserAllowlist: true}]) {
        h.policyState.restrictions = {disableUserAllowlist: false, lockUserAllowlist: false, ...restrictions};
        assert.deepEqual(plain(await h.cache.allowPattern('*.other.example')), {ok: false, reason: 'managed'});
    }

    h.policyState.restrictions = {disableUserAllowlist: false, lockUserAllowlist: false};
    assert.equal(await matches('https://other.example/'), false);
    assert.equal(await h.cache.allowPattern('*.other.example'), undefined);
    assert.equal(await matches('https://other.example/'), true);
    h.timers.fire();
    await settle();
    assert.deepEqual(h.records.get(metaKey).globalAllowPatterns, ['*.example.com', '*.other.example']);

    assert.equal(await h.cache.allowPattern('*.other.example'), undefined);
    assert.deepEqual(h.timers.delays(), []);

    const listed = await h.cache.listExclusions();
    listed.globalAllowPatterns.push('*.mutated.example');
    assert.deepEqual(plain(await h.cache.listExclusions()).globalAllowPatterns, ['*.example.com', '*.other.example']);
});

test('cache: addGlobalHost validates input, stores a wildcard pattern once, and resets host notifications', async () => {
    const resets = [];
    const notification = {
        resetForHost: host => {
            resets.push(host);
            return host === 'shop.example.org' ? Promise.reject(new Error('reset failed')) : Promise.resolve();
        },
    };
    const h = createCache({notification});
    await settle();

    for (const restrictions of [{disableUserAllowlist: true}, {lockUserAllowlist: true}]) {
        h.policyState.restrictions = {disableUserAllowlist: false, lockUserAllowlist: false, ...restrictions};
        assert.deepEqual(plain(await h.cache.addGlobalHost('example.com')), {ok: false, reason: 'managed'});
    }

    h.policyState.restrictions = {disableUserAllowlist: false, lockUserAllowlist: false};

    for (const input of ['', null, '   ', 'localhost', 'ftp://example.com', 'exa mple', '1.2.3.4', 'example.123']) {
        assert.deepEqual(plain(await h.cache.addGlobalHost(input)), {ok: false, reason: 'invalid'}, String(input));
    }

    assert.equal(await h.cache.matchesGlobalPattern('https://a.example.com/'), false);
    assert.deepEqual(plain(await h.cache.addGlobalHost('https://WWW.Example.COM/path?x=1')),
        {ok: true, added: true, host: 'example.com', pattern: '*.example.com'});
    assert.equal(await h.cache.matchesGlobalPattern('https://a.example.com/'), true);
    assert.deepEqual(plain(await h.cache.addGlobalHost('example.com')),
        {ok: true, added: false, host: 'example.com', pattern: '*.example.com'});
    assert.deepEqual(plain(await h.cache.addGlobalHost('shop.example.org/deals')),
        {ok: true, added: true, host: 'shop.example.org', pattern: '*.shop.example.org'});
    assert.deepEqual(plain(await h.cache.addGlobalHost('xn--80ak6aa92e.xn--p1ai')),
        {ok: true, added: true, host: 'xn--80ak6aa92e.xn--p1ai', pattern: '*.xn--80ak6aa92e.xn--p1ai'});
    await settle();
    assert.deepEqual(resets, ['example.com', 'shop.example.org', 'xn--80ak6aa92e.xn--p1ai']);

    h.timers.fire();
    await settle();
    assert.deepEqual(h.records.get(metaKey).globalAllowPatterns,
        ['*.example.com', '*.shop.example.org', '*.xn--80ak6aa92e.xn--p1ai']);

    const quiet = createCache();
    await settle();
    assert.equal(plain(await quiet.cache.addGlobalHost('example.com')).added, true);
});

test('cache: removeGlobalPattern is refused only by a locked allowlist and stops matching', async () => {
    const h = createCache({records: new Map([[metaKey, v3([], ['*.example.com'])]])});
    await settle();
    h.policyState.restrictions.lockUserAllowlist = true;
    assert.deepEqual(plain(await h.cache.removeGlobalPattern('*.example.com')), {ok: false, reason: 'managed'});

    h.policyState.restrictions = {disableUserAllowlist: true, lockUserAllowlist: false};
    assert.deepEqual(plain(await h.cache.removeGlobalPattern('*.missing.example')), {ok: true, removed: false});
    h.policyState.restrictions.disableUserAllowlist = false;
    assert.equal(await h.cache.matchesGlobalPattern('https://example.com/'), true);
    assert.deepEqual(plain(await h.cache.removeGlobalPattern('*.example.com')), {ok: true, removed: true});
    assert.equal(await h.cache.matchesGlobalPattern('https://example.com/'), false);
    h.timers.fire();
    await settle();
    assert.deepEqual(h.records.get(metaKey).globalAllowPatterns, []);
});

test('cache: user exclusions are refused under policy, survive cached verdicts, and hide under DisableUserAllowlist', async () => {
    const h = createCache();
    await settle();

    for (const restrictions of [{disableUserAllowlist: true}, {lockUserAllowlist: true}]) {
        h.policyState.restrictions = {disableUserAllowlist: false, lockUserAllowlist: false, ...restrictions};
        assert.deepEqual(plain(await h.cache.markAllowed('a', 'k', 60, true)), {ok: false, reason: 'managed'});
    }

    assert.equal(await h.cache.getAllowedEntry('a', 'k'), null);
    assert.deepEqual(h.timers.delays(), []);

    h.policyState.restrictions = {disableUserAllowlist: false, lockUserAllowlist: false};
    assert.equal(await h.cache.markAllowed('a', 'k', 60, true), undefined);
    assert.deepEqual(plain(await h.cache.getAllowedEntry('a', 'k')), {exp: T0 + 60000, userAllowed: true});

    // A cached verdict does not replace an active exclusion.
    assert.equal(await h.cache.markAllowed('a', 'k', 3600), undefined);
    assert.deepEqual(plain(await h.cache.getAllowedEntry('a', 'k')), {exp: T0 + 60000, userAllowed: true});

    await h.cache.markAllowed('b', 'cached', 30);
    h.policyState.managed = {allowlist: [], blocklist: [], disableUserAllowlist: true};
    assert.equal(await h.cache.getAllowedEntry('a', 'k'), null);
    assert.deepEqual(plain(await h.cache.getAllowedEntry('b', 'cached')), {exp: T0 + 30000});
    h.policyState.managed = null;

    h.clock.now = T0 + 61000;
    assert.equal(await h.cache.getAllowedEntry('a', 'k'), null);
    await h.cache.markAllowed('a', 'k', 3600);
    assert.deepEqual(plain(await h.cache.getAllowedEntry('a', 'k')), {exp: T0 + 61000 + 3600000});

    await h.cache.markBlocked('a', 'x', 'malicious', 10);
    assert.deepEqual(plain(await h.cache.getBlockedEntry('a', 'x')), {exp: T0 + 71000, result: 'malicious'});
    h.clock.now = T0 + 72000;
    assert.equal(await h.cache.getBlockedEntry('a', 'x'), null);
    assert.equal(await h.cache.getBlockedEntry('missing', 'x'), null);
});

test('cache: listExclusions returns only active user exclusions', async () => {
    const future = T0 + 60000;
    const h = createCache({
        records: new Map([
            [metaKey, v3(['a', 'b'], ['*.g.example'])],
            [shardKey('a'), {allowed: {u: {exp: future, userAllowed: true}, c: {exp: future}, old: {exp: T0 + 10, userAllowed: true}}}],
            [shardKey('b'), {allowed: {c: {exp: future}}}],
        ]),
    });
    await settle();
    h.clock.now = T0 + 20;
    assert.deepEqual(plain(await h.cache.listExclusions()), {
        globalAllowPatterns: ['*.g.example'],
        providers: {a: [{lookupKey: 'u', exp: future}]},
    });
});

test('cache: removing exclusions and blocked verdicts touches only the named entries', async () => {
    const future = T0 + 60000;
    const h = createCache({
        records: new Map([
            [metaKey, v3(['a', 'b'])],
            [shardKey('a'), {allowed: {user: {exp: future, userAllowed: true}}, blocked: {k: {exp: future, result: 'malicious'}}}],
            [shardKey('b'), {allowed: {}, blocked: {k: {exp: future, result: 'phishing'}}}],
        ]),
    });
    await settleMigration(h);

    h.policyState.restrictions.lockUserAllowlist = true;
    assert.deepEqual(plain(await h.cache.removeProviderAllowed('a', 'user')), {ok: false, reason: 'managed'});
    assert.equal((await h.cache.getAllowedEntry('a', 'user')).userAllowed, true);
    h.policyState.restrictions.lockUserAllowlist = false;

    assert.deepEqual(plain(await h.cache.removeProviderAllowed('a', 'nothing')), {ok: true});
    assert.deepEqual(plain(await h.cache.removeProviderAllowed('zzz', 'user')), {ok: true});
    assert.deepEqual(h.timers.delays(), []);

    assert.deepEqual(plain(await h.cache.removeProviderAllowed('a', 'user')), {ok: true});
    assert.equal(await h.cache.getAllowedEntry('a', 'user'), null);
    h.timers.fire();
    await settle();
    assert.deepEqual(storedProvider(h.records, 'a').allowed, {});

    await h.cache.clearBlockedForProviderLookup('a', 'k');
    assert.equal(await h.cache.getBlockedEntry('a', 'k'), null);
    assert.equal((await h.cache.getBlockedEntry('b', 'k')).result, 'phishing');

    await h.cache.clearBlockedForLookup('k');
    assert.equal(await h.cache.getBlockedEntry('b', 'k'), null);
    h.timers.fire();
    await settle();
    assert.deepEqual(storedProvider(h.records, 'a').blocked, {});
    assert.deepEqual(storedProvider(h.records, 'b').blocked, {});

    await h.cache.clearBlockedForLookup('none');
    assert.deepEqual(h.timers.delays(), []);
});

test('cache: clearProviderCache drops cached verdicts, keeps exclusions, and removes emptied providers', async () => {
    const future = T0 + 60000;
    const h = createCache({
        records: new Map([
            [metaKey, v3(['a', 'b'])],
            [shardKey('a'), {
                allowed: {user: {exp: future, userAllowed: true}, cached: {exp: future}},
                blocked: {k: {exp: future, result: 'malicious'}},
            }],
            [shardKey('b'), {allowed: {cached: {exp: future}}, blocked: {k: {exp: future, result: 'malicious'}}}],
        ]),
    });
    await settleMigration(h);

    assert.deepEqual(plain(await h.cache.clearProviderCache('zzz')), {ok: true});
    assert.deepEqual(h.timers.delays(), []);

    assert.deepEqual(plain(await h.cache.clearProviderCache('a')), {ok: true});
    assert.deepEqual(h.timers.delays(), [0]);
    assert.equal(await h.cache.getAllowedEntry('a', 'cached'), null);
    assert.equal((await h.cache.getAllowedEntry('a', 'user')).userAllowed, true);
    assert.equal(await h.cache.getBlockedEntry('a', 'k'), null);

    assert.deepEqual(plain(await h.cache.clearProviderCache('b')), {ok: true});
    h.timers.fire();
    await settle();
    assert.deepEqual(h.records.get(metaKey), stored3(['a']));
    assert.equal(hasStoredProvider(h.records, 'b'), false);
    assert.deepEqual(storedProvider(h.records, 'a'), {allowed: {user: {exp: future, userAllowed: true}}, blocked: {}});
});

test('cache: lookups in flight are tracked per tab and expire after a minute', async () => {
    const h = createCache();
    await settle();
    const {cache} = h;

    assert.equal(cache.isProcessing('a', 'k1'), false);
    cache.markProcessing('a', 'k1');
    cache.markProcessing('a', 'k2', 7);
    cache.markProcessing('a', 'k3', 7);
    assert.equal(cache.isProcessing('a', 'k1'), true);
    assert.equal(cache.isProcessing('a', 'k2'), true);

    cache.clearProcessing('a', 'k2');
    assert.equal(cache.isProcessing('a', 'k2'), false);
    assert.equal(cache.isProcessing('a', 'k3'), true);
    cache.clearProcessing('a', 'missing');

    cache.clearProcessingByTab(7);
    assert.equal(cache.isProcessing('a', 'k3'), false);
    assert.equal(cache.isProcessing('a', 'k1'), true);
    cache.clearProcessingByTab(99);
    cache.clearProcessing('a', 'k1');
    assert.equal(cache.isProcessing('a', 'k1'), false);

    cache.markProcessing('a', 'e1', 8);
    cache.markProcessing('a', 'e2', 8);
    cache.markProcessing('a', 'e3');
    h.clock.now = T0 + 60001;
    assert.equal(cache.isProcessing('a', 'e1'), false);
    assert.equal(cache.isProcessing('a', 'e3'), false);
    h.clock.now = T0;
    // The expired entries were dropped, not just reported as idle.
    assert.equal(cache.isProcessing('a', 'e1'), false);
    assert.equal(cache.isProcessing('a', 'e3'), false);
    assert.equal(cache.isProcessing('a', 'e2'), true);
    h.clock.now = T0 + 60001;
    assert.equal(cache.isProcessing('a', 'e2'), false);
    h.clock.now = T0;
    assert.equal(cache.isProcessing('a', 'e2'), false);

    // The same key moved to another tab: clearing that tab clears it.
    cache.markProcessing('a', 'moved', 11);
    cache.markProcessing('a', 'moved', 12);
    cache.clearProcessing('a', 'moved');
    assert.equal(cache.isProcessing('a', 'moved'), false);
});

test('cache: the periodic cleanup drops expired lookups and verdicts and persists the change', async () => {
    const h = createCache({
        records: new Map([
            [metaKey, v3(['a', 'b', 'c'])],
            [shardKey('a'), {allowed: {soon: {exp: T0 + 1000}, later: {exp: T0 + DAY}}, blocked: {}}],
            [shardKey('b'), {allowed: {}, blocked: {soon: {exp: T0 + 1000, result: 'malicious'}}}],
            [shardKey('c'), {allowed: {later: {exp: T0 + DAY}}, blocked: {later: {exp: T0 + DAY, result: 'malicious'}}}],
        ]),
    });
    await loadCache(h);
    assert.equal(h.intervals.length, 1);
    assert.equal(h.intervals[0].ms, 5 * 60 * 1000);

    h.cache.markProcessing('a', 'c1', 9);
    h.cache.markProcessing('a', 'c2', 9);
    h.cache.markProcessing('a', 'c3');
    h.cache.markProcessing('a', 'c4', 10);
    h.clock.now = T0 + 30000;
    h.cache.markProcessing('a', 'fresh', 9);
    h.clock.now = T0 + 60001;

    await h.intervals[0].fn();
    assert.deepEqual(storedProvider(h.records, 'a'), {allowed: {later: {exp: T0 + DAY}}, blocked: {}});
    assert.deepEqual(storedProvider(h.records, 'b'), {allowed: {}, blocked: {}});
    assert.deepEqual(storedProvider(h.records, 'c').blocked, {later: {exp: T0 + DAY, result: 'malicious'}});

    h.clock.now = T0;

    for (const key of ['c1', 'c2', 'c3', 'c4']) {
        assert.equal(h.cache.isProcessing('a', key), false, key);
    }

    assert.equal(h.cache.isProcessing('a', 'fresh'), true);
    h.cache.clearProcessingByTab(9);
    assert.equal(h.cache.isProcessing('a', 'fresh'), false);

    // Nothing left to prune: no write.
    const writes = h.ctl.modes.filter(mode => mode === 'readwrite').length;
    await h.intervals[0].fn();
    assert.equal(h.ctl.modes.filter(mode => mode === 'readwrite').length, writes);
});

test('cache: storeOutcomes caches verdicts, skips failures and bad entries, and keeps user exclusions', async () => {
    const future = T0 + 600000;
    const h = createCache({
        records: new Map([
            [metaKey, v3(['a'])],
            [shardKey('a'), {
                allowed: {excl: {exp: future, userAllowed: true}, verdict: {exp: future}},
                blocked: {verdict2: {exp: future, result: 'malicious'}, f: {exp: future, result: 'malicious'}},
            }],
        ]),
    });
    await settleMigration(h);

    for (const entries of [null, [], 'x']) {
        await h.cache.storeOutcomes(entries, 60);
    }

    assert.deepEqual(h.timers.delays(), []);

    await h.cache.storeOutcomes([
        null,
        {providerId: 'a'},
        {lookupKey: 'k'},
        {providerId: 'a', lookupKey: 'f', outcome: 'failed'},
        {providerId: 'a', lookupKey: 'verdict', outcome: 'malicious'},
        {providerId: 'a', lookupKey: 'verdict2', outcome: 'allowed'},
        {providerId: 'a', lookupKey: 'excl', outcome: 'allowed'},
        {providerId: 'b', lookupKey: 'new', outcome: 'phishing'},
    ], 120);

    assert.equal((await h.cache.getBlockedEntry('a', 'f')).result, 'malicious');
    assert.equal(await h.cache.getAllowedEntry('a', 'f'), null);
    assert.equal(await h.cache.getAllowedEntry('a', 'verdict'), null);
    assert.deepEqual(plain(await h.cache.getBlockedEntry('a', 'verdict')), {exp: T0 + 120000, result: 'malicious'});
    assert.equal(await h.cache.getBlockedEntry('a', 'verdict2'), null);
    assert.deepEqual(plain(await h.cache.getAllowedEntry('a', 'verdict2')), {exp: T0 + 120000});
    assert.deepEqual(plain(await h.cache.getAllowedEntry('a', 'excl')), {exp: future, userAllowed: true});
    assert.deepEqual(plain(await h.cache.getBlockedEntry('b', 'new')), {exp: T0 + 120000, result: 'phishing'});
    assert.deepEqual(h.timers.delays(), [500]);

    // A blocking verdict is cached beside an active exclusion, which still wins later.
    await h.cache.storeOutcomes([{providerId: 'a', lookupKey: 'excl', outcome: 'malicious'}], 120);
    assert.deepEqual(plain(await h.cache.getAllowedEntry('a', 'excl')), {exp: future, userAllowed: true});
    assert.equal((await h.cache.getBlockedEntry('a', 'excl')).result, 'malicious');

    // Without an expiration the verdict expires right away.
    await h.cache.storeOutcomes([{providerId: 'c', lookupKey: 'z', outcome: 'allowed'}]);
    assert.deepEqual(plain(await h.cache.getAllowedEntry('c', 'z')), {exp: T0});
    h.clock.now = T0 + 1;
    assert.equal(await h.cache.getAllowedEntry('c', 'z'), null);

    h.timers.fire();
    await settle();
    assert.deepEqual(h.records.get(metaKey), stored3(['a', 'b', 'c']));
    assert.deepEqual(storedProvider(h.records, 'b'), {allowed: {}, blocked: {new: {exp: T0 + 120000, result: 'phishing'}}});
});

test('cache: a full provider map evicts cached verdicts before user exclusions, oldest first', async () => {
    const future = T0 + DAY;
    const allowed = {};

    for (let i = 0; i < 500; i++) {
        allowed[`u${i}`] = {exp: future, userAllowed: true};
    }

    const h = createCache({records: new Map([[metaKey, v3(['a'])], [shardKey('a'), {allowed, blocked: {}}]])});
    await settle();

    await h.cache.markAllowed('a', 'c0', 60);
    assert.equal(await h.cache.getAllowedEntry('a', 'c0'), null);
    let exclusions = plain(await h.cache.listExclusions()).providers.a;
    assert.equal(exclusions.length, 500);
    assert.equal(exclusions[0].lookupKey, 'u0');

    await h.cache.markAllowed('a', 'u500', 60, true);
    exclusions = plain(await h.cache.listExclusions()).providers.a;
    assert.equal(exclusions.length, 500);
    assert.equal(exclusions[0].lookupKey, 'u1');
    assert.equal(exclusions.at(-1).lookupKey, 'u500');
});

test('cache: a provider map at the prune threshold drops expired entries before adding', async () => {
    const blocked = {};

    for (let i = 0; i < 449; i++) {
        blocked[`b${i}`] = {exp: T0 + 1000, result: 'malicious'};
    }

    const h = createCache({
        records: new Map([
            [metaKey, v3(['a', 'small'])],
            [shardKey('a'), {allowed: {}, blocked}],
            [shardKey('small'), {allowed: {}, blocked: {old: {exp: T0 + 1000, result: 'malicious'}}}],
        ]),
    });
    await loadCache(h);
    h.clock.now = T0 + 2000;

    await h.cache.markBlocked('a', 'new', 'malicious', 60);
    await h.cache.markBlocked('small', 'new', 'malicious', 60);
    h.timers.fire();
    await settle();
    assert.deepEqual(Object.keys(storedProvider(h.records, 'a').blocked), ['new']);
    // Below the threshold, expired entries wait for the periodic cleanup.
    assert.deepEqual(Object.keys(storedProvider(h.records, 'small').blocked), ['old', 'new']);
});

// ---------------------------------------------------------------------------------------------------------
// state/event-log-service.js
// ---------------------------------------------------------------------------------------------------------

const ok = () => ({ok: true});
const status = code => () => ({ok: false, status: code});
const networkError = () => Promise.reject(new TypeError('network down'));
const hang = request => new Promise((_, reject) => {
    request.options.signal.addEventListener('abort', () => reject(new Error('aborted')));
});

const createEventLog = ({
    records = new Map(), idb = {}, openFailures = [], txFailures = [],
    crypto = {randomUUID: (() => {
        let n = 0;
        return () => `uuid-${++n}`;
    })()},
    browserAPI, manifest = () => ({version: '9.9.9'}), urlService,
    reporting = {endpoint: 'https://report.example/collect', authToken: ''},
    identity = {deviceTag: 'dev', siteId: 'site'}, proxyOrigin,
} = {}) => {
    const fake = createFakeIdb({records, ...idb});
    fake.ctl.openFailures.push(...openFailures);
    fake.ctl.txFailures.push(...txFailures);
    const timers = createTimers();
    const clock = {now: T0};
    const {logs, console} = createConsole();
    const requests = [];
    const responder = {next: [], fallback: ok};
    const runtimeCalls = [];
    const policyState = {reporting, identity, proxyOrigin};

    const policyService = {
        getEndpointIdentity: async () => {
            if (policyState.identity instanceof Error) {
                throw policyState.identity;
            }
            return policyState.identity;
        },
        getReportingConfig: async () => policyState.reporting,
    };

    if (proxyOrigin !== undefined) {
        policyService.getProxyOrigin = async () => policyState.proxyOrigin;
    }

    const context = vm.createContext({
        console,
        URL,
        AbortController,
        Date: {now: () => clock.now},
        setTimeout: timers.setTimeout,
        clearTimeout: timers.clearTimeout,
        indexedDB: fake.indexedDB,
        crypto,
        fetch: (url, options) => {
            const request = {url, options, body: options.body ? JSON.parse(options.body) : undefined};
            requests.push(request);
            const reply = responder.next.length > 0 ? responder.next.shift() : responder.fallback;
            return Promise.resolve().then(() => reply(request));
        },
        OspreyBrowserAPI: browserAPI || {api: {runtime: {getManifest: manifest}}},
        OspreyPolicyService: policyService,
        OspreyUrlService: urlService,
        OspreyProviderRuntimeFactory: {
            createRuntime: async options => {
                runtimeCalls.push(plain(options));
                return {effectiveState: {app: {disableAllProviders: false}}, providers: [{state: {enabled: true}}]};
            },
        },
    });
    load(context, 'state/event-log-service.js');
    return {
        log: context.OspreyEventLogService, ctl: fake.ctl, records, timers, clock, logs, requests, responder,
        runtimeCalls, policyState, context,
    };
};

test('event log: events arriving faster than the flush delay are still written within it', async () => {
    const h = createEventLog();
    const advance = clockTimers({context: h.context, clock: h.clock});
    await h.log.getEvents();
    await h.log.recordDetection({url: 'https://quiet.example/', providerId: 'p', verdict: 'malicious'});
    await advance(250);
    assert.equal(h.records.get(logKey)?.events.length, 1, 'a lone event is written');

    // An event every 200 ms, each one sooner than the 250 ms flush delay.
    for (let i = 0; i < 5; i++) {
        await h.log.recordDetection({url: `https://e${i}.example/`, providerId: 'p', verdict: 'malicious'});
        await advance(200);
    }
    assert.ok(h.records.get(logKey)?.events.some(event => event.url === 'https://e0.example/'));
});

test('event log: a new event writes on its usual delay instead of waiting out a slower retry', async () => {
    const h = createEventLog();
    const advance = clockTimers({context: h.context, clock: h.clock});
    await h.log.getEvents();
    h.ctl.txFailures.push({mode: 'readwrite', kind: 'abort'});
    await h.log.recordDetection({url: 'https://failed.example/', providerId: 'p', verdict: 'malicious'});
    await advance(250);
    assert.equal(h.records.get(logKey), undefined, 'the first write failed and a 5 s retry waits');

    await h.log.recordDetection({url: 'https://next.example/', providerId: 'p', verdict: 'malicious'});
    await advance(250);
    assert.equal(h.records.get(logKey)?.events.length, 2);
});

const storedEvent = (overrides = {}) => ({
    id: 'e', ts: T0 - 1000, type: 'block', action: null, url: 'https://stored.example/', providerId: 'p',
    verdict: 'malicious', kind: null, target: null, detail: null, localOnly: false, deviceTag: '', siteId: '',
    version: '1', reported: false, ...overrides,
});
const storedLog = events => new Map([[logKey, {version: 1, events}]]);

test('event log: exposes its alarm names and intervals', () => {
    const {log} = createEventLog();
    assert.equal(log.reportFlushAlarmName, 'osprey-report-flush');
    assert.equal(log.reportFlushIntervalMinutes, 5);
    assert.equal(log.heartbeatAlarmName, 'osprey-heartbeat');
    assert.equal(log.heartbeatIntervalMinutes, 15);
});

test('event log: the store is created only when missing, and a closed or replaced connection is reopened', async () => {
    const h = createEventLog({idb: {upgrade: true, hasStore: false}});
    await h.log.recordDetection({url: 'https://a.example/', providerId: 'p', verdict: 'malicious'});
    assert.deepEqual(h.ctl.createdStores, ['kv']);
    assert.deepEqual(h.ctl.opens, [['osprey_cache', 1]]);

    h.ctl.dbs[0].onclose();
    h.timers.fire();
    await settle();
    assert.equal(h.ctl.opens.length, 2);
    assert.equal(h.records.get(logKey).events.length, 1);

    h.ctl.dbs[1].onversionchange();
    assert.equal(h.ctl.dbs[1].closed, true);
    await h.log.recordDetection({url: 'https://b.example/'});
    h.timers.fire();
    await settle();
    assert.equal(h.ctl.opens.length, 3);
    assert.equal(h.records.get(logKey).events.length, 2);

    const existing = createEventLog({idb: {upgrade: true, hasStore: true}});
    await existing.log.getEvents();
    assert.deepEqual(existing.ctl.createdStores, []);
});

test('event log: events recorded while the stored log is unreadable are kept and merged once it loads', async () => {
    const h = createEventLog({
        records: storedLog([storedEvent({id: 'old'})]),
        openFailures: ['error', 'blocked'],
    });
    const event = await h.log.recordDetection({url: 'https://new.example/', providerId: 'p', verdict: 'malicious'});
    assert.equal(event.url, 'https://new.example/');
    const retryMessage = 'OspreyEventLogService failed to load event log; will retry';
    assert.equal(h.logs.warn.at(-1)[0], retryMessage);
    assert.equal(h.logs.warn.at(-1)[1], h.ctl.lastOpenError);

    assert.deepEqual(plain(await h.log.getEvents()).map(entry => entry.id), [event.id]);
    assert.equal(h.logs.warn.at(-1)[0], retryMessage);
    assert.equal(h.logs.warn.at(-1)[1].message, 'IndexedDB open blocked');
    // Nothing is written while the stored log is unreadable.
    assert.deepEqual(h.timers.delays(), []);
    assert.deepEqual(h.records.get(logKey).events.map(entry => entry.id), ['old']);

    assert.deepEqual(plain(await h.log.getEvents()).map(entry => entry.id), ['old', event.id]);
    assert.deepEqual(h.timers.delays(), [250]);
    h.timers.fire();
    await settle();
    assert.deepEqual(h.records.get(logKey).events.map(entry => entry.id), ['old', event.id]);
});

test('event log: an aborted or failed read is retried rather than replaced by an empty log', async () => {
    const readError = new Error('read failed');
    const h = createEventLog({
        records: storedLog([storedEvent({id: 'old'})]),
        txFailures: [
            {mode: 'readonly', kind: 'abort'},
            {mode: 'readonly', kind: 'error', error: readError},
            {mode: 'readonly', kind: 'error'},
            {mode: 'readonly', kind: 'abort', error: readError},
        ],
    });
    const first = await h.log.recordLocal('note', {detail: 'one'});
    assert.equal(h.logs.warn.at(-1)[1].message, 'IndexedDB transaction aborted');
    const second = await h.log.recordLocal('note', {detail: 'two'});
    assert.equal(h.logs.warn.at(-1)[1], readError);
    assert.deepEqual(plain(await h.log.getEvents()).map(entry => entry.detail), ['one', 'two']);
    assert.equal(h.logs.warn.at(-1)[1].message, 'IndexedDB transaction error');
    assert.deepEqual(plain(await h.log.getEvents()).map(entry => entry.detail), ['one', 'two']);
    assert.equal(h.logs.warn.at(-1)[1], readError);

    assert.deepEqual(plain(await h.log.getEvents()).map(entry => entry.id), ['old', first.id, second.id]);
});

test('event log: at most 1000 events are kept while the log is unreadable, and the merged log stays at 1000', async () => {
    const h = createEventLog({
        records: storedLog(Array.from({length: 5}, (_, i) => storedEvent({id: `s${i}`}))),
        openFailures: Array.from({length: 1001}, () => 'error'),
    });

    for (let i = 0; i < 1001; i++) {
        await h.log.recordLocal('note', {detail: String(i)});
    }

    const events = plain(await h.log.getEvents());
    assert.equal(events.length, 1000);
    assert.equal(events[0].detail, '1');
    assert.equal(events.at(-1).detail, '1000');
});

test('event log: a stored log is normalized, filtered by age, and capped', async () => {
    const full = storedEvent({
        id: 'full', ts: T0 - 5000, type: 'bypass', action: 'continue', url: 'https://full.example/', providerId: 'p',
        verdict: 'phishing', kind: 'k', target: 't', detail: 'd', deviceTag: 'dt', siteId: 'si', version: '1.0',
        reported: true,
    });
    const local = {
        id: 'local', ts: T0 - 4000, type: 'domain_intel', localOnly: true, kind: 'protected_lookalike',
        target: 'example.com', detail: 'homograph', url: 'https://l.example/',
    };
    const wrong = {
        id: 7, ts: String(T0 - 3000), type: 'weird', action: 1, url: 2, providerId: 3, verdict: 4, kind: 5,
        target: 6, detail: 8, localOnly: 'yes', deviceTag: 9, siteId: 10, version: 11, reported: 'yes',
    };
    const localWrongType = {id: 'lw', ts: T0 - 2000, type: 5, localOnly: true};
    const noTs = {id: 'nots'};
    const old = storedEvent({id: 'old', ts: T0 - 31 * DAY});
    const h = createEventLog({records: storedLog([full, null, 'text', local, wrong, localWrongType, noTs, old])});

    assert.deepEqual(plain(await h.log.getEvents()), [
        {
            id: 'full', ts: T0 - 5000, type: 'bypass', action: 'continue', url: 'https://full.example/', providerId: 'p',
            verdict: 'phishing', deviceTag: 'dt', siteId: 'si', version: '1.0',
        },
        {
            id: 'local', ts: T0 - 4000, type: 'domain_intel', action: null, url: 'https://l.example/', providerId: null,
            verdict: null, deviceTag: '', siteId: '', version: '', kind: 'protected_lookalike', target: 'example.com',
            detail: 'homograph',
        },
        {
            id: '', ts: T0 - 3000, type: 'block', action: null, url: '', providerId: null, verdict: null,
            deviceTag: '', siteId: '', version: '',
        },
        {
            id: 'lw', ts: T0 - 2000, type: 'block', action: null, url: '', providerId: null, verdict: null,
            deviceTag: '', siteId: '', version: '', kind: null, target: null, detail: null,
        },
    ]);

    // Only the unreported, non-local event is sent: the stored reported flag is kept.
    const result = plain(await h.log.flushToReporting());
    assert.deepEqual(result, {ok: true, sent: 1});
    assert.deepEqual(h.requests[0].body.events.map(entry => entry.id), ['']);

    for (const stored of [{version: 1}, 'garbage']) {
        const empty = createEventLog({records: new Map([[logKey, stored]])});
        assert.deepEqual(plain(await empty.log.getEvents()), []);
    }

    const many = createEventLog({
        records: storedLog(Array.from({length: 1005}, (_, i) => storedEvent({id: `m${i}`, ts: T0 - 2000 + i}))),
    });
    const events = plain(await many.log.getEvents());
    assert.equal(events.length, 1000);
    assert.equal(events[0].id, 'm5');
    assert.equal(events.at(-1).id, 'm1004');
});

test('event log: events older than 30 days are pruned on read, on append, and before reporting', async () => {
    // No endpoint, so the report each detection schedules sends nothing.
    const h = createEventLog({reporting: {endpoint: '', authToken: ''}});
    await h.log.recordDetection({url: 'https://a.example/'});
    await h.log.recordDetection({url: 'https://b.example/'});
    h.timers.fire();
    await settle();

    h.clock.now = T0 + 30 * DAY + 1;
    assert.deepEqual(plain(await h.log.getEvents()), []);
    assert.deepEqual(h.timers.delays(), [250]);
    h.timers.fire();
    await settle();
    assert.deepEqual(h.records.get(logKey).events, []);
    assert.deepEqual(plain(await h.log.getEvents()), []);
    assert.deepEqual(h.timers.delays(), []);

    const appended = createEventLog();
    await appended.log.recordDetection({url: 'https://old.example/'});
    appended.clock.now = T0 + 31 * DAY;
    await appended.log.recordDetection({url: 'https://new.example/'});
    assert.deepEqual(plain(await appended.log.getEvents()).map(entry => entry.url), ['https://new.example/']);

    const reported = createEventLog();
    await reported.log.recordDetection({url: 'https://old.example/'});
    // Only the write: the event must still be unsent when it expires.
    reported.timers.fire(ms => ms === 250);
    await settle();
    reported.clock.now = T0 + 31 * DAY;
    assert.deepEqual(plain(await reported.log.flushToReporting()), {ok: true, sent: 0});
    assert.equal(reported.requests.length, 0);
    assert.deepEqual(reported.timers.delays(), [250, 500]);
});

test('event log: a failed write is retried five times with growing delays, then waits for the next change', async () => {
    // No endpoint, so the 500 ms report each detection schedules makes no writes of its own.
    const h = createEventLog({reporting: {endpoint: '', authToken: ''}});
    await h.log.recordDetection({url: 'https://a.example/'});
    assert.deepEqual(h.timers.delays(), [250, 500]);

    const failures = [
        {kind: 'abort', error: new Error('quota')}, {kind: 'abort'}, {kind: 'error', error: new Error('io')},
        {kind: 'error'}, {kind: 'abort'}, {kind: 'abort'},
    ];
    const messages = ['quota', 'IndexedDB transaction aborted', 'io', 'IndexedDB transaction error',
        'IndexedDB transaction aborted', 'IndexedDB transaction aborted'];

    for (let i = 0; i < failures.length; i++) {
        h.ctl.txFailures.push({mode: 'readwrite', ...failures[i]});
        h.timers.fire();
        await settle();
        assert.equal(h.logs.warn.at(-1)[0], 'OspreyEventLogService failed to persist event log');
        assert.equal(h.logs.warn.at(-1)[1].message, messages[i]);
        assert.deepEqual(h.timers.delays(), i < 5 ? [5000 * (i + 1)] : []);
    }

    assert.equal(h.records.has(logKey), false);

    await h.log.recordDetection({url: 'https://b.example/'});
    assert.deepEqual(h.timers.delays(), [250, 500]);
    h.timers.fire();
    await settle();
    assert.deepEqual(h.records.get(logKey).events.map(entry => entry.url), ['https://a.example/', 'https://b.example/']);

    // The failure count was reset by the successful write.
    h.ctl.txFailures.push({mode: 'readwrite', kind: 'abort'});
    await h.log.recordDetection({url: 'https://c.example/'});
    h.timers.fire();
    await settle();
    assert.deepEqual(h.timers.delays(), [5000]);
});

test('event log: event ids come from randomUUID, then random bytes, then Math.random', async () => {
    const hex = byte => byte.toString(16).padStart(2, '0').repeat(16);
    const cases = [
        [{randomUUID: () => 'uuid-x'}, id => assert.equal(id, 'uuid-x')],
        [{randomUUID: () => '', getRandomValues: bytes => bytes.fill(0xab)}, id => assert.equal(id, `${T0}-${hex(0xab)}`)],
        [{
            randomUUID() {
                throw new Error('no uuid');
            }, getRandomValues: bytes => bytes.fill(1),
        }, id => assert.equal(id, `${T0}-${hex(1)}`)],
        [{getRandomValues: bytes => bytes.fill(0x0f)}, id => assert.equal(id, `${T0}-${hex(0x0f)}`)],
        [null, id => assert.match(id, new RegExp(`^${T0}-[0-9a-z]*$`))],
        [{
            getRandomValues() {
                throw new Error('no entropy');
            },
        }, id => assert.match(id, new RegExp(`^${T0}-[0-9a-z]*$`))],
    ];

    for (const [crypto, check] of cases) {
        const h = createEventLog({crypto});
        const event = await h.log.recordDetection({url: 'https://a.example/'});
        check(event.id);
    }
});

test('event log: URLs lose their query, fragment, and credentials before they are stored', async () => {
    const plainLog = createEventLog();
    const record = async (log, url) => (await log.recordDetection({url})).url;
    assert.equal(await record(plainLog.log, 'https://user:pw@host.example/path?token=1#frag'), 'https://host.example/path');
    assert.equal(await record(plainLog.log, ''), '');
    assert.equal(await record(plainLog.log, undefined), '');
    assert.equal(await record(plainLog.log, 'not a url'), '');

    const normalizing = createEventLog({
        urlService: {normalizeLookupUrl: url => (url.includes('keep') ? 'https://normalized.example/keep?id=1' : '')},
    });
    assert.equal(await record(normalizing.log, 'https://a.example/keep?id=1&token=2'), 'https://normalized.example/keep?id=1');
    assert.equal(await record(normalizing.log, 'https://a.example/drop?token=2'), 'https://a.example/drop');

    const noNormalizer = createEventLog({urlService: {}});
    assert.equal(await record(noNormalizer.log, 'https://a.example/x?y=1'), 'https://a.example/x');
});

test('event log: the extension version is read once and falls back to empty', async () => {
    let calls = 0;
    const counted = createEventLog({
        manifest: () => {
            calls++;
            return {version: '2.0'};
        },
    });
    assert.equal((await counted.log.recordDetection({})).version, '2.0');
    assert.equal((await counted.log.recordDetection({})).version, '2.0');
    assert.equal(calls, 1);

    const throwing = () => {
        throw new Error('no runtime');
    };

    for (const options of [
        {manifest: undefined, browserAPI: {api: {runtime: {}}}},
        {browserAPI: {}},
        {manifest: () => ({version: 2})},
        {manifest: () => null},
        {manifest: throwing},
    ]) {
        const h = createEventLog(options);
        assert.equal((await h.log.recordDetection({})).version, '');
    }
});

test('event log: detection, override, and local events record their own fields', async () => {
    const h = createEventLog();
    const detection = await h.log.recordDetection({url: 'https://a.example/', providerId: 5});
    assert.deepEqual({type: detection.type, action: detection.action, providerId: detection.providerId,
        verdict: detection.verdict, localOnly: detection.localOnly, deviceTag: detection.deviceTag,
        siteId: detection.siteId, reported: detection.reported},
    {type: 'block', action: null, providerId: null, verdict: null, localOnly: false, deviceTag: 'dev',
        siteId: 'site', reported: false});

    const override = await h.log.recordOverride({url: 'https://b.example/', providerId: 'p', verdict: 'phishing',
        action: 'continue'});
    assert.deepEqual([override.type, override.action, override.providerId, override.verdict],
        ['bypass', 'continue', 'p', 'phishing']);
    assert.equal((await h.log.recordOverride()).action, null);
    assert.equal((await h.log.recordDetection()).url, '');

    const local = await h.log.recordLocal('scan_note', {url: 'https://c.example/', kind: 'k', target: 't', detail: 'd'});
    assert.deepEqual([local.type, local.kind, local.target, local.detail, local.localOnly],
        ['scan_note', 'k', 't', 'd', true]);
    const bare = await h.log.recordLocal('scan_note', {kind: 1});
    assert.deepEqual([bare.kind, bare.target, bare.detail, bare.url], [null, null, null, '']);
    assert.equal((await h.log.recordLocal('scan_note')).type, 'scan_note');
    assert.equal(plain(await h.log.getEvents()).length, 7);
});

test('event log: a failed identity lookup records nothing and is logged per event kind', async () => {
    const h = createEventLog({identity: new Error('policy unavailable')});
    assert.equal(await h.log.recordDetection({url: 'https://a.example/'}), undefined);
    assert.equal(await h.log.recordOverride({url: 'https://a.example/'}), undefined);
    assert.equal(await h.log.recordLocal('note', {}), undefined);
    assert.deepEqual(h.logs.warn.map(args => [args[0], args[1].message]), [
        ['OspreyEventLogService failed to record detection event', 'policy unavailable'],
        ['OspreyEventLogService failed to record override event', 'policy unavailable'],
        ['OspreyEventLogService failed to record local event', 'policy unavailable'],
    ]);
    assert.deepEqual(plain(await h.log.getEvents()), []);
});

test('event log: the log keeps the newest 1000 events', async () => {
    const h = createEventLog({
        records: storedLog(Array.from({length: 1000}, (_, i) => storedEvent({id: `s${i}`, ts: T0 - 5000 + i}))),
    });
    const event = await h.log.recordDetection({url: 'https://new.example/'});
    const events = plain(await h.log.getEvents());
    assert.equal(events.length, 1000);
    assert.equal(events[0].id, 's1');
    assert.equal(events.at(-1).id, event.id);
});

test('event log: reporting sends pending events with the token, marks them reported, and does not resend them', async () => {
    const h = createEventLog({reporting: {endpoint: 'https://report.example/collect', authToken: 'token-1'}});
    const event = await h.log.recordDetection({url: 'https://bad.example/', providerId: 'p', verdict: 'malicious'});
    await h.log.recordLocal('domain_intel', {url: 'https://l.example/', kind: 'k'});

    assert.deepEqual(plain(await h.log.flushToReporting()), {ok: true, sent: 1});
    const [request] = h.requests;
    assert.equal(request.url, 'https://report.example/collect');
    assert.deepEqual([request.options.method, request.options.credentials, request.options.cache, request.options.redirect],
        ['POST', 'omit', 'no-store', 'follow']);
    assert.deepEqual(plain(request.options.headers), {'Content-Type': 'application/json', Authorization: 'Bearer token-1'});
    assert.deepEqual(request.body, {
        kind: 'events', schemaVersion: 1, sentAt: T0, deviceTag: 'dev', siteId: 'site', version: '9.9.9',
        events: [{
            id: event.id, ts: T0, type: 'block', action: null, url: 'https://bad.example/', providerId: 'p',
            verdict: 'malicious', deviceTag: 'dev', siteId: 'site', version: '9.9.9',
        }],
    });
    assert.equal(h.records.get(logKey).events.find(entry => entry.id === event.id).reported, true);
    assert.equal(h.records.get(logKey).events.find(entry => entry.localOnly).reported, false);

    assert.deepEqual(plain(await h.log.flushToReporting()), {ok: true, sent: 0});
    assert.equal(h.requests.length, 1);
});

test('event log: a detection or override reaches the endpoint right away, without waiting for the flush alarm', async () => {
    const h = createEventLog();
    const advance = clockTimers({context: h.context, clock: h.clock});
    await h.log.getEvents();

    // A page flagged by several providers at once is sent as one batch.
    await h.log.recordDetection({url: 'https://bad.example/', providerId: 'a', verdict: 'malicious'});
    await h.log.recordDetection({url: 'https://bad.example/', providerId: 'b', verdict: 'phishing'});
    await advance(500);
    assert.deepEqual(h.requests.map(request => request.body.events.map(event => event.providerId)), [['a', 'b']]);

    await h.log.recordOverride({url: 'https://bad.example/', providerId: 'a', verdict: 'malicious', action: 'continue'});
    await advance(500);
    assert.deepEqual(h.requests.at(-1).body.events.map(event => event.type), ['bypass']);

    // Local-only events are never reported, so they send nothing.
    await h.log.recordLocal('domain_intel', {url: 'https://l.example/', kind: 'k'});
    await advance(500);
    assert.equal(h.requests.length, 2);
});

test('event log: a detection recorded while a report is in flight is sent once that report ends', async () => {
    const h = createEventLog();
    const advance = clockTimers({context: h.context, clock: h.clock});
    await h.log.getEvents();
    let release;
    h.responder.next.push(() => new Promise(resolve => {
        release = () => resolve({ok: true});
    }));

    await h.log.recordDetection({url: 'https://first.example/'});
    await advance(500);
    assert.equal(h.requests.length, 1);

    await h.log.recordDetection({url: 'https://second.example/'});
    await advance(500);
    assert.equal(h.requests.length, 1, 'the second waits for the first report');
    release();
    await settle();
    assert.deepEqual(h.requests.map(request => request.body.events.map(event => event.url)),
        [['https://first.example/'], ['https://second.example/']]);
});

test('event log: an immediate report that fails is logged and left for the flush alarm', async () => {
    const h = createEventLog();
    const advance = clockTimers({context: h.context, clock: h.clock});
    await h.log.getEvents();
    let rejectInFlight;
    h.context.OspreyPolicyService.getReportingConfig = () => new Promise((_, reject) => {
        rejectInFlight = reject;
    });

    // The alarm's report is in flight when the detection is recorded; it then fails, and so does the follow-up.
    const alarmReport = h.log.flushToReporting();
    await h.log.recordDetection({url: 'https://a.example/'});
    await advance(500);
    h.context.OspreyPolicyService.getReportingConfig = async () => {
        throw new Error('policy unreadable');
    };
    rejectInFlight(new Error('policy busy'));
    await assert.rejects(alarmReport, /policy busy/);
    await settle();
    assert.equal(h.requests.length, 0);
    assert.deepEqual(h.logs.warn.map(args => args[0]), ['OspreyEventLogService failed to report events']);
});

test('event log: after a report that could not reach the endpoint, new events wait for the flush alarm', async () => {
    const h = createEventLog();
    const advance = clockTimers({context: h.context, clock: h.clock});
    await h.log.getEvents();
    h.responder.next.push(status(400));
    await h.log.recordDetection({url: 'https://a.example/'});
    const alarmReport = h.log.flushToReporting();
    await h.log.recordDetection({url: 'https://b.example/'});
    await advance(500);
    assert.deepEqual(plain(await alarmReport), {ok: false, reason: 'post-failed', sent: 0});
    await settle();
    assert.equal(h.requests.length, 1);
});

test('event log: reporting and heartbeats need an endpoint', async () => {
    const h = createEventLog({reporting: {endpoint: '', authToken: 'x'}});
    await h.log.recordDetection({url: 'https://a.example/'});
    assert.deepEqual(plain(await h.log.flushToReporting()), {ok: false, reason: 'no-endpoint'});
    assert.deepEqual(plain(await h.log.sendHeartbeat()), {ok: false, reason: 'no-endpoint'});
    assert.equal(h.requests.length, 0);
});

test('event log: a client error is not retried and leaves the events pending', async () => {
    const h = createEventLog();
    await h.log.recordDetection({url: 'https://a.example/'});
    h.responder.next.push(status(400));
    assert.deepEqual(plain(await h.log.flushToReporting()), {ok: false, reason: 'post-failed', sent: 0});
    assert.equal(h.requests.length, 1);
    assert.deepEqual(plain(h.requests[0].options.headers), {'Content-Type': 'application/json'});
    assert.equal(h.logs.warn.at(-1)[0], 'OspreyEventLogService reporting endpoint rejected request with HTTP 400');
    assert.equal(h.timers.fired.some(ms => ms >= 1000), false);

    assert.deepEqual(plain(await h.log.flushToReporting()), {ok: true, sent: 1});
});

test('event log: rate limits, server errors, network errors, and timeouts are retried with backoff', async () => {
    const recovering = createEventLog();
    await recovering.log.recordDetection({url: 'https://a.example/'});
    recovering.responder.next.push(status(429), status(500), ok);
    assert.deepEqual(plain(await drive(recovering.log.flushToReporting(), recovering.timers)), {ok: true, sent: 1});
    assert.equal(recovering.requests.length, 3);
    assert.deepEqual(recovering.timers.fired.filter(ms => ms >= 1000), [1000, 2000]);

    const offline = createEventLog();
    await offline.log.recordDetection({url: 'https://a.example/'});
    offline.responder.next.push(networkError, networkError, networkError);
    assert.deepEqual(plain(await drive(offline.log.flushToReporting(), offline.timers)),
        {ok: false, reason: 'post-failed', sent: 0});
    assert.equal(offline.requests.length, 3);
    assert.deepEqual(offline.logs.warn.filter(args => args[0].includes('reporting request attempt'))
        .map(args => [args[0], args[1].message]), [
        ['OspreyEventLogService reporting request attempt 1 failed', 'network down'],
        ['OspreyEventLogService reporting request attempt 2 failed', 'network down'],
        ['OspreyEventLogService reporting request attempt 3 failed', 'network down'],
    ]);
    assert.deepEqual(offline.timers.fired.filter(ms => ms >= 1000), [1000, 2000]);
    assert.equal(offline.records.get(logKey).events[0].reported, false);

    const slow = createEventLog();
    await slow.log.recordDetection({url: 'https://a.example/'});
    slow.responder.next.push(hang, ok);
    assert.deepEqual(plain(await drive(slow.log.flushToReporting(), slow.timers)), {ok: true, sent: 1});
    assert.equal(slow.requests[0].options.signal.aborted, true);
    assert.ok(slow.timers.fired.includes(15000));
    assert.equal(slow.logs.warn.at(-1)[0], 'OspreyEventLogService reporting request attempt 1 failed');
});

test('event log: a failed batch keeps the earlier batches marked as reported', async () => {
    const h = createEventLog({
        records: storedLog(Array.from({length: 250}, (_, i) => storedEvent({id: `s${i}`, ts: T0 - 1000 + i}))),
    });
    h.responder.next.push(ok, status(400));
    assert.deepEqual(plain(await h.log.flushToReporting()), {ok: false, reason: 'post-failed', sent: 200});
    assert.deepEqual(h.requests.map(request => request.body.events.length), [200, 50]);
    assert.equal(h.records.get(logKey).events.filter(entry => entry.reported).length, 200);

    assert.deepEqual(plain(await h.log.flushToReporting()), {ok: true, sent: 50});
    assert.deepEqual(h.requests[2].body.events.map(entry => entry.id), Array.from({length: 50}, (_, i) => `s${200 + i}`));
    assert.equal(h.records.get(logKey).events.every(entry => entry.reported), true);

    const firstFails = createEventLog({records: storedLog([storedEvent()])});
    firstFails.responder.next.push(status(403));
    const writes = firstFails.ctl.modes.filter(mode => mode === 'readwrite').length;
    assert.deepEqual(plain(await firstFails.log.flushToReporting()), {ok: false, reason: 'post-failed', sent: 0});
    assert.equal(firstFails.ctl.modes.filter(mode => mode === 'readwrite').length, writes);
});

test('event log: a heartbeat without a proxy origin getter reports no proxy and skips the probe', async () => {
    const h = createEventLog();
    assert.deepEqual(plain(await h.log.sendHeartbeat()), {ok: true});
    assert.equal(h.requests.length, 1);
    assert.deepEqual(h.requests[0].body, {
        kind: 'heartbeat', schemaVersion: 1, sentAt: T0, installed: true, enabled: true, version: '9.9.9',
        deviceTag: 'dev', siteId: 'site', proxyOrigin: '', proxyReachable: false,
    });
    assert.deepEqual(h.runtimeCalls, [{fresh: true}]);

    const empty = createEventLog({proxyOrigin: ''});
    assert.deepEqual(plain(await empty.log.sendHeartbeat()), {ok: true});
    assert.equal(empty.requests.length, 1);
    assert.equal(empty.requests[0].body.proxyReachable, false);
});

test('event log: a heartbeat probes the proxy origin and reports whether it answered', async () => {
    for (const [reply, reachable] of [[ok, true], [networkError, false], [hang, false]]) {
        const h = createEventLog({proxyOrigin: 'https://proxy.example'});
        h.responder.next.push(reply);
        assert.deepEqual(plain(await drive(h.log.sendHeartbeat(), h.timers)), {ok: true});
        const [probe, post] = h.requests;
        assert.equal(probe.url, 'https://proxy.example');
        assert.deepEqual([probe.options.method, probe.options.mode, probe.options.credentials, probe.options.cache],
            ['GET', 'no-cors', 'omit', 'no-store']);
        assert.equal(post.body.proxyOrigin, 'https://proxy.example');
        assert.equal(post.body.proxyReachable, reachable);

        if (reply === hang) {
            assert.equal(probe.options.signal.aborted, true);
            assert.ok(h.timers.fired.includes(5000));
        }
    }
});

test('event log: a heartbeat that cannot be delivered reports the failure', async () => {
    const h = createEventLog();
    h.responder.next.push(status(503), status(503), status(503));
    assert.deepEqual(plain(await drive(h.log.sendHeartbeat(), h.timers)), {ok: false, reason: 'post-failed'});
    assert.equal(h.requests.length, 3);
});
