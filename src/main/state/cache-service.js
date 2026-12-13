/*
 * Copyright (C) 2024-2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */
'use strict';

globalThis.OspreyCacheService = (() => {
    const browserAPI = globalThis.OspreyBrowserAPI;
    const urlService = globalThis.OspreyUrlService;
    const protectionResult = globalThis.OspreyProtectionResult;
    const policyService = globalThis.OspreyPolicyService;

    const cacheKey = 'osprey_cache';
    const metaKey = cacheKey;
    const shardPrefix = `${cacheKey}::p::`;
    const shardKey = providerId => `${shardPrefix}${providerId}`;

    // A provider's entries are spread over buckets by lookup key, each stored under its own key, so a
    // flush rewrites only the buckets whose entries changed rather than the provider's whole cache.
    // The index record names this layout; without it, each provider is one record under shardKey.
    const bucketLayout = 2;
    const bucketCount = 16;
    const bucketKey = (providerId, bucket) => `${cacheKey}::b${bucket}::${providerId}`;

    // FNV-1a, so an entry stays in the same bucket across worker restarts.
    const bucketOf = lookupKey => {
        let hash = 0x811c9dc5;

        for (let i = 0; i < lookupKey.length; i++) {
            hash ^= lookupKey.charCodeAt(i);
            hash = Math.imul(hash, 0x01000193);
        }
        return (hash >>> 0) % bucketCount;
    };

    const flushDelay = 500;
    const maxFlushRetryDelay = 5 * 60 * 1000;
    let flushFailures = 0;

    const maxEntriesPerMap = 500;
    const pruneThreshold = Math.floor(maxEntriesPerMap * 0.9);

    const idb = (() => {
        const dbName = 'osprey_cache';
        const storeName = 'kv';
        const dbVersion = 1;

        let dbPromise = null;

        const openDB = () => {
            if (dbPromise) {
                return dbPromise;
            }

            dbPromise = new Promise((resolve, reject) => {
                const request = globalThis.indexedDB.open(dbName, dbVersion);

                request.onupgradeneeded = () => {
                    const db = request.result;

                    if (!db.objectStoreNames.contains(storeName)) {
                        db.createObjectStore(storeName);
                    }
                };

                request.onsuccess = () => {
                    const db = request.result;

                    db.onclose = () => {
                        dbPromise = null;
                    };

                    db.onversionchange = () => {
                        db.close();
                        dbPromise = null;
                    };

                    resolve(db);
                };

                request.onerror = () => reject(request.error);
                request.onblocked = () => reject(new Error('IndexedDB open blocked'));
            });

            dbPromise.catch(() => {
                dbPromise = null;
            });
            return dbPromise;
        };

        const run = (mode, fn) => openDB().then(db => new Promise((resolve, reject) => {
            const tx = db.transaction(storeName, mode);
            const store = tx.objectStore(storeName);
            const result = fn(store);

            tx.oncomplete = () => resolve(result);
            tx.onabort = () => reject(tx.error || new Error('IndexedDB transaction aborted'));
            tx.onerror = () => reject(tx.error || new Error('IndexedDB transaction error'));
        }));

        const getMany = keys => run('readonly', store => {
            const out = {};

            for (const key of keys) {
                const request = store.get(key);

                request.onsuccess = () => {
                    if (request.result !== undefined) {
                        out[key] = request.result;
                    }
                };
            }
            return out;
        });

        const setMany = payload => run('readwrite', store => {
            for (const key of Object.keys(payload)) {
                store.put(payload[key], key);
            }
        });

        const removeMany = keys => run('readwrite', store => {
            for (const key of keys) {
                store.delete(key);
            }
        });

        return {
            getMany,
            setMany,
            removeMany,
        };
    })();

    let cacheSnapshot = null;
    let loadingPromise = null;
    let flushTimer = null;
    let flushDueAt = 0;
    let flushPromise = null;
    let flushResolver = null;
    let activeFlush = null;

    const dirtyProviders = new Set();
    let metaDirty = false;

    // What storage holds for each provider, as the record objects the snapshot held when they were
    // written. Records are replaced, never changed in place, so another object means a changed entry.
    const persistedProviders = new Map();
    // Records in the older one-per-provider layout, removed once their entries are stored in buckets.
    let legacyShardKeys = [];

    const processing = new Map();
    const processingTabs = new Map();
    let parsedAllowPatternsCache = null;

    const defaultSnapshot = () => ({version: 3, globalAllowPatterns: [], providers: new Map()});

    const markProviderDirty = providerId => {
        if (providerId) {
            dirtyProviders.add(providerId);
        }
    };

    const markMetaDirty = () => {
        metaDirty = true;
    };

    const normalizeEntryMap = value => {
        const map = new Map();

        if (!value || typeof value !== 'object' || Array.isArray(value)) {
            return map;
        }

        for (const [key, entry] of Object.entries(value)) {
            if (entry && typeof entry === 'object') {
                const normalized = {
                    exp: Number(entry.exp) || 0,
                    result: entry.result,
                };

                if (entry.userAllowed) {
                    normalized.userAllowed = true;
                }

                map.set(key, normalized);
            }
        }
        return map;
    };

    const normalizeProvider = (record, discardLegacyAllowed = false) => {
        const allowed = normalizeEntryMap(record?.allowed);

        if (discardLegacyAllowed) {
            for (const [key, entry] of allowed) {
                if (!entry.userAllowed) {
                    allowed.delete(key);
                }
            }
        }
        return {allowed, blocked: normalizeEntryMap(record?.blocked)};
    };

    const normalizePatterns = value => {
        if (!Array.isArray(value)) {
            return [];
        }
        return value.filter(pattern => typeof pattern === 'string' && pattern.startsWith('*.'));
    };

    const normalizeSnapshot = input => {
        /* c8 ignore next -- the only caller (loadSnapshot) passes a record it has already checked is an object */
        const value = input && typeof input === 'object' ? input : {};
        const providers = new Map();

        if (value.providers && typeof value.providers === 'object' && !Array.isArray(value.providers)) {
            for (const [providerId, providerData] of Object.entries(value.providers)) {
                providers.set(providerId, normalizeProvider(providerData, value.version !== 3));
            }
        }

        return {
            version: 3,
            globalAllowPatterns: normalizePatterns(value.globalAllowPatterns),
            providers,
        };
    };

    const ensureProvider = (snapshot, providerId) => {
        let provider = snapshot.providers.get(providerId);

        if (!provider) {
            provider = {allowed: new Map(), blocked: new Map()};
            snapshot.providers.set(providerId, provider);
            markMetaDirty();
        }
        return provider;
    };

    const getRecord = (snapshot, providerId, type, lookupKey) => {
        const record = snapshot.providers.get(providerId)?.[type].get(lookupKey);
        // Expired records stay in the map until the next prune, but must not keep their verdict.
        return record && record.exp >= Date.now() ? record : null;
    };

    const setRecord = async (providerId, type, lookupKey, record) => {
        const snapshot = await getSnapshot();
        const entries = ensureProvider(snapshot, providerId)[type];

        entries.set(lookupKey, record);
        boundEntryMap(entries, Date.now(), record.exp);
        markProviderDirty(providerId);
        scheduleFlush();
    };

    const deleteRecord = async (providerId, type, lookupKey) => {
        const snapshot = await getSnapshot();
        const provider = snapshot.providers.get(providerId);

        if (!provider?.[type].has(lookupKey)) {
            return;
        }

        provider[type].delete(lookupKey);
        markProviderDirty(providerId);
        scheduleFlush();
    };

    // The earliest expiry among each entry map's entries, so a sweep runs only once one can have
    // expired. Unknown until the map is first swept; a removed entry can leave it too early, which
    // costs one sweep that then corrects it.
    const earliestExpiry = new WeakMap();

    const noteExpiry = (entriesMap, exp) => {
        if (exp < earliestExpiry.get(entriesMap)) {
            earliestExpiry.set(entriesMap, exp);
        }
    };

    const pruneExpiredEntries = (entriesMap, now) => {
        if (!entriesMap || entriesMap.size === 0 || earliestExpiry.get(entriesMap) >= now) {
            return false;
        }

        let removed = false;
        let earliest = Infinity;

        for (const [key, entry] of entriesMap.entries()) {
            if (!entry || entry.exp < now) {
                entriesMap.delete(key);
                removed = true;
            } else if (entry.exp < earliest) {
                earliest = entry.exp;
            }
        }

        earliestExpiry.set(entriesMap, earliest);
        return removed;
    };

    // Called after each entry is added, with that entry's expiry.
    const boundEntryMap = (entriesMap, now, addedExp) => {
        noteExpiry(entriesMap, addedExp);

        if (entriesMap.size < pruneThreshold) {
            return false;
        }

        let changed = pruneExpiredEntries(entriesMap, now);
        const overflow = entriesMap.size - maxEntriesPerMap;

        if (overflow > 0) {
            let deleted = 0;

            // Evict cached verdicts before the user's own exclusions, oldest first in each pass.
            for (const evictUserAllowed of [false, true]) {
                for (const [key, entry] of entriesMap) {
                    if (deleted >= overflow) {
                        break;
                    }

                    if (Boolean(entry?.userAllowed) === evictUserAllowed) {
                        entriesMap.delete(key);
                        deleted++;
                    }
                }
            }

            changed = true;
        }
        return changed;
    };

    const createEntryGetter = type => async (providerId, lookupKey) => getRecord(await getSnapshot(), providerId, type, lookupKey);
    const createEntryMarker = (type, createRecord) => async (providerId, lookupKey, ...args) => setRecord(providerId, type, lookupKey, createRecord(...args));
    const processingKey = (providerId, lookupKey) => `${providerId}::${lookupKey}`;

    const ensureFlushPromise = () => {
        if (!flushPromise) {
            flushPromise = new Promise(resolve => {
                flushResolver = resolve;
            });
        }
        return flushPromise;
    };

    const buildMetaRecord = () => ({
        version: cacheSnapshot.version,
        layout: bucketLayout,
        globalAllowPatterns: cacheSnapshot.globalAllowPatterns,
        providerIds: Array.from(cacheSnapshot.providers.keys()),
    });

    const entryTypes = ['allowed', 'blocked'];

    const copyProvider = provider => ({allowed: new Map(provider.allowed), blocked: new Map(provider.blocked)});

    // Buckets holding an entry that was added, replaced or removed since the provider was last stored.
    const changedBuckets = (stored, current) => {
        const buckets = new Set();

        for (const type of entryTypes) {
            const before = stored?.[type];

            for (const [key, entry] of current[type]) {
                if (before?.get(key) !== entry) {
                    buckets.add(bucketOf(key));
                }
            }

            for (const key of before?.keys() ?? []) {
                if (!current[type].has(key)) {
                    buckets.add(bucketOf(key));
                }
            }
        }
        return buckets;
    };

    // Adds the provider's changed buckets to the write, and returns what storage will hold for it.
    const addProviderWrites = (providerId, payload, removeKeys) => {
        const current = cacheSnapshot?.providers.get(providerId);

        if (!current) {
            for (let bucket = 0; bucket < bucketCount; bucket++) {
                removeKeys.push(bucketKey(providerId, bucket));
            }
            return null;
        }

        const contents = new Map();

        for (const bucket of changedBuckets(persistedProviders.get(providerId), current)) {
            contents.set(bucket, {allowed: {}, blocked: {}, size: 0});
        }

        if (contents.size > 0) {
            for (const type of entryTypes) {
                for (const [key, entry] of current[type]) {
                    const content = contents.get(bucketOf(key));

                    if (content) {
                        content[type][key] = entry;
                        content.size++;
                    }
                }
            }
        }

        for (const [bucket, {allowed, blocked, size}] of contents) {
            if (size > 0) {
                payload[bucketKey(providerId, bucket)] = {allowed, blocked};
            } else {
                removeKeys.push(bucketKey(providerId, bucket));
            }
        }
        return copyProvider(current);
    };

    const persistFlush = async () => {
        if (flushTimer) {
            clearTimeout(flushTimer);
            flushTimer = null;
        }

        ensureFlushPromise();

        const providersToWrite = Array.from(dirtyProviders);
        const writeMeta = metaDirty;

        dirtyProviders.clear();
        metaDirty = false;

        const payload = {};
        const removeKeys = [];
        const stored = new Map();

        if (writeMeta) {
            payload[metaKey] = buildMetaRecord();
        }

        for (const providerId of providersToWrite) {
            stored.set(providerId, addProviderWrites(providerId, payload, removeKeys));
        }

        // Old-layout records go only after the index naming the bucket layout has been written.
        const legacyKeys = writeMeta ? legacyShardKeys : [];
        removeKeys.push(...legacyKeys);

        let ok = true;

        try {
            if (Object.keys(payload).length > 0) {
                await idb.setMany(payload);
            }

            if (removeKeys.length > 0) {
                await idb.removeMany(removeKeys);
            }

            for (const [providerId, provider] of stored) {
                if (provider) {
                    persistedProviders.set(providerId, provider);
                } else {
                    persistedProviders.delete(providerId);
                }
            }

            if (legacyKeys.length > 0) {
                legacyShardKeys = [];
            }

            flushFailures = 0;
        } catch (error) {
            flushFailures++;
            ok = false;
            console.error('OspreyCacheService failed to persist cache snapshot', error);

            if (writeMeta) {
                metaDirty = true;
            }

            for (const element of providersToWrite) {
                dirtyProviders.add(element);
            }

            scheduleFlush();
        } finally {
            const resolve = flushResolver;
            flushResolver = null;
            flushPromise = null;

            if (resolve) {
                resolve(ok);
            }
        }
        return ok;
    };

    const flush = async () => {
        while (activeFlush) {
            await activeFlush;
        }

        const write = persistFlush();
        const settled = write.then(() => {
            /* c8 ignore next -- persistFlush catches storage errors, and the code before its try cannot throw once the snapshot is loaded */
        }, () => {
        });
        activeFlush = settled;

        try {
            return await write;
        } finally {
            if (activeFlush === settled) {
                activeFlush = null;
            }
        }
    };

    // After failed writes, back off exponentially so a broken database is not retried in a tight loop.
    // A pending flush due no later than this one already writes the change; restarting it on every
    // change would let steady activity postpone the write for as long as the activity lasts.
    const scheduleFlush = (delayMs = Math.min(flushDelay * 2 ** flushFailures, maxFlushRetryDelay)) => {
        const dueAt = Date.now() + delayMs;

        if (flushTimer) {
            if (flushDueAt <= dueAt) {
                return ensureFlushPromise();
            }

            clearTimeout(flushTimer);
        }

        flushDueAt = dueAt;
        flushTimer = setTimeout(() => {
            flushTimer = null;

            /* c8 ignore next 2 -- flush only rejects if persistFlush does, which it does not (see flush) */
            flush().catch(error => {
                console.error('OspreyCacheService failed to flush cache snapshot', error);
            });
        }, delayMs);
        return ensureFlushPromise();
    };

    const unknownMeta = Symbol('unknown index record');

    // Returns the index record IndexedDB holds once this finishes, or unknownMeta when it could not be read.
    const migrateLegacyLocalCache = async () => {
        try {
            const existing = (await idb.getMany([metaKey]))?.[metaKey];

            if (existing !== undefined) {
                return existing;
            }
        } catch {
            return unknownMeta;
        }

        let localMeta;

        try {
            const metaStored = await browserAPI.storageGet('local', metaKey);
            localMeta = metaStored?.[metaKey];
        } catch {
            return undefined;
        }

        if (localMeta === undefined) {
            return undefined;
        }

        const providerIds = localMeta && Array.isArray(localMeta.providerIds) ?
            localMeta.providerIds.filter(id => typeof id === 'string' && id.length > 0) : [];

        const legacyShardKeys = providerIds.map(shardKey);

        let shardStored = {};

        if (legacyShardKeys.length > 0) {
            try {
                shardStored = await browserAPI.storageGet('local', legacyShardKeys) || {};
            } catch (error) {
                // Migrating without the shards would then delete them, so leave everything for the next attempt.
                console.warn('OspreyCacheService failed to read legacy cache shards; keeping them for the next attempt', error);
                return undefined;
            }
        }

        const payload = {[metaKey]: localMeta};

        for (const key of legacyShardKeys) {
            if (shardStored[key] !== undefined) {
                payload[key] = shardStored[key];
            }
        }

        let written = false;

        try {
            await idb.setMany(payload);
            written = true;
            await browserAPI.storageRemove('local', [metaKey, ...legacyShardKeys]);
        } catch (error) {
            console.warn('OspreyCacheService failed to migrate legacy local cache to IndexedDB', error);
        }
        return written ? localMeta : undefined;
    };

    const loadSnapshot = async () => {
        let meta = await migrateLegacyLocalCache();

        if (meta === unknownMeta) {
            meta = (await idb.getMany([metaKey]))?.[metaKey];
        }

        if (meta && typeof meta === 'object' && meta.providers && typeof meta.providers === 'object') {
            const migrated = normalizeSnapshot(meta);
            markMetaDirty();

            for (const providerId of migrated.providers.keys()) {
                markProviderDirty(providerId);
            }

            scheduleFlush();
            return migrated;
        }

        const providerIds = meta && Array.isArray(meta.providerIds) ?
            meta.providerIds.filter(id => typeof id === 'string' && id.length > 0) : [];

        // Only this version writes the bucket layout, so its entries already follow version 3 rules.
        const bucketed = meta?.layout === bucketLayout;
        const discardLegacyAllowed = !bucketed && meta?.version !== 3;
        const providerBucketKeys = providerId => Array.from({length: bucketCount}, (_, bucket) => bucketKey(providerId, bucket));
        const keys = bucketed ? providerIds.flatMap(providerBucketKeys) : providerIds.map(shardKey);
        const stored = keys.length > 0 ? await idb.getMany(keys) : {};
        const providers = new Map();

        for (const providerId of providerIds) {
            if (!bucketed) {
                providers.set(providerId, normalizeProvider(stored?.[shardKey(providerId)], discardLegacyAllowed));
                continue;
            }

            const provider = {allowed: new Map(), blocked: new Map()};

            for (const key of providerBucketKeys(providerId)) {
                const part = normalizeProvider(stored?.[key]);

                for (const type of entryTypes) {
                    for (const [lookupKey, entry] of part[type]) {
                        provider[type].set(lookupKey, entry);
                    }
                }
            }

            providers.set(providerId, provider);
        }

        persistedProviders.clear();

        if (bucketed) {
            for (const [providerId, provider] of providers) {
                persistedProviders.set(providerId, copyProvider(provider));
            }
        } else if (meta) {
            // The old layout is rewritten as buckets on the next flush, which then removes these records.
            legacyShardKeys = keys;
        }

        if (meta && !bucketed) {
            markMetaDirty();

            for (const providerId of providers.keys()) {
                markProviderDirty(providerId);
            }
            scheduleFlush();
        }

        return {
            version: 3,
            globalAllowPatterns: normalizePatterns(meta?.globalAllowPatterns),
            providers,
        };
    };

    // Drops expired verdicts; returns whether any were dropped.
    const pruneExpiredVerdicts = (snapshot, now) => {
        let dirty = false;

        for (const [providerId, provider] of snapshot.providers.entries()) {
            const allowedDirty = pruneExpiredEntries(provider.allowed, now);
            const blockedDirty = pruneExpiredEntries(provider.blocked, now);

            if (allowedDirty || blockedDirty) {
                markProviderDirty(providerId);
                dirty = true;
            }
        }
        return dirty;
    };

    const resolveLoadingSnapshot = () => {
        const currentPromise = loadSnapshot()
            .then(snapshot => {
                if (loadingPromise === currentPromise) {
                    cacheSnapshot = snapshot;
                    loadingPromise = null;

                    // Pruned when first loaded rather than at worker start, which often never reads the cache.
                    if (pruneExpiredVerdicts(snapshot, Date.now())) {
                        scheduleFlush();
                    }
                }
                /* c8 ignore next -- getSnapshot never passes fresh, so this load is always the current one and has just set cacheSnapshot */
                return cacheSnapshot || snapshot;
            }).catch(error => {
                if (loadingPromise === currentPromise) {
                    loadingPromise = null;
                }

                console.error('OspreyCacheService failed to load cache snapshot', error);
                throw error;
            });
        return currentPromise;
    };

    const getSnapshot = async ({fresh = false} = {}) => {
        if (!fresh && cacheSnapshot) {
            return cacheSnapshot;
        }

        if (fresh || !loadingPromise) {
            loadingPromise = resolveLoadingSnapshot();
        }
        return loadingPromise;
    };

    const cleanupExpired = async () => {
        const now = Date.now();
        // A cache nothing has read yet is pruned when it loads, so it is not loaded here.
        const dirty = cacheSnapshot !== null && pruneExpiredVerdicts(cacheSnapshot, now);

        for (const [key, entry] of processing.entries()) {
            if (entry.exp < now) {
                processing.delete(key);

                if (entry.tabId) {
                    const tabKeys = processingTabs.get(entry.tabId);

                    if (tabKeys) {
                        tabKeys.delete(key);

                        if (tabKeys.size === 0) {
                            processingTabs.delete(entry.tabId);
                        }
                    }
                }
            }
        }

        if (dirty) {
            await flush();
        }
    };

    const getParsedGlobalPatterns = async () => {
        const snapshot = await getSnapshot();
        const currentVersion = snapshot.globalAllowPatterns.length;

        if (parsedAllowPatternsCache && parsedAllowPatternsCache.version === currentVersion) {
            return parsedAllowPatternsCache.patternsSet;
        }

        const patternsSet = new Set();

        for (let i = 0; i < currentVersion; i++) {
            patternsSet.add(urlService.canonicalizeHostname(snapshot.globalAllowPatterns[i].slice(2)));
        }

        parsedAllowPatternsCache = {version: currentVersion, patternsSet};
        return patternsSet;
    };

    const parseManagedPattern = raw => {
        if (typeof raw !== 'string') {
            return null;
        }

        let value = raw.trim().toLowerCase();

        if (!value) {
            return null;
        }

        const schemeIndex = value.indexOf('://');

        if (schemeIndex !== -1) {
            value = value.slice(schemeIndex + 3);
        }

        const includeSubdomains = value.startsWith('*.');

        if (includeSubdomains) {
            value = value.slice(2);
        }

        // Matching uses only the path, so a query or fragment would make the entry never match.
        const suffixIndex = value.search(/[?#]/);
        const hadQueryOrFragment = suffixIndex !== -1;

        if (hadQueryOrFragment) {
            value = value.slice(0, suffixIndex);
        }

        let hostPort = value;
        let path = '';
        const slashIndex = value.indexOf('/');

        if (slashIndex !== -1) {
            hostPort = value.slice(0, slashIndex);
            path = value.slice(slashIndex);
        }

        // URL parsing would read userinfo or a backslash as a different host, and it silently drops
        // tabs and newlines, so the entry would match something other than what it shows.
        if (/[\s@\\]/.test(hostPort) || /[\t\n\r]/.test(path)) {
            return null;
        }

        // Matching ignores the port, so it is dropped, as is any port that would not parse.
        // An IPv6 literal keeps the colons inside its brackets.
        const portIndex = hostPort.indexOf(':', hostPort.startsWith('[') ? hostPort.indexOf(']') : 0);
        const bareHost = portIndex === -1 ? hostPort : hostPort.slice(0, portIndex);

        // Without a host, URL parsing would take the first path segment as one ("http:///x" is x).
        if (!bareHost) {
            return null;
        }

        // The entry is parsed the way navigation URLs are, so its host and path take the same form
        // as the URLs it is compared with: IPv6 literals stay whole, Unicode hosts become punycode,
        // and spaces and non-ASCII path characters are percent-encoded. The URL is only parsed, never
        // requested, so the plain-HTTP scheme carries no transport risk.
        let parsedEntry;

        try {
            parsedEntry = new URL(`http://${bareHost}${path}`); // DevSkim: ignore DS137138
        } catch {
            return null;
        }

        const host = urlService.canonicalizeHostname(parsedEntry.hostname);

        if (!urlService.isAcceptableHost(host)) {
            return null;
        }

        // Matching lowercases the URL's path, percent-escapes included.
        let pathPrefix = path ? parsedEntry.pathname.toLowerCase() : '';

        if (pathPrefix === '/') {
            pathPrefix = '';
        }

        if (pathPrefix.length > 1 && pathPrefix.endsWith('/')) {
            pathPrefix = pathPrefix.replace(/\/+$/, '');
        }

        return {host, pathPrefix, includeSubdomains, hadQueryOrFragment};
    };

    const matchesPatternPath = (path, pattern) =>
        !pattern.pathPrefix || path === pattern.pathPrefix || path.startsWith(`${pattern.pathPrefix}/`);

    // Patterns grouped by host, so a decision looks up only the URL's host and its parent domains.
    const indexPatterns = patterns => {
        const byHost = new Map();

        for (const pattern of patterns) {
            const list = byHost.get(pattern.host);

            if (list) {
                list.push(pattern);
            } else {
                byHost.set(pattern.host, [pattern]);
            }
        }
        return byHost;
    };

    // An entry that names no valid host is dropped, with a warning so the admin can find it.
    const keepParsedPattern = pattern => {
        if (!pattern) {
            console.warn('OspreyCacheService ignoring invalid managed list entry');
            return false;
        }
        return true;
    };

    let parsedManagedCache = null;

    const getParsedManaged = async () => {
        const config = policyService ? await policyService.getManagedListConfig() : null;

        if (!config) {
            return {allow: new Map(), block: new Map(), disableUserAllowlist: false};
        }

        if (parsedManagedCache !== null && parsedManagedCache.source === config) {
            return parsedManagedCache;
        }

        const parsed = {
            source: config,
            // Dropping the query would widen an allow entry, so such entries are ignored instead.
            allow: indexPatterns(config.allowlist.map(parseManagedPattern).filter(pattern => {
                if (pattern?.hadQueryOrFragment) {
                    console.warn('OspreyCacheService ignoring managed allowlist entry with a query or fragment');
                    return false;
                }
                return keepParsedPattern(pattern);
            })),
            // Blocklist entries always cover subdomains: matching more is the safe direction for a
            // block, and it keeps deployments written before exact-host matching fully covered.
            block: indexPatterns(config.blocklist.map(parseManagedPattern).filter(keepParsedPattern)
                .map(pattern => ({...pattern, includeSubdomains: true}))),
            disableUserAllowlist: config.disableUserAllowlist === true,
        };

        parsedManagedCache = parsed;
        return parsed;
    };

    // A pattern matches its own host, and with includeSubdomains also every host under it, so only
    // the URL's host and the suffixes after each of its dots can name a matching pattern.
    const matchesPatternIndex = (urlHost, path, byHost) => {
        if (byHost.size === 0) {
            return false;
        }

        let suffix = urlHost;

        for (;;) {
            const patterns = byHost.get(suffix);

            if (patterns) {
                for (const pattern of patterns) {
                    if ((suffix === urlHost || pattern.includeSubdomains) && matchesPatternPath(path, pattern)) {
                        return true;
                    }
                }
            }

            const nextDot = suffix.indexOf('.');

            if (nextDot === -1) {
                return false;
            }

            suffix = suffix.slice(nextDot + 1);
        }
    };

    const getManagedListDecision = async url => {
        const parsed = urlService.parseHttpUrl(url);

        if (!parsed) {
            return {blocked: false, allowed: false};
        }

        const managed = await getParsedManaged();
        const urlHost = urlService.canonicalizeHostname(parsed.hostname);
        /* c8 ignore next -- parsed comes from parseHttpUrl, and an http(s) URL's pathname is never empty */
        const path = (parsed.pathname || '/').toLowerCase();

        return {
            blocked: matchesPatternIndex(urlHost, path, managed.block),
            allowed: matchesPatternIndex(urlHost, path, managed.allow),
        };
    };

    const matchesGlobalPattern = async url => {
        const parsed = urlService.parseHttpUrl(url);

        if (!parsed) {
            return false;
        }

        const managed = await getParsedManaged();

        if (managed.disableUserAllowlist) {
            return false;
        }

        let hostname = urlService.canonicalizeHostname(parsed.hostname);
        const patternsSet = await getParsedGlobalPatterns();

        while (hostname) {
            if (patternsSet.has(hostname)) {
                return true;
            }

            const nextDot = hostname.indexOf('.');

            if (nextDot === -1) {
                break;
            }

            hostname = hostname.slice(nextDot + 1);
        }
        return false;
    };

    const getCachedAllowedEntry = createEntryGetter('allowed');

    const getAllowedEntry = async (providerId, lookupKey) => {
        const entry = await getCachedAllowedEntry(providerId, lookupKey);

        if (entry?.userAllowed && (await getParsedManaged()).disableUserAllowlist) {
            return null;
        }
        return entry;
    };
    const getBlockedEntry = createEntryGetter('blocked');

    const baseMarkAllowed = createEntryMarker('allowed', (expirationSeconds, userAllowed = false) => {
        const record = {exp: Date.now() + expirationSeconds * 1000};

        if (userAllowed) {
            record.userAllowed = true;
        }
        return record;
    });

    // A user exclusion that DisableUserAllowlist hides is still stored, so a verdict cached for
    // the same lookup must not replace it: it applies again once the policy is lifted.
    const isActiveUserExclusion = (provider, lookupKey, now) => {
        const entry = provider?.allowed.get(lookupKey);
        return Boolean(entry?.userAllowed && entry.exp >= now);
    };

    const markAllowed = async (providerId, lookupKey, expirationSeconds, userAllowed = false) => {
        if (userAllowed) {
            const restrictions = await policyService.getActionRestrictions();

            if (restrictions.disableUserAllowlist || restrictions.lockUserAllowlist) {
                return {ok: false, reason: 'managed'};
            }
        } else if (isActiveUserExclusion((await getSnapshot()).providers.get(providerId), lookupKey, Date.now())) {
            return;
        }
        return baseMarkAllowed(providerId, lookupKey, expirationSeconds, userAllowed);
    };

    const markBlocked = createEntryMarker('blocked', (result, expirationSeconds) => ({
        exp: Date.now() + expirationSeconds * 1000,
        result,
    }));

    const allowPattern = async pattern => {
        const restrictions = await policyService.getActionRestrictions();

        if (restrictions.disableUserAllowlist || restrictions.lockUserAllowlist) {
            return {ok: false, reason: 'managed'};
        }

        const snapshot = await getSnapshot();

        if (!snapshot.globalAllowPatterns.includes(pattern)) {
            snapshot.globalAllowPatterns.push(pattern);
            markMetaDirty();
            scheduleFlush();
        }
    };

    const listExclusions = async () => {
        const snapshot = await getSnapshot();
        const now = Date.now();
        const providers = {};

        for (const [providerId, provider] of snapshot.providers.entries()) {
            const entries = [];

            for (const [lookupKey, entry] of provider.allowed.entries()) {
                if (entry?.userAllowed && entry.exp >= now) {
                    entries.push({lookupKey, exp: entry.exp});
                }
            }

            if (entries.length > 0) {
                providers[providerId] = entries;
            }
        }

        return {
            globalAllowPatterns: snapshot.globalAllowPatterns.slice(),
            providers,
        };
    };

    const isRegistrableDomain = host => {
        if (typeof host !== 'string' || host.length === 0) {
            return false;
        }

        const labels = host.split('.');

        if (labels.length < 2) {
            return false;
        }

        for (let i = 0, len = labels.length; i < len; i++) {
            /* c8 ignore next 2 -- resolveHostFromInput only passes hosts that isAcceptableHost or parseHttpUrl accepted, which have no empty labels */
            if (labels[i].length === 0) {
                return false;
            }
        }

        const tld = labels.at(-1);
        return /^[a-z]{2,}$/.test(tld) || /^xn--[a-z0-9-]+$/.test(tld);
    };

    const resolveHostFromInput = rawHost => {
        const value = String(rawHost || '').trim();

        if (!value) {
            return '';
        }

        let host = '';

        if (value.includes('://')) {
            const parsed = urlService.parseHttpUrl(value);
            host = parsed ? urlService.canonicalizeHostname(parsed.hostname) : '';
        } else {
            const candidate = urlService.canonicalizeHostname(value);

            if (urlService.isAcceptableHost(candidate)) {
                host = candidate;
            } else {
                const parsed = urlService.parseHttpUrl(`https://${value}`);
                host = parsed ? urlService.canonicalizeHostname(parsed.hostname) : '';
            }
        }
        return isRegistrableDomain(host) ? host : '';
    };

    const addGlobalHost = async rawHost => {
        const restrictions = await policyService.getActionRestrictions();

        if (restrictions.disableUserAllowlist || restrictions.lockUserAllowlist) {
            return {
                ok: false,
                reason: 'managed'
            };
        }

        const host = resolveHostFromInput(rawHost);

        if (!host) {
            return {
                ok: false,
                reason: 'invalid'
            };
        }

        const pattern = `*.${host}`;
        const snapshot = await getSnapshot();

        if (snapshot.globalAllowPatterns.includes(pattern)) {
            return {
                ok: true,
                added: false,
                host,
                pattern
            };
        }

        snapshot.globalAllowPatterns.push(pattern);
        parsedAllowPatternsCache = null;
        markMetaDirty();
        scheduleFlush();

        globalThis.OspreyNotificationService?.resetForHost?.(host).catch(() => {
            // ignored
        });

        return {
            ok: true,
            added: true,
            host,
            pattern
        };
    };

    const removeGlobalPattern = async pattern => {
        if ((await policyService.getActionRestrictions()).lockUserAllowlist) {
            return {ok: false, reason: 'managed'};
        }

        const snapshot = await getSnapshot();
        const index = snapshot.globalAllowPatterns.indexOf(pattern);

        if (index === -1) {
            return {
                ok: true,
                removed: false
            };
        }

        snapshot.globalAllowPatterns.splice(index, 1);
        parsedAllowPatternsCache = null;
        markMetaDirty();
        scheduleFlush();

        return {
            ok: true,
            removed: true
        };
    };

    const removeProviderAllowed = async (providerId, lookupKey) => {
        if ((await policyService.getActionRestrictions()).lockUserAllowlist) {
            return {ok: false, reason: 'managed'};
        }

        await deleteRecord(providerId, 'allowed', lookupKey);

        return {
            ok: true
        };
    };

    /**
     * Drops one provider's cached verdicts, so a block-category change takes effect immediately
     * instead of waiting out the TTL on verdicts cached under the old policy. The user's own
     * exclusions are not verdicts: they stay, and only the Exclusions page removes them.
     */
    const clearProviderCache = async providerId => {
        const snapshot = await getSnapshot();
        const provider = snapshot.providers.get(providerId);

        if (!provider) {
            return {ok: true};
        }

        for (const [key, entry] of provider.allowed) {
            if (!entry?.userAllowed) {
                provider.allowed.delete(key);
            }
        }

        provider.blocked.clear();

        if (provider.allowed.size === 0) {
            snapshot.providers.delete(providerId);
            markMetaDirty();
        }

        markProviderDirty(providerId);
        scheduleFlush(0);
        return {ok: true};
    };

    const clearAll = async () => {
        if ((await policyService.getActionRestrictions()).lockUserAllowlist) {
            return {ok: false, reason: 'managed'};
        }

        const snapshot = await (loadingPromise || getSnapshot());
        const alreadyClear = snapshot.version === 3 &&
            snapshot.globalAllowPatterns.length === 0 &&
            snapshot.providers.size === 0 &&
            processing.size === 0;

        if (!alreadyClear) {
            const previousProviderIds = Array.from(snapshot.providers.keys());

            cacheSnapshot = defaultSnapshot();
            processing.clear();
            processingTabs.clear();
            parsedAllowPatternsCache = null;

            markMetaDirty();

            for (const element of previousProviderIds) {
                markProviderDirty(element);
            }

            if (!(await flush())) {
                return {ok: false, reason: 'storage'};
            }
        }
        return {ok: true};
    };

    const clearBlockedForLookup = async lookupKey => {
        const snapshot = await getSnapshot();
        let removed = 0;

        for (const [providerId, provider] of snapshot.providers.entries()) {
            if (provider?.blocked?.has(lookupKey)) {
                provider.blocked.delete(lookupKey);
                markProviderDirty(providerId);
                removed++;
            }
        }

        if (removed > 0) {
            scheduleFlush();
        }
    };

    const clearBlockedForProviderLookup = (providerId, lookupKey) => deleteRecord(providerId, 'blocked', lookupKey);

    const isProcessing = (providerId, lookupKey) => {
        const key = processingKey(providerId, lookupKey);
        const entry = processing.get(key);

        if (!entry) {
            return false;
        }

        if (entry.exp < Date.now()) {
            processing.delete(key);

            if (entry.tabId) {
                const tabSet = processingTabs.get(entry.tabId);

                if (tabSet) {
                    tabSet.delete(key);

                    if (tabSet.size === 0) {
                        processingTabs.delete(entry.tabId);
                    }
                }
            }
            return false;
        }
        return true;
    };

    const markProcessing = (providerId, lookupKey, tabId = 0) => {
        const key = processingKey(providerId, lookupKey);
        processing.set(key, {exp: Date.now() + 60000, tabId});

        if (tabId) {
            let tabKeys = processingTabs.get(tabId);

            if (!tabKeys) {
                tabKeys = new Set();
                processingTabs.set(tabId, tabKeys);
            }

            tabKeys.add(key);
        }
    };

    const clearProcessing = (providerId, lookupKey) => {
        const key = processingKey(providerId, lookupKey);
        const entry = processing.get(key);

        if (entry) {
            processing.delete(key);

            if (entry.tabId) {
                const tabKeys = processingTabs.get(entry.tabId);

                if (tabKeys) {
                    tabKeys.delete(key);

                    if (tabKeys.size === 0) {
                        processingTabs.delete(entry.tabId);
                    }
                }
            }
        }
    };

    const clearProcessingByTab = tabId => {
        const tabKeys = processingTabs.get(tabId);

        if (tabKeys) {
            for (const key of tabKeys) {
                processing.delete(key);
            }

            processingTabs.delete(tabId);
        }
    };

    const storeOutcomes = async (entries, expirationSeconds) => {
        if (!Array.isArray(entries) || entries.length === 0) {
            return;
        }

        const snapshot = await getSnapshot();
        const now = Date.now();
        const expiry = now + Number(expirationSeconds || 0) * 1000;

        for (const entry of entries) {
            const providerId = String(entry?.providerId || '');
            const lookupKey = String(entry?.lookupKey || '');

            if (!providerId || !lookupKey) {
                continue;
            }

            if (entry?.outcome === protectionResult.resultTypes.FAILED) {
                continue;
            }

            const providerRecord = ensureProvider(snapshot, providerId);
            const keepExclusion = isActiveUserExclusion(providerRecord, lookupKey, now);

            if (!keepExclusion) {
                providerRecord.allowed.delete(lookupKey);
            }

            providerRecord.blocked.delete(lookupKey);

            if (protectionResult.blockingResults.has(entry?.outcome)) {
                providerRecord.blocked.set(lookupKey, {exp: expiry, result: entry.outcome});
                boundEntryMap(providerRecord.blocked, now, expiry);
            } else if (!keepExclusion) {
                providerRecord.allowed.set(lookupKey, {exp: expiry});
                boundEntryMap(providerRecord.allowed, now, expiry);
            }

            markProviderDirty(providerId);
        }

        scheduleFlush();
    };

    setInterval(cleanupExpired, 5 * 60 * 1000);

    return Object.freeze({
        matchesGlobalPattern,
        getManagedListDecision,
        getAllowedEntry,
        getBlockedEntry,
        markAllowed,
        markBlocked,
        allowPattern,
        listExclusions,
        addGlobalHost,
        removeGlobalPattern,
        removeProviderAllowed,
        clearProviderCache,
        clearAll,
        clearBlockedForLookup,
        clearBlockedForProviderLookup,
        isProcessing,
        markProcessing,
        clearProcessing,
        clearProcessingByTab,
        storeOutcomes,
    });
})();
