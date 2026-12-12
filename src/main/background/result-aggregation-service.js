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

globalThis.OspreyResultAggregationService = (() => {
    const browserAPI = globalThis.OspreyBrowserAPI;
    const protectionResult = globalThis.OspreyProtectionResult;
    const urlService = globalThis.OspreyUrlService;
    const eventLogService = globalThis.OspreyEventLogService;

    const sessionArea = 'session';
    const storageKey = 'osprey.blockedContexts';

    const orphanGraceMs = 60000;

    const blockedByTab = new Map();
    const orphanedByUrl = new Map();
    const frameZeroUrlByTab = new Map();
    const warningPageReadyTabs = new Set();

    // Besides the frame-zero URL (the tab's newest URL), a verdict still applies to the navigation the
    // tab has started but not committed, and to the URL that loaded the page it shows: a navigation
    // that never commits, or a history API change, leaves that page on screen. Kept in memory only,
    // like the scans whose verdicts they admit.
    const pendingUrlByTab = new Map();
    const documentUrlByTab = new Map();

    const forgetNavigation = tabId => {
        pendingUrlByTab.delete(tabId);
        documentUrlByTab.delete(tabId);
    };

    const authoritativeBlocked = new Set();
    const authoritativeMeta = new Set();

    const urlKeyFor = url => {
        if (typeof url !== 'string' || url.length === 0) {
            return '';
        }

        try {
            return urlService?.normalizeUrl?.(url) || url;
        } catch {
            return url;
        }
    };

    const pruneOrphans = (now = Date.now()) => {
        for (const [key, orphan] of orphanedByUrl.entries()) {
            if (!Number.isFinite(orphan.expiresAt) || orphan.expiresAt <= now) {
                orphanedByUrl.delete(key);
            }
        }
    };

    let hydrationPromise = null;
    let hydrated = false;
    let persistPromise = Promise.resolve();
    let persistScheduled = false;

    const markBlockedAuthoritative = tabId => {
        if (!hydrated && typeof tabId === 'number') {
            authoritativeBlocked.add(tabId);
        }
    };

    const markMetaAuthoritative = tabId => {
        if (!hydrated && typeof tabId === 'number') {
            authoritativeMeta.add(tabId);
        }
    };

    const serializeContext = context => {
        if (!context) {
            return null;
        }

        const serialized = {
            url: context.url,
            entries: Array.from(context.entries.entries()),
            redirected: context.redirected,
            retired: context.retired,
            total: context.total,
        };

        if (context.originalUrl) {
            serialized.originalUrl = context.originalUrl;
        }
        return serialized;
    };

    // The URL the user navigated to, which proceeding past the warning returns to. It is kept only
    // when it normalizes to the context's URL, so a stored value can never redirect elsewhere.
    const matchingOriginalUrl = (originalUrl, url) =>
        typeof originalUrl === 'string' && originalUrl.length > 0 && urlKeyFor(originalUrl) === urlKeyFor(url) ?
            originalUrl : '';

    const serializeState = () => {
        pruneOrphans();

        const tabs = {};
        const orphans = [];
        const tabIds = new Set();

        for (const tabId of blockedByTab.keys()) {
            tabIds.add(tabId);
        }

        for (const tabId of frameZeroUrlByTab.keys()) {
            tabIds.add(tabId);
        }

        for (const tabId of warningPageReadyTabs) {
            tabIds.add(tabId);
        }

        for (const tabId of tabIds) {
            tabs[String(tabId)] = {
                blocked: serializeContext(blockedByTab.get(tabId)),
                frameZeroUrl: frameZeroUrlByTab.get(tabId) || '',
                warningReady: warningPageReadyTabs.has(tabId),
            };
        }

        for (const [key, orphan] of orphanedByUrl.entries()) {
            orphans.push({
                key,
                blocked: serializeContext(orphan.context),
                expiresAt: orphan.expiresAt,
            });
        }
        return {tabs, orphans};
    };

    const restoreEntries = rawEntries => {
        const entries = new Map();

        if (!Array.isArray(rawEntries)) {
            return entries;
        }

        for (let i = 0, len = rawEntries.length; i < len; i++) {
            const pair = rawEntries[i];

            if (Array.isArray(pair) && typeof pair[0] === 'string' && typeof pair[1] === 'string') {
                entries.set(pair[0], pair[1]);
            }
        }
        return entries;
    };

    const deserializeContext = blocked => {
        if (!blocked || typeof blocked !== 'object') {
            return null;
        }

        const entries = restoreEntries(blocked.entries);

        if (entries.size === 0) {
            return null;
        }

        const storedTotal = Number(blocked.total);
        const url = typeof blocked.url === 'string' ? blocked.url : '';

        return {
            url,
            originalUrl: matchingOriginalUrl(blocked.originalUrl, url),
            entries,
            redirected: blocked.redirected === true,
            retired: blocked.retired === true,
            total: Math.max(entries.size, Number.isFinite(storedTotal) ? storedTotal : 0),
        };
    };

    const restoreTab = (rawTabId, entry) => {
        const tabId = Number.parseInt(rawTabId, 10);

        if (!Number.isFinite(tabId) || !entry || typeof entry !== 'object') {
            return;
        }

        if (!authoritativeBlocked.has(tabId)) {
            const context = deserializeContext(entry.blocked);

            if (context) {
                blockedByTab.set(tabId, context);
            }
        }

        if (authoritativeMeta.has(tabId)) {
            return;
        }

        if (typeof entry.frameZeroUrl === 'string' && entry.frameZeroUrl.length > 0) {
            frameZeroUrlByTab.set(tabId, entry.frameZeroUrl);
        }

        if (entry.warningReady === true) {
            warningPageReadyTabs.add(tabId);
        }
    };

    const hydrate = async () => {
        try {
            const stored = await browserAPI.storageGet(sessionArea, storageKey);
            const snapshot = stored?.[storageKey];

            if (!snapshot || typeof snapshot !== 'object') {
                return;
            }

            const tabs = snapshot.tabs && typeof snapshot.tabs === 'object' ? snapshot.tabs : {};
            const rawTabIds = Object.keys(tabs);

            for (let i = 0, len = rawTabIds.length; i < len; i++) {
                restoreTab(rawTabIds[i], tabs[rawTabIds[i]]);
            }

            const orphans = Array.isArray(snapshot.orphans) ? snapshot.orphans : [];
            const now = Date.now();

            for (let i = 0, len = orphans.length; i < len; i++) {
                const orphan = orphans[i];
                const expiresAt = Number(orphan?.expiresAt);

                if (typeof orphan?.key !== 'string' || !Number.isFinite(expiresAt) || expiresAt <= now || orphanedByUrl.has(orphan.key)) {
                    continue;
                }

                const context = deserializeContext(orphan.blocked);

                if (context) {
                    orphanedByUrl.set(orphan.key, {context, expiresAt});
                }
            }

            pruneOrphans(now);
        } catch (error) {
            console.warn('Failed to restore blocked-context state from session storage', error);
        }
    };

    const ensureHydrated = () => {
        if (hydrationPromise === null) {
            hydrationPromise = hydrate().then(() => {
                hydrated = true;
                authoritativeBlocked.clear();
                authoritativeMeta.clear();
            });
        }
        return hydrationPromise;
    };

    const persistNow = async () => {
        try {
            // Merge the stored snapshot first so a cold-started worker doesn't overwrite it with empty state.
            await ensureHydrated();
            await browserAPI.storageSet(sessionArea, {[storageKey]: serializeState()});
        } catch (error) {
            console.warn('Failed to persist blocked-context state to session storage', error);
        }
    };

    const persist = () => {
        if (!persistScheduled) {
            persistScheduled = true;

            persistPromise = persistPromise.then(() => {
                persistScheduled = false;
                return persistNow();
            });
        }
        return persistPromise;
    };

    const cloneContext = current => {
        /* c8 ignore next 2 -- every caller passes a stored context, and stored contexts are never null */
        if (!current) {
            return null;
        }

        const entries = current.entries;
        const length = entries.size;

        /* c8 ignore next 2 -- stored contexts always have an entry: removeOrigin deletes a tab's context when its last entry goes */
        if (length === 0) {
            return null;
        }

        let primaryOrigin = '';
        let primaryResult = null;
        let primaryRank = Number.MAX_SAFE_INTEGER;
        const origins = Array.from({length});
        let idx = 0;

        for (const [origin, result] of entries.entries()) {
            const rank = protectionResult.severityRank(result);

            if (primaryResult === null || rank < primaryRank) {
                primaryOrigin = origin;
                primaryResult = result;
                primaryRank = rank;
            }

            origins[idx++] = origin;
        }

        return {
            url: current.url,
            primaryOrigin,
            primaryResult,
            origins,
            redirected: current.redirected,
            retired: current.retired === true,
            remaining: length,
            total: Math.max(current.total, length),
        };
    };

    // Runs on every committed page, so it writes only when it clears a blocked context or warning
    // page, or before hydration, when the stored snapshot may still hold this tab's context. Returns
    // whether it cleared either.
    const beginNavigation = tabId => {
        const wasHydrated = hydrated;
        markBlockedAuthoritative(tabId);
        markMetaAuthoritative(tabId);
        const clearedBlocked = blockedByTab.delete(tabId);
        const clearedWarning = warningPageReadyTabs.delete(tabId);

        if (!wasHydrated || clearedBlocked || clearedWarning) {
            persist().then(() => {
                // ignored
            });
        }
        return clearedBlocked || clearedWarning;
    };

    // Not written on its own: the frame-zero URL is read only by a scan's verdict, which a restarted
    // worker no longer has, and every scan sets the URL again before it starts. A later write of the
    // blocked state carries it along.
    const setFrameZeroUrl = (tabId, url) => {
        markMetaAuthoritative(tabId);
        frameZeroUrlByTab.set(tabId, url);
    };

    const getFrameZeroUrl = tabId => frameZeroUrlByTab.get(tabId) || '';

    // A navigation the tab started; the page it shows stays until the navigation commits. A context
    // for the same URL is an earlier visit's, maybe already redirected: this visit starts its own,
    // so it is blocked again.
    const startNavigation = (tabId, url) => {
        if (blockedByTab.get(tabId)?.url === url) {
            beginNavigation(tabId);
        }

        setFrameZeroUrl(tabId, url);
        pendingUrlByTab.set(tabId, url);
    };

    // A navigation committed: the page loaded from the started navigation's URL (the committed URL
    // differs after a server redirect) replaces the previous one, whose verdicts no longer apply.
    // Returns whether the previous page's blocked context or warning page was cleared. A page that
    // is never scanned (a browser page) commits under an empty URL: no verdict applies to it, but the
    // context stays, so going back to a warning page left this way can show it again.
    const commitNavigation = (tabId, url) => {
        if (!url) {
            markMetaAuthoritative(tabId);
            frameZeroUrlByTab.delete(tabId);
            forgetNavigation(tabId);
            return false;
        }

        const documentUrl = pendingUrlByTab.get(tabId) || url;
        pendingUrlByTab.delete(tabId);
        documentUrlByTab.set(tabId, documentUrl);
        setFrameZeroUrl(tabId, url);

        const contextUrl = blockedByTab.get(tabId)?.url;
        return contextUrl === documentUrl || contextUrl === url ? false : beginNavigation(tabId);
    };

    // Which navigation a verdict for the URL belongs to: 'pending' for the one the tab has started,
    // 'page' for the page it shows (any URL it had), or null when it no longer applies.
    const verdictScope = (tabId, url) => {
        if (typeof url !== 'string' || url.length === 0) {
            return null;
        }

        if (pendingUrlByTab.get(tabId) === url) {
            return 'pending';
        }
        return frameZeroUrlByTab.get(tabId) === url || documentUrlByTab.get(tabId) === url ? 'page' : null;
    };

    const recordBlockingResult = (tabId, url, origin, result, originalUrl = '') => {
        markBlockedAuthoritative(tabId);

        let context = blockedByTab.get(tabId);
        const firstForUrl = !context || context.url !== url;
        const isNewDetection = firstForUrl || !context.entries.has(origin);

        if (isNewDetection) {
            eventLogService?.recordDetection({
                url,
                providerId: origin,
                verdict: result
            });
        }

        if (firstForUrl) {
            const entriesMap = new Map();
            entriesMap.set(origin, result);

            context = {
                url,
                originalUrl: matchingOriginalUrl(originalUrl, url),
                entries: entriesMap,
                redirected: false,
                retired: false,
                total: 1,
            };

            blockedByTab.set(tabId, context);
        } else {
            const entries = context.entries;

            if (!entries.has(origin)) {
                entries.set(origin, result);
                context.total = Math.max(context.total + 1, entries.size);
            }
        }

        persist().then(() => {
            // ignored
        });

        return {
            context: cloneContext(context),
            firstForUrl,
        };
    };

    const markRedirected = tabId => {
        const context = blockedByTab.get(tabId);

        if (context) {
            markBlockedAuthoritative(tabId);
            context.redirected = true;

            persist().then(() => {
                // ignored
            });
        }
    };

    const retire = tabId => {
        markBlockedAuthoritative(tabId);
        markMetaAuthoritative(tabId);

        const context = blockedByTab.get(tabId);

        if (context) {
            context.retired = true;
        }

        frameZeroUrlByTab.delete(tabId);
        forgetNavigation(tabId);
        warningPageReadyTabs.delete(tabId);

        persist().then(() => {
            // ignored
        });
    };

    const reactivate = tabId => {
        const context = blockedByTab.get(tabId);

        if (context?.retired !== true) {
            return false;
        }

        markBlockedAuthoritative(tabId);
        markMetaAuthoritative(tabId);

        context.retired = false;
        context.redirected = true;
        frameZeroUrlByTab.set(tabId, context.url);
        forgetNavigation(tabId);

        persist().then(() => {
            // ignored
        });
        return true;
    };

    const isRetired = tabId => {
        const context = blockedByTab.get(tabId);
        return context === undefined ? false : context.retired === true;
    };

    const isRedirected = tabId => {
        const context = blockedByTab.get(tabId);
        return context === undefined ? false : context.redirected;
    };

    const getBlockedContext = tabId => {
        const context = blockedByTab.get(tabId);
        return context === undefined ? null : cloneContext(context);
    };

    const getOriginalUrl = tabId => blockedByTab.get(tabId)?.originalUrl || '';

    const getBlockedUrl = tabId => blockedByTab.get(tabId)?.url || '';

    const removeOrigin = (tabId, origin) => {
        const current = blockedByTab.get(tabId);

        if (!current) {
            return null;
        }

        markBlockedAuthoritative(tabId);
        const entries = current.entries;
        entries.delete(origin);

        if (entries.size > 0) {
            persist().then(() => {
                // ignored
            });
            return cloneContext(current);
        }

        blockedByTab.delete(tabId);

        persist().then(() => {
            // ignored
        });
        return null;
    };

    const clear = tabId => {
        markBlockedAuthoritative(tabId);
        markMetaAuthoritative(tabId);
        blockedByTab.delete(tabId);
        frameZeroUrlByTab.delete(tabId);
        forgetNavigation(tabId);
        warningPageReadyTabs.delete(tabId);

        persist().then(() => {
            // ignored
        });
    };

    const releaseTab = tabId => {
        if (!hydrated) {
            // A cold-started worker has not restored this tab's stored context yet. Release it after
            // hydration so a warning page closed meanwhile still gets its orphan grace period.
            ensureHydrated().then(() => releaseTab(tabId));
            return;
        }

        markBlockedAuthoritative(tabId);
        markMetaAuthoritative(tabId);

        const context = blockedByTab.get(tabId);

        if (context && context.entries.size > 0) {
            const key = urlKeyFor(context.url);

            if (key) {
                context.retired = true;
                orphanedByUrl.set(key, {context, expiresAt: Date.now() + orphanGraceMs});
            }
        }

        const clearedBlocked = blockedByTab.delete(tabId);
        frameZeroUrlByTab.delete(tabId);
        forgetNavigation(tabId);
        const clearedWarning = warningPageReadyTabs.delete(tabId);

        // Runs for every closed tab; like beginNavigation, it writes only when blocked state changed.
        if (clearedBlocked || clearedWarning) {
            persist().then(() => {
                // ignored
            });
        }
    };

    const adoptForUrl = (tabId, url) => {
        if (typeof tabId !== 'number' || blockedByTab.has(tabId)) {
            return false;
        }

        pruneOrphans();

        const key = urlKeyFor(url);
        const orphan = key ? orphanedByUrl.get(key) : undefined;

        if (!orphan) {
            return false;
        }

        orphanedByUrl.delete(key);
        markBlockedAuthoritative(tabId);
        markMetaAuthoritative(tabId);

        const context = orphan.context;
        context.retired = false;
        context.redirected = true;

        blockedByTab.set(tabId, context);
        frameZeroUrlByTab.set(tabId, context.url);
        forgetNavigation(tabId);

        persist().then(() => {
            // ignored
        });
        return true;
    };

    const markWarningPageReady = tabId => {
        markMetaAuthoritative(tabId);
        warningPageReadyTabs.add(tabId);

        persist().then(() => {
            // ignored
        });
    };

    const isWarningPageReady = tabId => warningPageReadyTabs.has(tabId);

    return Object.freeze({
        ensureHydrated,
        persist,
        releaseTab,
        adoptForUrl,
        retire,
        reactivate,
        isRetired,
        beginNavigation,
        setFrameZeroUrl,
        getFrameZeroUrl,
        startNavigation,
        commitNavigation,
        verdictScope,
        recordBlockingResult,
        markRedirected,
        isRedirected,
        getBlockedContext,
        getBlockedUrl,
        getOriginalUrl,
        removeOrigin,
        clear,
        markWarningPageReady,
        isWarningPageReady,
    });
})();
