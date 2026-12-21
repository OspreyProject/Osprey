/*
 * Copyright (C) 2024-2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
'use strict';

const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const {domainToASCII} = require('node:url');
const vm = require('node:vm');

const main = path.join(__dirname, '..', 'main');
const load = (context, file) => vm.runInContext(
    readFileSync(path.join(main, file), 'utf8'), context, {filename: file},
);

// Values created inside a vm context have that realm's prototypes; compare their JSON form.
const plain = value => JSON.parse(JSON.stringify(value));

const recordingConsole = () => {
    const logs = {warn: [], error: []};
    return {
        logs,
        console: {
            log: () => {
            },
            warn: (...args) => logs.warn.push(args.map(String).join(' ')),
            error: (...args) => logs.error.push(args.map(String).join(' ')),
        },
    };
};

const fakeTimers = () => {
    const timers = new Map();
    let nextId = 1;
    return {
        timers,
        setTimeout: (fn, ms) => {
            const id = nextId++;
            timers.set(id, {fn, ms});
            return id;
        },
        clearTimeout: id => {
            timers.delete(id);
        },
        fireAll: () => {
            for (const [id, timer] of [...timers]) {
                timers.delete(id);
                timer.fn();
            }
        },
    };
};

// ---------------------------------------------------------------------------
// shared/browser-api.js
// ---------------------------------------------------------------------------

const loadBrowserApi = (globals = {}) => {
    const recorder = recordingConsole();
    const timers = fakeTimers();
    const context = vm.createContext({
        console: recorder.console,
        setTimeout: timers.setTimeout,
        clearTimeout: timers.clearTimeout,
        ...globals,
    });
    load(context, 'shared/browser-api.js');
    return {api: context.OspreyBrowserAPI, logs: recorder.logs, timers};
};

test('browser-api prefers the browser namespace and falls back to chrome', () => {
    const browser = {name: 'browser'};
    const chrome = {name: 'chrome'};

    assert.equal(loadBrowserApi({browser, chrome}).api.api, browser);
    assert.equal(loadBrowserApi({chrome}).api.api, chrome);
    assert.equal(loadBrowserApi().api.api, undefined);
    assert.ok(Object.isFrozen(loadBrowserApi({chrome}).api));
});

test('browser-api storage calls bind the area, pass keys, and settle with the host result', async () => {
    const calls = [];
    const local = {
        get(keys) {
            calls.push({self: this, method: 'get', args: [...arguments], keys});
            return Promise.resolve({stored: 1});
        },
        set(value) {
            calls.push({self: this, method: 'set', args: [...arguments]});
            return 'sync-result';
        },
        remove(keys) {
            calls.push({self: this, method: 'remove', args: [...arguments]});
            return undefined;
        },
    };
    const {api, timers} = loadBrowserApi({chrome: {storage: {local}}});

    assert.deepEqual(await api.storageGet('local'), {stored: 1});
    assert.equal(calls[0].self, local);
    assert.equal(calls[0].keys, null);
    assert.equal(timers.timers.size, 0, 'the timeout timer is cleared once the host call settles');

    assert.deepEqual(await api.storageGet('local', ['a']), {stored: 1});
    assert.deepEqual(calls[1].keys, ['a']);

    assert.equal(await api.storageSet('local', {a: 1}), 'sync-result');
    assert.deepEqual(calls[2].args, [{a: 1}]);

    assert.equal(await api.storageRemove('local', 'a'), undefined);
    assert.deepEqual(calls[3].args, ['a']);

    // An unavailable storage area resolves undefined rather than throwing.
    assert.equal(await api.storageGet('managed'), undefined);
    assert.equal(await api.storageSet('managed', {}), undefined);
    assert.equal(await api.storageRemove('managed', 'x'), undefined);
});

test('browser-api passes the right number of arguments to tabs, action, and runtime calls', async () => {
    const seen = {};
    const record = name => function () {
        seen[name] = {self: this, args: [...arguments]};
        return Promise.resolve(name);
    };
    const chrome = {
        tabs: {update: record('update'), create: record('create'), query: record('query')},
        action: {
            setBadgeText: record('setBadgeText'),
            setBadgeBackgroundColor: record('setBadgeBackgroundColor'),
            setBadgeTextColor: record('setBadgeTextColor'),
        },
        runtime: {sendMessage: record('sendMessage'), openOptionsPage: record('openOptionsPage')},
    };
    const {api} = loadBrowserApi({chrome});

    assert.equal(await api.tabsUpdate(7, {url: 'https://a.example/'}), 'update');
    assert.deepEqual(seen.update.args, [7, {url: 'https://a.example/'}]);
    assert.equal(seen.update.self, chrome.tabs);

    assert.equal(await api.tabsCreate({url: 'x'}), 'create');
    assert.deepEqual(seen.create.args, [{url: 'x'}]);

    assert.equal(await api.tabsQuery({active: true, currentWindow: true}), 'query');
    assert.deepEqual(seen.query.args, [{active: true, currentWindow: true}]);
    assert.equal(seen.query.self, chrome.tabs);

    assert.equal(await api.actionSetBadgeText({text: '1'}), 'setBadgeText');
    assert.equal(await api.actionSetBadgeBackgroundColor({color: '#000'}), 'setBadgeBackgroundColor');
    assert.equal(await api.actionSetBadgeTextColor({color: '#fff'}), 'setBadgeTextColor');
    assert.equal(seen.setBadgeTextColor.self, chrome.action);

    assert.equal(await api.runtimeSendMessage({type: 'ping'}), 'sendMessage');
    assert.deepEqual(seen.sendMessage.args, [{type: 'ping'}]);

    assert.equal(await api.runtimeOpenOptionsPage(), 'openOptionsPage');
    assert.equal(seen.openOptionsPage.args.length, 0);
});

test('browser-api propagates host rejections and synchronous throws as rejections', async () => {
    const failure = new Error('host failed');
    const {api, timers} = loadBrowserApi({
        chrome: {
            tabs: {
                update: () => Promise.reject(failure),
                create: () => {
                    throw failure;
                },
            },
        },
    });

    await assert.rejects(api.tabsUpdate(1, {}), error => error === failure);
    assert.equal(timers.timers.size, 0);
    await assert.rejects(api.tabsCreate({}), error => error === failure);
});

test('browser-api rejects a host call that never settles once the timeout fires', async () => {
    const {api, timers} = loadBrowserApi({
        chrome: {runtime: {sendMessage: () => new Promise(() => {
        })}},
    });

    const pending = api.runtimeSendMessage({});
    assert.equal(timers.timers.size, 1);
    assert.equal([...timers.timers.values()][0].ms, 30000);
    timers.fireAll();

    await assert.rejects(pending, /did not settle within 30000ms/);
});

test('browser-api withCallback returns host promises, wraps values, and reports failures', async () => {
    const {api, logs} = loadBrowserApi({chrome: {}});

    assert.equal(await api.withCallback(undefined), undefined);
    assert.match(logs.warn[0], /unavailable API function/);

    const hostPromise = Promise.resolve('from-host');
    assert.equal(api.withCallback(() => hostPromise), hostPromise);

    const target = {factor: 3};
    assert.equal(await api.withCallback(function (a, b) {
        return this.factor * (a + b);
    }, target, [1, 2]), 9);

    assert.equal(await api.withCallback(function () {
        return arguments.length;
    }), 0);

    assert.equal(await api.withCallback(() => null), null);

    const failure = new Error('sync failure');
    await assert.rejects(api.withCallback(() => {
        throw failure;
    }), error => error === failure);
    assert.match(logs.error[0], /threw before completion/);
});

test('browser-api safeRuntimeURL resolves through runtime.getURL and caches the function', () => {
    const runtime = {
        getURL(p) {
            assert.equal(this, runtime);
            return `chrome-extension://id/${p}`;
        },
    };
    const {api} = loadBrowserApi({chrome: {runtime}});

    assert.equal(api.safeRuntimeURL('a.html'), 'chrome-extension://id/a.html');
    runtime.getURL = () => 'replaced';
    assert.equal(api.safeRuntimeURL('b.html'), 'chrome-extension://id/b.html', 'the first getURL is cached');
});

test('browser-api safeRuntimeURL falls back to the path without a runtime or when getURL throws', () => {
    assert.equal(loadBrowserApi().api.safeRuntimeURL('x.html'), 'x.html');
    assert.equal(loadBrowserApi({chrome: {}}).api.safeRuntimeURL('y.html'), 'y.html');

    const {api, logs} = loadBrowserApi({
        chrome: {runtime: {getURL: () => {
            throw new Error('context invalidated');
        }}},
    });
    assert.equal(api.safeRuntimeURL('z.html'), 'z.html');
    assert.match(logs.warn[0], /Failed to resolve runtime URL/);
});

// ---------------------------------------------------------------------------
// shared/timed-signal.js
// ---------------------------------------------------------------------------

const loadTimedSignal = (timers = fakeTimers()) => {
    const context = vm.createContext({
        AbortController,
        setTimeout: timers.setTimeout,
        clearTimeout: timers.clearTimeout,
    });
    load(context, 'shared/timed-signal.js');
    return {timedSignal: context.OspreyTimedSignal, timers};
};

const fakeParentSignal = ({aborted = false, reason} = {}) => ({
    aborted,
    reason,
    listeners: [],
    removed: [],
    addEventListener(type, listener, options) {
        this.listeners.push({type, listener, options});
    },
    removeEventListener(type, listener) {
        this.removed.push({type, listener});
    },
});

test('timed-signal aborts with "timeout" when the timer fires and has no parent', () => {
    const {timedSignal, timers} = loadTimedSignal();
    const {signal} = timedSignal.create(undefined, 250);

    assert.equal(signal.aborted, false);
    assert.equal([...timers.timers.values()][0].ms, 250);
    timers.fireAll();
    assert.equal(signal.aborted, true);
    assert.equal(signal.reason, 'timeout');
    assert.equal(timers.timers.size, 0);
    assert.ok(Object.isFrozen(timedSignal));
});

test('timed-signal starts aborted when the parent is already aborted', () => {
    const {timedSignal, timers} = loadTimedSignal();
    const parent = new AbortController();
    parent.abort('user-cancel');

    const {signal} = timedSignal.create(parent.signal, 1000);
    assert.equal(signal.aborted, true);
    assert.equal(signal.reason, 'user-cancel');
    assert.equal(timers.timers.size, 0, 'no timer is started for an already-aborted parent');

    const reasonless = timedSignal.create(fakeParentSignal({aborted: true}), 1000);
    assert.equal(reasonless.signal.reason, 'parent-aborted');
});

test('timed-signal follows a parent abort and then stops its timer and listener', () => {
    const {timedSignal, timers} = loadTimedSignal();
    const parent = new AbortController();
    const {signal} = timedSignal.create(parent.signal, 1000);

    parent.abort('navigation');
    assert.equal(signal.aborted, true);
    assert.equal(signal.reason, 'navigation');
    assert.equal(timers.timers.size, 0);

    const fake = fakeParentSignal();
    const second = timedSignal.create(fake, 1000);
    assert.equal(fake.listeners[0].type, 'abort');
    assert.equal(fake.listeners[0].options.once, true);
    fake.aborted = true;
    fake.listeners[0].listener.handleEvent();
    assert.equal(second.signal.reason, 'parent-aborted');
    assert.equal(fake.removed[0].listener, fake.listeners[0].listener);
});

test('timed-signal cleanup cancels the timer and detaches without aborting, and is idempotent', () => {
    const {timedSignal, timers} = loadTimedSignal();
    const fake = fakeParentSignal();
    const {signal, cleanup} = timedSignal.create(fake, 1000);

    cleanup();
    cleanup();
    assert.equal(signal.aborted, false);
    assert.equal(timers.timers.size, 0);
    assert.equal(fake.removed.length, 1);
});

test('timed-signal keeps the first abort reason when a later trigger arrives', () => {
    // A timer callback that was already dispatched when cleanup ran still executes.
    const timers = fakeTimers();
    const captured = [];
    timers.clearTimeout = () => {
    };
    const originalSet = timers.setTimeout;
    timers.setTimeout = (fn, ms) => {
        captured.push(fn);
        return originalSet(fn, ms);
    };
    const {timedSignal} = loadTimedSignal(timers);
    const parent = new AbortController();
    const {signal} = timedSignal.create(parent.signal, 1000);

    parent.abort('first');
    captured[0]();
    assert.equal(signal.reason, 'first');

    // A duplicate abort delivery after the timeout also leaves the reason unchanged.
    const fake = fakeParentSignal();
    const second = timedSignal.create(fake, 1000);
    captured[1]();
    assert.equal(second.signal.reason, 'timeout');
    fake.listeners[0].listener.handleEvent();
    assert.equal(second.signal.reason, 'timeout');
});

// ---------------------------------------------------------------------------
// shared/lang-util.js
// ---------------------------------------------------------------------------

const loadLangUtil = getMessage => {
    const recorder = recordingConsole();
    const context = vm.createContext({console: recorder.console});

    if (getMessage) {
        context.OspreyBrowserAPI = {api: {i18n: {getMessage}}};
    }
    load(context, 'shared/lang-util.js');
    return {langUtil: context.LangUtil, logs: recorder.logs};
};

test('lang-util resolves keys and substitutions through i18n and falls back to the key', () => {
    const {langUtil, logs} = loadLangUtil((key, substitutions) => {
        if (key === 'boom') {
            throw new Error('i18n failure');
        }

        if (key === 'missing') {
            return '';
        }
        return substitutions === undefined ? `T:${key}` : `T:${key}|${substitutions}`;
    });

    assert.equal(langUtil.TITLE, 'T:extensionName');
    assert.equal(langUtil.TOAST_EXCLUSION_INVALID, 'T:toastExclusionInvalid');
    assert.equal(langUtil.translate('greeting'), 'T:greeting');
    assert.equal(langUtil.format('greeting', ['Ann']), 'T:greeting|Ann');
    assert.equal(langUtil.translate('missing'), 'missing');
    assert.equal(langUtil.translate('missing', ['x']), 'missing');
    assert.equal(langUtil.translate('boom'), 'boom');
    assert.match(logs.error[0], /Error fetching translation for key "boom"/);
    assert.equal(langUtil.translate(''), '');
    assert.equal(langUtil.translate(42), '');
    assert.ok(Object.isFrozen(langUtil));
});

test('lang-util returns keys unchanged when no i18n API is available', () => {
    const {langUtil} = loadLangUtil();

    assert.equal(langUtil.TITLE, 'extensionName');
    assert.equal(langUtil.translate('anything', ['sub']), 'anything');
});

test('lang-util leaves the page language alone when the translation names no valid language', () => {
    for (const getMessage of [() => '', key => (key === 'languageCode' ? 'not a tag' : `T:${key}`)]) {
        const documentElement = {lang: 'en', dir: ''};
        const context = vm.createContext({
            console, document: {documentElement},
            OspreyBrowserAPI: {api: {i18n: {getMessage}}},
        });
        load(context, 'shared/lang-util.js');
        assert.deepEqual({...documentElement}, {lang: 'en', dir: ''});
    }
});

test('lang-util loads without a document, as in the background service worker', () => {
    const {langUtil} = loadLangUtil(key => (key === 'languageCode' ? 'ar' : `T:${key}`));
    assert.equal(langUtil.TITLE, 'T:extensionName');
});

test('lang-util applies the logo alt text and manages the warning-message override', () => {
    const {langUtil} = loadLangUtil(key => `T:${key}`);
    const element = {alt: ''};

    langUtil.applyLogoAlt(element);
    assert.equal(element.alt, 'T:logoAlt');
    assert.doesNotThrow(() => langUtil.applyLogoAlt(null));

    assert.equal(langUtil.getWarningMessage(), 'T:recommendation');
    langUtil.setWarningMessageOverride('  Call IT before continuing.  ');
    assert.equal(langUtil.getWarningMessage(), 'Call IT before continuing.');
    langUtil.setWarningMessageOverride(42);
    assert.equal(langUtil.getWarningMessage(), 'T:recommendation');
    langUtil.setWarningMessageOverride('   ');
    assert.equal(langUtil.getWarningMessage(), 'T:recommendation');
});

// ---------------------------------------------------------------------------
// platform/message-bus.js
// ---------------------------------------------------------------------------

test('message-bus exposes frozen port and message names', () => {
    const context = vm.createContext({});
    load(context, 'platform/message-bus.js');
    const bus = context.OspreyMessageBus;

    assert.equal(bus.Ports.BLOCKED_COUNTER, 'blockedCounterPort');
    assert.equal(bus.Messages.CONTINUE_TO_SAFETY, 'continueToSafety');
    assert.equal(bus.Messages.REMOVE_PROVIDER_EXCLUSION, 'removeProviderExclusion');
    assert.ok(Object.isFrozen(bus) && Object.isFrozen(bus.Ports) && Object.isFrozen(bus.Messages));
    assert.equal(new Set(Object.values(bus.Messages)).size, Object.keys(bus.Messages).length);
});

// ---------------------------------------------------------------------------
// platform/protection-result.js
// ---------------------------------------------------------------------------

const loadProtectionResult = () => {
    const recorder = recordingConsole();
    const context = vm.createContext({console: recorder.console});
    load(context, 'platform/protection-result.js');
    return {pr: context.OspreyProtectionResult, logs: recorder.logs};
};

test('protection-result normalizes current, legacy, missing, and unknown values', () => {
    const {pr, logs} = loadProtectionResult();

    assert.equal(pr.normalize('phishing'), 'phishing');
    assert.equal(pr.normalize('waiting'), 'waiting');
    assert.equal(pr.normalize('5'), 'phishing');
    assert.equal(pr.normalize('9'), 'lookalike');
    assert.equal(pr.normalize(''), 'failed');
    assert.equal(pr.normalize(undefined), 'failed');
    assert.equal(pr.normalize(4), 'failed');
    assert.match(logs.warn[0], /non-string/);
    assert.equal(pr.normalize('toString'), 'failed', 'prototype names are not result types');
    assert.equal(pr.normalize('bogus'), 'failed');
    assert.match(logs.warn.at(-1), /unknown result 'bogus'/);
});

test('protection-result maps provider strings case-insensitively', () => {
    const {pr, logs} = loadProtectionResult();

    assert.equal(pr.fromProviderString('malicious'), 'malicious');
    assert.equal(pr.fromProviderString('NEWLY_REGISTERED'), 'newly_registered');
    assert.equal(pr.fromProviderString(''), 'failed');
    assert.equal(pr.fromProviderString(null), 'failed');
    assert.equal(pr.fromProviderString(3), 'failed');
    assert.equal(pr.fromProviderString('waiting'), 'failed', 'waiting is not a provider verdict');
    assert.match(logs.warn[0], /could not map provider result 'waiting'/);
});

test('protection-result ranks severity and picks the most severe blocking result', () => {
    const {pr} = loadProtectionResult();

    assert.equal(pr.severityRank('phishing'), 0);
    assert.equal(pr.severityRank('dynamic_dns'), 5);
    assert.equal(pr.severityRank('allowed'), Number.MAX_SAFE_INTEGER);
    assert.equal(pr.severityRank(7), Number.MAX_SAFE_INTEGER);

    assert.equal(pr.mostSevere(['suspicious', 'allowed', 'malicious', 'dynamic_dns']), 'malicious');
    assert.equal(pr.mostSevere(new Set(['newly_registered', 'lookalike'])), 'lookalike');
    assert.equal(pr.mostSevere(['allowed', 'failed']), null);
    assert.equal(pr.mostSevere(null), null);

    for (const result of pr.blockingResults) {
        assert.notEqual(pr.severityRank(result), Number.MAX_SAFE_INTEGER, `${result} must be ranked`);
    }
});

test('protection-result create builds a frozen, normalized result with its blocking flag', () => {
    const {pr} = loadProtectionResult();

    const blocked = pr.create({url: 'https://evil.example/', result: '5', origin: 'provider-a'});
    assert.deepEqual(plain(blocked), {url: 'https://evil.example/', result: 'phishing', origin: 'provider-a', isBlocking: true});
    assert.ok(Object.isFrozen(blocked));

    const safe = pr.create({url: 'https://ok.example/', result: 'known_safe', origin: pr.Origin.UNKNOWN});
    assert.equal(safe.isBlocking, false);
    assert.equal(safe.origin, 'unknown');
    assert.equal(pr.create({url: 'u', result: 'nope'}).result, 'failed');
    assert.equal(pr.resultTypes.DYNAMIC_DNS, 'dynamic_dns');
    assert.equal(pr.messageKeys.known_safe, 'knownSafe');
});

// ---------------------------------------------------------------------------
// platform/report-link-builder.js
// ---------------------------------------------------------------------------

const loadReportLinkBuilder = () => {
    const recorder = recordingConsole();
    const context = vm.createContext({console: recorder.console, URL});
    load(context, 'platform/report-link-builder.js');
    return {builder: context.OspreyReportLinkBuilder, logs: recorder.logs};
};

test('report-link-builder rejects invalid and unsupported templates', () => {
    const {builder, logs} = loadReportLinkBuilder();

    assert.equal(builder.build(null), null);
    assert.equal(builder.build('external_url'), null);
    assert.equal(builder.build({}), null);
    assert.equal(logs.warn.length, 3);
    assert.equal(builder.build({type: 'carrier_pigeon'}), null);
    assert.match(logs.warn.at(-1), /unsupported template type 'carrier_pigeon'/);
});

test('report-link-builder returns external URLs as given', () => {
    const {builder} = loadReportLinkBuilder();

    assert.equal(builder.build({type: 'external_url', url: 'https://report.example/'}), 'https://report.example/');
    assert.equal(builder.build({type: 'external_url'}), null);
});

test('report-link-builder fills url templates with the encoded blocked URL and hostname', () => {
    const {builder} = loadReportLinkBuilder();
    const blockedUrl = 'https://evil.example/a b?x=1&y=2';

    assert.equal(builder.build({type: 'url_template'}), '');
    assert.equal(builder.build({type: 'url_template', template: 'https://r.example/static'}, {blockedUrl}), 'https://r.example/static');

    const expected = `https://r.example/?u=${encodeURIComponent(blockedUrl)}`;
    assert.equal(builder.build({type: 'url_template', template: 'https://r.example/?u={url}'}, {blockedUrl}), expected);
    assert.equal(builder.build({type: 'url_template', template: 'https://r.example/?u={url}&v={url}'}, {blockedUrl}),
        `${expected}&v=${encodeURIComponent(blockedUrl)}`, 'the cached encoding is reused');
    assert.equal(builder.build({type: 'url_template', template: 'https://r.example/?u={url}'}), 'https://r.example/?u=');

    assert.equal(builder.build({type: 'url_template', template: 'https://r.example/{hostname}?u={url}'}, {blockedUrl}),
        `https://r.example/evil.example?u=${encodeURIComponent(blockedUrl)}`);
});

test('report-link-builder refuses hostname reports for non-HTTP or unparsable blocked URLs', () => {
    const {builder, logs} = loadReportLinkBuilder();
    const template = {type: 'url_template', template: 'https://r.example/{hostname}'};

    assert.equal(builder.build(template, {blockedUrl: 'ftp://files.example/x'}), null);
    assert.match(logs.warn.at(-1), /non-HTTP blocked URL/);
    assert.equal(builder.build(template, {blockedUrl: 'not a url'}), null);
    assert.match(logs.warn.at(-1), /could not parse/);
    assert.equal(builder.build(template), null);
});

test('report-link-builder builds false-positive mailto links', () => {
    const {builder} = loadReportLinkBuilder();
    const blockedUrl = 'https://evil.example/a?b=c';

    const custom = builder.build({type: 'mailto_false_positive', email: 'fp@acme.example', productName: 'Acme Labs'}, {blockedUrl});
    const parsed = new URL(custom);
    assert.equal(parsed.protocol, 'mailto:');
    assert.equal(parsed.pathname, 'fp@acme.example');
    assert.equal(parsed.searchParams.get('subject'), 'False Positive');
    assert.match(parsed.searchParams.get('body'), /Product: Acme Labs\nURL: https:\/\/evil\.example\/a\?b=c \(or the hostname itself\)/);

    const fallback = new URL(builder.build({type: 'mailto_false_positive', productName: 'Osprey Provider'}, {blockedUrl}));
    assert.equal(fallback.pathname, '');
    assert.match(fallback.searchParams.get('body'), /Product: Osprey Provider\n/);

    const noName = new URL(builder.build({type: 'mailto_false_positive', email: 'a@b.example'}));
    assert.match(noName.searchParams.get('body'), /Product: Osprey Provider\nURL:  \(or the hostname itself\)/);
});

// ---------------------------------------------------------------------------
// platform/url-service.js
// ---------------------------------------------------------------------------

const blockPage = 'chrome-extension://osprey/pages/warning/warning-page.html';

const loadUrlService = (context = vm.createContext({})) => {
    const recorder = recordingConsole();
    context.console = recorder.console;
    context.URL = URL;
    const runtimeCalls = [];
    context.OspreyBrowserAPI = {
        safeRuntimeURL: p => {
            runtimeCalls.push(p);
            return `chrome-extension://osprey/${p}`;
        },
    };
    load(context, 'platform/url-service.js');
    return {url: context.OspreyUrlService, logs: recorder.logs, runtimeCalls, context};
};

test('url-service host checks accept valid hosts and reject malformed ones', () => {
    const {url} = loadUrlService();

    assert.equal(url.isAcceptableHost('Example.COM'), true);
    assert.equal(url.isAcceptableHost('example.com.'), true);
    assert.equal(url.isAcceptableHost('[2001:db8::1]'), true);
    assert.equal(url.isAcceptableHost('[2001:db8::zz]'), false);
    assert.equal(url.isAcceptableHost('a$b.example'), false);
    assert.equal(url.isNavigableHost('a$b.example'), true);
    assert.equal(url.isAcceptableHost('.'), false);
    assert.equal(url.isAcceptableHost('a..b'), false);
    assert.equal(url.isAcceptableHost(''), false);
    assert.equal(url.isAcceptableHost(null), false);
});

test('url-service canonicalizes hostnames and keeps working once its cache is full', () => {
    const {url} = loadUrlService();

    assert.equal(url.canonicalizeHostname('  WWW.Example.COM..  '.trim()), 'example.com');
    assert.equal(url.canonicalizeHostname(' www.Example.com '), 'example.com');
    assert.equal(url.canonicalizeHostname('example.com'), 'example.com');
    assert.equal(url.canonicalizeHostname('www.Example.com.'), 'example.com', 'cached and uncached calls agree');
    assert.equal(url.canonicalizeHostname(''), '');
    assert.equal(url.canonicalizeHostname(undefined), '');

    for (let i = 0; i < 4200; i++) {
        assert.equal(url.canonicalizeHostname(`WWW.Host${i}.Example`), `host${i}.example`);
    }
    assert.equal(url.canonicalizeHostname('WWW.Host0.Example'), 'host0.example');
});

test('url-service parseHttpUrl accepts only navigable http(s) URLs', () => {
    const {url, logs} = loadUrlService();

    const parsed = url.parseHttpUrl('https://example.com/a');
    assert.equal(parsed.hostname, 'example.com');
    const instance = new URL('http://example.com/');
    assert.equal(url.parseHttpUrl(instance), instance);
    assert.equal(url.parseHttpUrl(new URL('ftp://example.com/')), null);
    assert.equal(url.parseHttpUrl(new URL('http://a{b.example/')), null);
    assert.equal(url.parseHttpUrl('http://a{b.example/'), null);
    assert.equal(url.parseHttpUrl('mailto:a@b.example'), null);

    assert.equal(url.parseHttpUrl('   '), null);
    assert.equal(logs.warn.length, 0, 'a blank value is not worth a warning');
    assert.equal(url.parseHttpUrl('not a url'), null);
    assert.match(logs.warn[0], /failed to parse URL/);
});

test('url-service normalizeUrl strips credentials, www, trailing slashes, default ports, and fragments', () => {
    const {url} = loadUrlService();

    assert.equal(url.normalizeUrl('https://user:pw@WWW.Example.com:443/a/b//?q=1#frag'), 'https://example.com/a/b?q=1');
    assert.equal(url.normalizeUrl('http://example.com:80/'), 'http://example.com/');
    assert.equal(url.normalizeUrl('http://example.com:8080/x/'), 'http://example.com:8080/x');
    assert.equal(url.normalizeUrl(new URL('https://www.example.com/p/#x')), 'https://example.com/p');
    assert.equal(url.normalizeUrl(new URL('https://www.example.com/p/#x')), 'https://example.com/p', 'cache hit returns the same value');
    assert.equal(url.normalizeUrl('javascript:alert(1)'), null);
    assert.equal(url.normalizeUrl('javascript:alert(1)'), null, 'cached failures stay null');
});

test('url-service does not keep very long URLs or hostnames in its caches', () => {
    const context = vm.createContext({});
    const {url} = loadUrlService(context);
    let parses = 0;
    context.URL = class extends URL {
        constructor(...args) {
            super(...args);
            parses++;
        }
    };
    const trims = {count: 0};
    context.trims = trims;
    vm.runInContext('const trim = String.prototype.trim; String.prototype.trim = function () { trims.count++; return trim.call(this); };', context);

    const longUrl = `https://example.com/${'a'.repeat(9000)}`;
    assert.equal(url.normalizeUrl(longUrl), longUrl);
    assert.equal(url.normalizeUrl(longUrl), longUrl);
    assert.equal(parses, 2, 'the long URL is parsed again rather than kept');

    const shortUrl = 'https://example.com/short';
    url.normalizeUrl(shortUrl);
    url.normalizeUrl(shortUrl);
    assert.equal(parses, 3, 'a short URL is still cached');

    trims.count = 0;
    const longHost = `${'h'.repeat(9000)}.example`;
    assert.equal(url.canonicalizeHostname(longHost), longHost);
    assert.equal(url.canonicalizeHostname(longHost), longHost);
    assert.equal(trims.count, 2, 'the long hostname is canonicalized again rather than kept');
    url.canonicalizeHostname('www.short.example');
    url.canonicalizeHostname('www.short.example');
    assert.equal(trims.count, 3, 'a short hostname is still cached');
});

test('url-service normalizeLookupUrl keeps only the query keys a retention rule names', () => {
    const {url} = loadUrlService();

    assert.equal(url.normalizeLookupUrl('https://example.com/path/?token=secret#f'), 'https://example.com/path');
    assert.equal(url.normalizeLookupUrl('https://drive.google.com/uc?id=abc&export=download&utm=1'),
        'https://drive.google.com/uc?export=download&id=abc');
    assert.equal(url.normalizeLookupUrl('https://drive.google.com/uc?utm=1'), 'https://drive.google.com/uc');
    assert.equal(url.normalizeLookupUrl('https://www.google.com/share.google?q=a b&x=1'),
        'https://google.com/share.google?q=a%20b');
    assert.equal(url.normalizeLookupUrl('nonsense'), null);
});

test('url-service lookupValueForTarget returns the hostname or URL key', () => {
    const {url} = loadUrlService();

    assert.equal(url.lookupValueForTarget('https://www.Example.com/a/', 'hostname'), 'example.com');
    assert.equal(url.lookupValueForTarget('https://www.Example.com/a/?q=1', 'url'), 'https://example.com/a?q=1');
    assert.equal(url.lookupValueForTarget('chrome://settings', 'url'), '');
});

test('url-service isInternalHostname classifies private, loopback, and public hosts', () => {
    const {url} = loadUrlService();
    const internal = [
        'localhost', 'printer.local', 'app.localhost', 'svc.internal', 'nas.lan', 'box.localdomain', 'tv.home.arpa',
        'intranet', '10.1.2.3', '127.0.0.1', '0.0.0.0', '100.64.0.1', '100.127.255.255', '169.254.1.1',
        '172.16.0.1', '172.31.255.255', '192.168.1.1', '198.18.0.1', '198.19.0.1',
        '[::1]', '::', 'fc00::1', 'fd12::1', 'fe80::1', 'fec0::1', '::ffff:10.0.0.1', '[::ffff:7f00:1]',
        '', null,
    ];
    const external = [
        'example.com', '8.8.8.8', '100.63.0.1', '100.128.0.1', '169.1.1.1', '172.15.0.1', '172.32.0.1',
        '192.1.1.1', '198.20.0.1', '2001:db8::1', '::ffff:8.8.8.8', '[::ffff:808:808]',
    ];

    for (const host of internal) {
        assert.equal(url.isInternalHostname(host), true, `${host} is internal`);
    }

    for (const host of external) {
        assert.equal(url.isInternalHostname(host), false, `${host} is external`);
    }
});

test('url-service builds warning page URLs and recognizes them', () => {
    const {url, runtimeCalls} = loadUrlService();

    assert.equal(url.blockPageUrl(), blockPage);
    assert.equal(url.blockPageUrl(), blockPage);
    assert.equal(runtimeCalls.length, 1, 'the block page URL is resolved once');

    const built = url.buildWarningPageUrl({url: 'https://evil.example/?a=1&b=2', origin: 'provider-x', result: 'phishing'});
    const parsed = new URL(built);
    assert.equal(`${parsed.origin}${parsed.pathname}`.replace('null', 'chrome-extension://osprey'), blockPage);
    assert.equal(parsed.searchParams.get('url'), 'https://evil.example/?a=1&b=2');
    assert.equal(parsed.searchParams.get('or'), 'provider-x');
    assert.equal(parsed.searchParams.get('rs'), 'phishing');
    assert.equal(url.isWarningPageUrl(built), true);
    assert.equal(url.isWarningPageUrl('https://example.com/'), false);
    assert.equal(url.isWarningPageUrl(null), false);

    const noOrigin = new URL(url.buildWarningPageUrl({url: undefined, result: 'malicious'}));
    assert.equal(noOrigin.searchParams.get('or'), 'unknown');
    assert.equal(noOrigin.searchParams.get('url'), '');
    assert.equal(new URL(url.buildWarningPageUrl({url: 42, origin: 'o', result: 'r'})).searchParams.get('url'), '42');
});

test('url-service clamps long blocked URLs without splitting a surrogate pair', () => {
    const {url} = loadUrlService();
    const urlParam = built => new URL(built).searchParams.get('url');

    const long = `https://e.example/${'a'.repeat(9000)}`;
    assert.equal(urlParam(url.buildWarningPageUrl({url: long, origin: 'o', result: 'r'})), long.slice(0, 8192));

    const emoji = '\u{1F600}';
    const prefix = 'h'.repeat(8191);
    const split = `${prefix}${emoji}tail`;
    assert.equal(split.charCodeAt(8191), 0xD83D);
    assert.equal(urlParam(url.buildWarningPageUrl({url: split, origin: 'o', result: 'r'})), prefix);
});

test('url-service haveSameOrigin compares scheme, canonical host, and effective port', () => {
    const {url} = loadUrlService();

    assert.equal(url.haveSameOrigin('https://www.example.com/a', 'https://example.com:443/b'), true);
    assert.equal(url.haveSameOrigin('http://example.com:80/', 'http://example.com/'), true);
    assert.equal(url.haveSameOrigin('https://example.com:8443/', 'https://example.com:8443/x'), true);
    assert.equal(url.haveSameOrigin('https://example.com:8443/', 'https://example.com/'), false);
    assert.equal(url.haveSameOrigin('http://example.com/', 'https://example.com/'), false);
    assert.equal(url.haveSameOrigin('https://a.example/', 'https://b.example/'), false);
    assert.equal(url.haveSameOrigin('https://a.example/', 'not a url'), false);
    assert.equal(url.haveSameOrigin('not a url', 'https://a.example/'), false);
});

// ---------------------------------------------------------------------------
// platform/request-builder.js
// ---------------------------------------------------------------------------

const loadRequestBuilder = () => {
    const {context, logs} = loadUrlService();
    load(context, 'platform/request-builder.js');
    return {builder: context.OspreyRequestBuilder, logs};
};

test('request-builder joins proxy base and endpoint and sends the normalized URL', () => {
    const {builder} = loadRequestBuilder();

    const request = builder.buildRequest({
        kind: 'proxy_builtin',
        proxyBaseUrl: 'https://proxy.example//',
        endpoint: '//v1/check',
        proxyApiKey: 'tenant-1',
        lookupTarget: 'hostname',
    }, 'https://www.Example.com/path/?token=1#f', {requestTimeoutMs: 1234});

    assert.equal(request.url, 'https://proxy.example/v1/check');
    assert.deepEqual(plain(request.options), {
        method: 'POST',
        headers: {'Content-Type': 'application/json', 'X-Osprey-Tenant-Key': 'tenant-1'},
        body: JSON.stringify({url: 'https://example.com/path'}),
    });
    assert.equal(request.timeoutMs, 1234);
    assert.equal(request.lookupKey, 'example.com');

    const plainJoin = builder.buildRequest({
        kind: 'proxy_builtin', proxyBaseUrl: 'https://proxy.example', endpoint: 'check', proxyApiKey: 99,
    }, 'https://example.com/a');
    assert.equal(plainJoin.url, 'https://proxy.example/check');
    assert.deepEqual(plain(plainJoin.options.headers), {'Content-Type': 'application/json'});
    assert.equal(plainJoin.timeoutMs, 7000);
    assert.equal(plainJoin.lookupKey, 'https://example.com/a');

    assert.equal(builder.buildRequest({kind: 'proxy_builtin'}, 'https://example.com/').url, '/');
});

test('request-builder rejects invalid direct request URLs', () => {
    const {builder, logs} = loadRequestBuilder();

    assert.throws(() => builder.buildRequest({kind: 'direct_static', id: 'acme'}, 'chrome://x'), /Invalid URL for direct request/);
    assert.match(logs.warn.at(-1), /provider 'acme'/);
    assert.throws(() => builder.buildRequest({kind: 'direct_static'}, 'nope'), /Invalid URL/);
    assert.match(logs.warn.at(-1), /provider 'unknown'/);
});

test('request-builder fills direct GET templates with encoded values', () => {
    const {builder} = loadRequestBuilder();

    const bare = builder.buildRequest({kind: 'direct_static'}, 'https://example.com/a');
    assert.equal(bare.url, '');
    assert.equal(bare.options.method, 'GET');
    assert.equal(bare.options.body, undefined);
    assert.deepEqual(plain(bare.options.headers), {});
    assert.equal(bare.timeoutMs, 7000);
    assert.equal(bare.lookupKey, 'https://example.com/a');

    const provider = {
        kind: 'direct_static',
        lookupTarget: 'hostname',
        request: {
            method: 'GET',
            urlTemplate: 'https://api.example/c?u={url}&h={hostname}&l={lookupValue}&l2={lookup_value}&k={apiKey}&k2={api_key}&o={other}',
            headers: [
                {name: 'X-Key', value: '{api_key}'},
                {value: 'nameless'},
                null,
                {name: 'X-Url', value: '{url}'},
                {name: 'X-Static', value: 'plain'},
                {name: 'X-Empty'},
            ],
            timeoutMs: 2500,
        },
    };
    const request = builder.buildRequest(provider, 'https://www.Example.com/p/?q=1', {apiKey: 'k y'});

    const u = encodeURIComponent('https://example.com/p');
    assert.equal(request.url, `https://api.example/c?u=${u}&h=www.example.com&l=example.com&l2=example.com&k=k%20y&k2=k%20y&o={other}`);
    assert.deepEqual(plain(request.options.headers), {
        'X-Key': 'k y', 'X-Url': 'https://example.com/p', 'X-Static': 'plain', 'X-Empty': '',
    });
    assert.equal(request.timeoutMs, 2500);
    assert.equal(request.lookupKey, 'example.com');

    const staticUrl = builder.buildRequest({kind: 'direct_static', request: {urlTemplate: 'https://api.example/static', timeoutMs: 'soon'}},
        'https://example.com/', {requestTimeoutMs: 900});
    assert.equal(staticUrl.url, 'https://api.example/static');
    assert.equal(staticUrl.timeoutMs, 900);
});

test('request-builder treats any casing of POST as POST and sets a content type once', () => {
    const {builder} = loadRequestBuilder();
    const build = request => builder.buildRequest({kind: 'direct_static', request}, 'https://example.com/x', {apiKey: 'K'});

    const upper = build({method: 'POST', bodyTemplate: '{"url":"{url}","key":"{apiKey}"}'});
    assert.equal(upper.options.method, 'POST');
    assert.equal(upper.options.body, '{"url":"https://example.com/x","key":"K"}');
    assert.deepEqual(plain(upper.options.headers), {'Content-Type': 'application/json'});

    const lower = build({method: 'post', contentType: 'application/x-www-form-urlencoded'});
    assert.equal(lower.options.method, 'POST');
    assert.equal(lower.options.body, '');
    assert.deepEqual(plain(lower.options.headers), {'Content-Type': 'application/x-www-form-urlencoded'});

    const mixed = build({method: 'Post', headers: [{name: 'content-type', value: 'text/plain'}]});
    assert.equal(mixed.options.method, 'POST');
    assert.deepEqual(plain(mixed.options.headers), {'content-type': 'text/plain'});

    const put = build({method: 'PUT', bodyTemplate: 'ignored'});
    assert.equal(put.options.method, 'GET');
    assert.equal(put.options.body, undefined);
});

// ---------------------------------------------------------------------------
// platform/domain-intel.js
// ---------------------------------------------------------------------------

const loadDomainIntel = () => {
    const context = vm.createContext({});
    load(context, 'platform/domain-intel.js');
    return context.OspreyDomainIntel;
};

test('domain-intel skeleton folds confusable characters and sequences', () => {
    const intel = loadDomainIntel();

    assert.equal(intel.skeleton('pаypаl'), 'paypal');
    assert.equal(intel.skeleton('rnicrosoft'), 'microsoft');
    assert.equal(intel.skeleton('G00GLE'), 'google');
    assert.equal(intel.skeleton(null), '');
});

test('domain-intel editDistance discounts keyboard slips and counts transpositions as one edit', () => {
    const intel = loadDomainIntel();

    assert.equal(intel.editDistance('abc', 'abc', 1), 0);
    assert.equal(intel.editDistance('a', 's', 1), 0.5);
    assert.equal(intel.editDistance('ab', 'ba', 2), 1);
    assert.equal(intel.editDistance('gogole', 'google', 1), 1);
    assert.equal(intel.editDistance('a', 'abcd', 1), 2, 'length difference beyond the cap stops early');
    assert.equal(intel.editDistance('abcd', 'wxyz', 1), 2, 'a row over the cap stops early');
});

test('domain-intel registrable keeps two labels, or three under two-level public suffixes', () => {
    const intel = loadDomainIntel();

    assert.equal(intel.registrable('a.b.Example.COM.'), 'example.com');
    assert.equal(intel.registrable('shop.bank.co.uk'), 'bank.co.uk');
    assert.equal(intel.registrable('example.com'), 'example.com');
    assert.equal(intel.registrable(undefined), '');
});

test('domain-intel dgaScore rates random-looking labels higher than words', () => {
    const intel = loadDomainIntel();

    assert.equal(intel.dgaScore('short.com'), 0);
    assert.equal(intel.dgaScore('.com'), 0);
    assert.equal(intel.dgaScore('aaaaaaaaaa.com'), 0);
    assert.ok(Math.abs(intel.dgaScore('abcdefghi.com') - 0.2) < 1e-9, 'moderate entropy only');
    assert.ok(Math.abs(intel.dgaScore('xkqzjvbwtrplm.com') - 0.8) < 1e-9);
    assert.ok(Math.abs(intel.dgaScore('a1b2c3d4e5.com') - 0.4) < 1e-9, 'high entropy');
    assert.ok(Math.abs(intel.dgaScore('a1a2a3a4a5.com') - 0.2) < 1e-9, 'digits only');
});

test('domain-intel analyze flags homographs and near misses of protected domains', () => {
    const intel = loadDomainIntel();
    const protectedDomains = ['www.paypal.com', null, 'microsoftonline.com', 'apple.com'];

    assert.equal(intel.analyze('paypal.com', protectedDomains), null);
    assert.equal(intel.analyze('login.paypal.com', protectedDomains), null);

    const cyrillicApple = domainToASCII('аррӏе.com');
    assert.deepEqual(plain(intel.analyze(cyrillicApple, protectedDomains)),
        {kind: 'protected_lookalike', target: 'apple.com', detail: 'homograph'});
    assert.deepEqual(plain(intel.analyze('paypa1.com', protectedDomains)),
        {kind: 'protected_lookalike', target: 'paypal.com', detail: 'homograph'});
    assert.deepEqual(plain(intel.analyze('paypall.com', protectedDomains)),
        {kind: 'protected_lookalike', target: 'paypal.com', detail: 'edit_distance'});
    assert.deepEqual(plain(intel.analyze('micorsoftonlnie.com', protectedDomains)),
        {kind: 'protected_lookalike', target: 'microsoftonline.com', detail: 'edit_distance'});
    assert.equal(intel.analyze('paypal.net', protectedDomains), null, 'same name under another suffix is not an edit');
    assert.equal(intel.analyze('example.org', protectedDomains), null);
    assert.equal(intel.analyze('example.org', 'paypal.com'), null);
});

test('domain-intel analyze prepares each protected-domain list once and builds no regex per call', () => {
    const context = vm.createContext({});
    let constructed = 0;
    context.RegExp = class extends RegExp {
        constructor(...args) {
            super(...args);
            constructed++;
        }
    };
    load(context, 'platform/domain-intel.js');
    const intel = context.OspreyDomainIntel;
    let reads = 0;
    const protectedDomains = new Proxy(['www.paypal.com', 'microsoftonline.com'], {
        get: (target, key, receiver) => {
            if (/^\d+$/.test(String(key))) {
                reads++;
            }
            return Reflect.get(target, key, receiver);
        },
    });

    for (let i = 0; i < 5; i++) {
        assert.deepEqual(plain(intel.analyze('paypall.com', protectedDomains)),
            {kind: 'protected_lookalike', target: 'paypal.com', detail: 'edit_distance'});
        assert.equal(intel.analyze('paypal.com', protectedDomains), null);
    }
    assert.equal(reads, 2, 'each protected domain is read once for the list');

    constructed = 0;
    assert.equal(intel.analyze('xkqzjvbwtrplm.com', protectedDomains).kind, 'dga');
    assert.equal(constructed, 0, 'no regex is built per call');

    // Another list, as after a policy change, is prepared on its own.
    assert.equal(intel.analyze('paypall.com', ['apple.com']), null);
    assert.equal(intel.analyze('appel.com', ['apple.com']).target, 'apple.com');
});

test('domain-intel analyze decodes punycode and reports mixed-script labels', () => {
    const intel = loadDomainIntel();
    const cases = ['pаypal', 'gοοgle', 'abcdefghijklmnopqrstuvwxyzа中', 'аbсdеfghіjklmnорqrstuvwxyz', 'αbcdеf'];

    for (const label of cases) {
        const ascii = domainToASCII(`${label}.example`);
        assert.ok(ascii.startsWith('xn--'), ascii);
        assert.deepEqual(plain(intel.analyze(ascii, [])), {kind: 'mixed_script', target: '', detail: label}, label);
    }

    // Cyrillic mixed with Greek and no Latin is still mixed script; a single script is not.
    assert.deepEqual(plain(intel.analyze(domainToASCII('αр.example'), [])), {kind: 'mixed_script', target: '', detail: 'αр'});
    assert.equal(intel.analyze(domainToASCII('пример.example'), []), null);

    // A label that is not valid punycode is kept as-is.
    assert.equal(intel.analyze('xn--ab_c.example', []), null);
    assert.equal(intel.analyze('xn--a.example', []), null);
    assert.equal(intel.analyze(undefined, ['paypal.com']), null);
});

test('domain-intel keeps analyzing a host whose punycode label decodes past the Unicode range', () => {
    const intel = loadDomainIntel();

    // Node's URL parser accepts these hosts; each label decodes to a code point above U+10FFFF.
    for (const label of ['xn--uq226a', 'xn--um626y', 'xn--me262e', 'xn--ie66666maq']) {
        assert.equal(new URL(`https://${label}.example/`).hostname, `${label}.example`, label);
        assert.equal(intel.analyze(`${label}.example`, ['paypal.com']), null, label);
        // The rest of the host is still compared against the protected domains.
        assert.deepEqual(plain(intel.analyze(`${label}.paypall.com`, ['paypal.com'])),
            {kind: 'protected_lookalike', target: 'paypal.com', detail: 'edit_distance'}, label);
    }
});

test('domain-intel leaves a punycode label longer than DNS allows undecoded', () => {
    const context = vm.createContext({});
    let largest = 0;

    context.recordDecode = count => {
        largest = Math.max(largest, count);
    };
    vm.runInContext(`{
        const fromCodePoint = String.fromCodePoint;
        String.fromCodePoint = (...codePoints) => {
            recordDecode(codePoints.length);
            return fromCodePoint(...codePoints);
        };
    }`, context);
    load(context, 'platform/domain-intel.js');
    const intel = context.OspreyDomainIntel;

    // Chrome parses a host with this label, and decoding grows with the square of its length.
    const longLabel = `xn--${'a'.repeat(3000)}`;
    assert.equal(new URL(`https://${longLabel}.example/`).hostname, `${longLabel}.example`);
    assert.equal(intel.analyze(`${longLabel}.example`, ['paypal.com']), null);
    assert.equal(largest, 0, 'the over-long label is not decoded');

    // The rest of the host is still compared against the protected domains.
    assert.deepEqual(plain(intel.analyze(`${longLabel}.paypall.com`, ['paypal.com'])),
        {kind: 'protected_lookalike', target: 'paypal.com', detail: 'edit_distance'});

    // A 63-character label, the DNS limit, is still decoded; one more character is not.
    const labelOfLength = length => {
        for (let k = 1; k < 80; k++) {
            const ascii = domainToASCII(`а${'b'.repeat(k)}.example`).split('.')[0];

            if (ascii.length === length) {
                return {ascii, unicode: `а${'b'.repeat(k)}`};
            }
        }
        throw new Error(`no label of length ${length}`);
    };
    const atLimit = labelOfLength(63);
    assert.deepEqual(plain(intel.analyze(`${atLimit.ascii}.example`, [])),
        {kind: 'mixed_script', target: '', detail: atLimit.unicode});
    assert.equal(intel.analyze(`${labelOfLength(64).ascii}.example`, []), null);
});

test('domain-intel analyze reports DGA-shaped hostnames as a signal', () => {
    const intel = loadDomainIntel();
    const signal = intel.analyze('xkqzjvbwtrplm.com', ['paypal.com']);

    assert.equal(signal.kind, 'dga');
    assert.equal(signal.target, '');
    assert.ok(Math.abs(Number(signal.detail) - 0.8) < 1e-9);
});

test('domain-intel analyze skips IP literals and counts vowels in every script', () => {
    const intel = loadDomainIntel();

    // An IP literal has no name to imitate: a long IPv6 address is not a DGA label, and an
    // IPv4 address is not a near miss of a short protected name.
    assert.equal(intel.analyze('[2001:db8::1]', ['paypal.com']), null);
    assert.equal(intel.analyze('[2001:db8:85a3::8a2e:370:7334]', []), null);
    assert.equal(intel.analyze('10.0.0.1', ['x.com']), null);
    assert.equal(intel.dgaScore('[2001:db8::1]'), 0);

    // Navigation hostnames arrive in punycode. Cyrillic and Greek words have vowels, just not
    // ASCII ones, and Japanese is not written with separate vowel letters at all.
    for (const host of ['министерствоздравоохранения.рф', 'электроснабжение.рф', 'φιλοξενίαιστοσελίδων.gr',
        'ηλεκτρονικήδιακυβέρνηση.gr', '東京都立産業技術研究センター.jp']) {
        assert.equal(intel.analyze(domainToASCII(host), []), null, host);
    }

    // A label with no letters keeps the no-vowel signal it always had.
    assert.ok(Math.abs(intel.dgaScore('1234567890.com') - 0.6) < 1e-9);
    assert.equal(intel.analyze('xkqjzvbt7r2m.com', []).kind, 'dga');
    assert.equal(intel.analyze(domainToASCII('бвгджзклмнпрст.рф'), []).kind, 'dga');
});

// ---------------------------------------------------------------------------
// platform/response-rule-engine.js
// ---------------------------------------------------------------------------

const loadRuleEngine = ({validator = true} = {}) => {
    const recorder = recordingConsole();
    const context = vm.createContext({console: recorder.console});

    if (validator) {
        load(context, 'catalog/catalog-validator.js');
    }
    load(context, 'platform/response-rule-engine.js');
    return {evaluate: context.OspreyResponseRuleEngine.evaluateRules, logs: recorder.logs};
};

test('rule-engine returns ALLOWED for missing, empty, or non-matching rule lists', () => {
    const {evaluate, logs} = loadRuleEngine();

    assert.equal(evaluate({}, undefined), 'ALLOWED');
    assert.equal(evaluate({}, []), 'ALLOWED');
    assert.equal(evaluate({a: 1}, [null, 'rule', {path: 'a', value: 2, result: 'malicious'}]), 'ALLOWED');
    assert.equal(logs.warn.filter(line => /skipped invalid rule/.test(line)).length, 2);
});

test('rule-engine path rules apply each comparison operator', () => {
    const {evaluate} = loadRuleEngine();
    const body = {score: '6', tags: ['phish', 'spam'], text: 'known bad site', flag: 0, nested: {list: [{v: 'x'}]}};
    const check = (path, operator, value) => evaluate(body, [{path, operator, value, result: 'malicious'}]) === 'MALICIOUS';

    assert.equal(check('score', 'greater_than', 5), true);
    assert.equal(check('score', 'greater_than', 6), false);
    assert.equal(check('score', 'less_than', 7), true);
    assert.equal(check('score', 'less_than', 6), false);
    assert.equal(check('score', 'greater_or_equal', 6), true);
    assert.equal(check('score', 'greater_or_equal', 7), false);
    assert.equal(check('score', 'less_or_equal', 6), true);
    assert.equal(check('score', 'less_or_equal', 5), false);
    assert.equal(check('flag', 'exists'), true);
    assert.equal(check('missing', 'exists'), false);
    assert.equal(check('missing', 'not_exists'), true);
    assert.equal(check('flag', 'not_exists'), false);
    assert.equal(check('text', 'truthy'), true);
    assert.equal(check('flag', 'truthy'), false);
    assert.equal(check('flag', 'falsy'), true);
    assert.equal(check('text', 'falsy'), false);
    assert.equal(check('score', 'equals', '6'), true);
    assert.equal(check('score', 'equals', 6), false, 'equals is strict');
    assert.equal(check('score', 'not_equals', 6), true);
    assert.equal(check('score', 'not_equals', '6'), false);
    assert.equal(check('tags', 'contains', 'phish'), true);
    assert.equal(check('tags', 'contains', 'ph'), false, 'arrays match whole elements');
    assert.equal(check('text', 'contains', 'bad'), true);
    assert.equal(check('text', 'contains', 'good'), false);
    assert.equal(check('missing', 'contains', 'x'), false);
    // A rule without a value, or with null, matches nothing rather than every string.
    assert.equal(check('text', 'contains'), false);
    assert.equal(check('text', 'contains', null), false);
    assert.equal(check('missing', 'contains'), false);
    assert.equal(check('missing', 'contains', ''), false, 'a missing field contains nothing');
    assert.equal(check('text', 'contains', ''), true, 'an explicit empty string is a literal match');
    assert.equal(check('nested.list[0].v', 'equals', 'x'), true);
    assert.equal(check('score', 'between', 1), false);
});

test('rule-engine numeric operators compare only numbers and numeric strings', () => {
    const {evaluate} = loadRuleEngine();
    const check = (score, operator, value) =>
        evaluate({score}, [{path: 'score', operator, value, result: 'known_safe'}]) === 'KNOWN_SAFE';

    // A null, empty, boolean or array score is not a low score.
    for (const score of [null, '', '   ', false, true, [], [5], {}]) {
        assert.equal(check(score, 'less_than', 20), false, `${JSON.stringify(score)} less_than 20`);
        assert.equal(check(score, 'less_or_equal', 20), false, `${JSON.stringify(score)} less_or_equal 20`);
        assert.equal(check(score, 'greater_or_equal', -20), false, `${JSON.stringify(score)} greater_or_equal -20`);
        assert.equal(check(score, 'greater_than', -20), false, `${JSON.stringify(score)} greater_than -20`);
    }

    // The expected side is held to the same rule.
    for (const value of [null, '', false, []]) {
        assert.equal(check(5, 'greater_than', value), false, `5 greater_than ${JSON.stringify(value)}`);
        assert.equal(check(-5, 'less_than', value), false, `-5 less_than ${JSON.stringify(value)}`);
    }

    // Numbers and numeric strings still compare.
    assert.equal(check(0, 'less_than', 20), true);
    assert.equal(check(' 19.5 ', 'less_than', '20'), true);
    assert.equal(check('1e2', 'greater_than', 99), true);
});

test('rule-engine path rules default to equals and ALLOWED, and upper-case results', () => {
    const {evaluate, logs} = loadRuleEngine();

    assert.equal(evaluate({verdict: 'bad'}, [{path: 'verdict', value: 'bad', result: 'phishing'}]), 'PHISHING');
    assert.equal(evaluate({verdict: 'bad'}, [{path: 'verdict', value: 'bad'}]), 'ALLOWED');
    assert.equal(evaluate({verdict: 'bad'}, [{path: 'verdict', operator: 'nope', value: 'bad', result: 'x'}]), 'ALLOWED');
    assert.match(logs.warn.at(-1), /unsupported operator 'nope'/);
    assert.equal(evaluate({v: 1}, [{condition: '   ', path: 'v', value: 1, result: 'suspicious'}]), 'SUSPICIOUS',
        'a blank condition falls back to the path rule');
});

test('rule-engine path lookup handles brackets, blank segments, missing parents, and blocks prototype keys', () => {
    const {evaluate} = loadRuleEngine();
    const rule = (path, operator, value) => [{path, operator, value, result: 'malicious'}];

    assert.equal(evaluate({a: {b: 1}}, rule('a..b', 'equals', 1)), 'MALICIOUS');
    assert.equal(evaluate({a: {b: 1}}, rule('a. .b', 'equals', 1)), 'MALICIOUS');
    assert.equal(evaluate({a: {b: 1}}, rule('a.b. ', 'equals', 1)), 'MALICIOUS');
    assert.equal(evaluate({a: {b: 1}}, rule('a.b.', 'equals', 1)), 'MALICIOUS');
    assert.equal(evaluate({a: [[5]]}, rule('a[0][0]', 'equals', 5)), 'MALICIOUS');
    assert.equal(evaluate({a: null}, rule('a.b.c', 'not_exists')), 'MALICIOUS');
    assert.equal(evaluate({}, rule('__proto__', 'exists')), 'ALLOWED');
    assert.equal(evaluate({}, rule('constructor.name', 'exists')), 'ALLOWED');
    assert.equal(evaluate({}, rule('x.prototype', 'exists')), 'ALLOWED');
    assert.equal(evaluate({k: 1}, [{operator: 'truthy', result: 'malicious'}]), 'MALICIOUS', 'no path compares the body itself');
});

test('rule-engine evicts the oldest cached paths beyond the cache limit and still evaluates correctly', () => {
    const {evaluate} = loadRuleEngine();
    const body = {};

    for (let i = 0; i < 5005; i++) {
        body[`k${i}`] = i;
    }

    for (let i = 0; i < 5005; i++) {
        assert.equal(evaluate(body, [{path: `k${i}`, value: i, result: 'malicious'}]), 'MALICIOUS');
    }
    assert.equal(evaluate(body, [{path: 'k0', value: 0, result: 'malicious'}]), 'MALICIOUS');
});

test('rule-engine regex rules require a safe pattern and bounded input', () => {
    const {evaluate, logs} = loadRuleEngine();
    const regex = (pattern, body) => evaluate(body, [{path: 'v', operator: 'regex', value: pattern, result: 'phishing'}]);

    assert.equal(regex('^ev[a-z]l$', {v: 'evil'}), 'PHISHING');
    assert.equal(regex('^ev[a-z]l$', {v: 'evil'}), 'PHISHING', 'a cached regex is reused');
    assert.equal(regex('^ev[a-z]l$', {v: 'good'}), 'ALLOWED');
    assert.equal(regex('^$', {}), 'PHISHING', 'a missing value is tested as an empty string');
    assert.equal(regex('', {v: 'anything'}), 'PHISHING', 'an empty pattern matches like new RegExp("")');
    assert.equal(regex('(a+)+$', {v: 'aaaa'}), 'ALLOWED');
    assert.match(logs.warn.at(-1), /rejected unsafe regex/);
    assert.equal(regex('a', {v: 'a'.repeat(1025)}), 'ALLOWED');
    assert.match(logs.warn.at(-1), /oversized input/);
    assert.equal(regex('*', {v: 'a'}), 'ALLOWED');
    assert.match(logs.warn.at(-1), /rejected regex '\*'/);
});

test('rule-engine rejects every regex rule when no catalog validator is loaded', () => {
    const {evaluate, logs} = loadRuleEngine({validator: false});

    assert.equal(evaluate({v: 'evil'}, [{path: 'v', operator: 'regex', value: 'evil', result: 'phishing'}]), 'ALLOWED');
    assert.match(logs.warn.at(-1), /rejected unsafe regex/);
});

test('rule-engine simple conditions parse literals and unary operators', () => {
    const {evaluate} = loadRuleEngine();
    const when = (condition, body) => evaluate(body, [{condition, result: 'malicious'}]) === 'MALICIOUS';

    assert.equal(when('response.ok === true', {ok: true}), true);
    assert.equal(when('response.ok === false', {ok: false}), true);
    assert.equal(when('response.ok === true', {ok: 'true'}), false);
    assert.equal(when('response.v === null', {v: null}), true);
    assert.equal(when('response.v === -1.5', {v: -1.5}), true);
    assert.equal(when('response.v === "a b"', {v: 'a b'}), true);
    assert.equal(when("response.v === 'q'", {v: 'q'}), true);
    assert.equal(when('response.v === bare', {v: 'bare'}), true);
    assert.equal(when('response.v !== bare', {v: 'other'}), true);
    assert.equal(when('response.score >= 50', {score: 75}), true);
    assert.equal(when('response.score < 50', {score: 75}), false);
    assert.equal(when('response.tags contains "x"', {tags: ['x']}), true);
    assert.equal(when('response.v exists', {v: 0}), true);
    assert.equal(when('response.v not_exists', {}), true);
    assert.equal(when('response.v truthy', {v: 1}), true);
    assert.equal(when('response.v falsy', {v: 1}), false);
});

test('rule-engine compound conditions honor precedence and parentheses', () => {
    const {evaluate} = loadRuleEngine();
    const when = (condition, body) => evaluate(body, [{condition, result: 'malicious'}]) === 'MALICIOUS';

    assert.equal(when('response.a === 1 && response.b === 2', {a: 1, b: 2}), true);
    assert.equal(when('response.a === 1 && response.b === 2', {a: 1, b: 3}), false);
    assert.equal(when('response.a === 1 || response.b === 2', {a: 0, b: 2}), true);
    assert.equal(when('response.a === 1 || response.b === 2', {a: 0, b: 0}), false);
    assert.equal(when('response.a === 1 || response.b === 2 && response.c === 3', {a: 1, b: 0, c: 0}), true);
    assert.equal(when('(response.a === 1 || response.b === 2) && response.c === 3', {a: 1, b: 0, c: 0}), false);
    assert.equal(when('(response.a === 1 || response.b === 2) && response.c === 3', {a: 0, b: 2, c: 3}), true);
    assert.equal(when('response.a exists && response.b falsy', {a: 1, b: 0}), true);
    assert.equal(when('response.s === "x && y" && response.t === \'it\\\'s\'', {s: 'x && y', t: "it\\'s"}), true);
    assert.equal(when('response.score > 9 && response.kind === bad-site', {score: 10, kind: 'bad-site'}), true);
    assert.equal(when('response.text contains null && response.b === 1', {text: 'abc', b: 2}), false);
    // contains null matches no string and no missing field.
    assert.equal(when('response.text contains null', {text: 'abc'}), false);
    assert.equal(when('response.missing contains null', {}), false);
    assert.equal(when('response.text contains null || response.b === 1', {text: 'abc', b: 2}), false);
});

test('rule-engine skips malformed conditions and caches the parse result', () => {
    const {evaluate, logs} = loadRuleEngine();
    const malformed = [
        'response.a ===',
        'foo === 1',
        'response.a === 1 &&',
        'response.a === 1 ||',
        '|| response.a === 1',
        '&& response.a === 1',
        '(response.a === 1 && response.b === 2',
        'response.a && response.b === 1',
        'response.a === && response.b === 1',
        'response.a === 1 && response.b === 2 extra',
        'response.a === 1 && response.b === #',
    ];

    for (const condition of malformed) {
        const rules = [{condition, result: 'malicious'}];
        assert.equal(evaluate({a: 1, b: 2}, rules), 'ALLOWED', condition);
        assert.match(logs.warn.at(-1), /skipped invalid condition rule at index 0/, condition);
    }

    const parseFailures = logs.warn.filter(line => /failed to parse condition/.test(line)).length;
    assert.equal(parseFailures, 1, 'only the unexpected character throws from the tokenizer');
    assert.equal(evaluate({a: 1, b: 2}, [{condition: 'response.a === 1 && response.b === 2 && response.b === #', result: 'm'}]), 'ALLOWED');
    assert.equal(evaluate({a: 1, b: 2}, [{condition: 'response.a === 1 && response.b === 2 && response.b === #', result: 'm'}]), 'ALLOWED');
    assert.equal(logs.warn.filter(line => /failed to parse condition/.test(line)).length, parseFailures + 1,
        'a cached failed parse is not parsed again');

    assert.equal(evaluate({a: 1}, [{condition: 'response.a === 1', result: 'malicious'}]), 'MALICIOUS');
    assert.equal(evaluate({a: 2}, [{condition: 'response.a === 1', result: 'malicious'}, {path: 'a', value: 2, result: 'phishing'}]), 'PHISHING',
        'a cached condition that does not match moves on to the next rule');
});
