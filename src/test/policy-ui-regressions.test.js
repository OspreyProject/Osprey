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
const settle = async () => {
    for (let i = 0; i < 10; i++) {
        await new Promise(resolve => setImmediate(resolve));
    }
};

// A minimal DOM: enough element behavior for the pages' own rendering code to run unchanged.
class FakeElement {
    constructor(tagName) {
        this.tagName = String(tagName).toUpperCase();
        this.children = [];
        this.attributes = new Map();
        this.listeners = new Map();
        this.dataset = {};
        this.style = {};
        this.hidden = false;
        this.disabled = false;
        this.textContent = '';
        this.title = '';
        this.value = '';
        this.isConnected = true;
        this.classes = new Set();
    }

    get className() {
        return Array.from(this.classes).join(' ');
    }

    set className(value) {
        this.classes = new Set(String(value).split(/\s+/).filter(Boolean));
    }

    get classList() {
        const classes = this.classes;
        return {
            add: (...names) => names.forEach(name => classes.add(name)),
            remove: (...names) => names.forEach(name => classes.delete(name)),
            contains: name => classes.has(name),
            toggle: (name, force) => {
                const on = force === undefined ? !classes.has(name) : Boolean(force);
                if (on) {
                    classes.add(name);
                } else {
                    classes.delete(name);
                }
                return on;
            },
        };
    }

    setAttribute(name, value) {
        this.attributes.set(name, String(value));
    }

    getAttribute(name) {
        return this.attributes.has(name) ? this.attributes.get(name) : null;
    }

    hasAttribute(name) {
        return this.attributes.has(name);
    }

    removeAttribute(name) {
        this.attributes.delete(name);
    }

    addEventListener(name, listener) {
        if (!this.listeners.has(name)) {
            this.listeners.set(name, []);
        }
        this.listeners.get(name).push(listener);
    }

    removeEventListener() {
    }

    click() {
        for (const listener of this.listeners.get('click') || []) {
            listener({preventDefault() {
                }, target: this});
        }
    }

    append(...children) {
        this.children.push(...children);
    }

    appendChild(child) {
        this.children.push(child);
        return child;
    }

    replaceChildren(...children) {
        this.children = children;
    }

    focus() {
    }

    * descendants() {
        for (const child of this.children) {
            if (child instanceof FakeElement) {
                yield child;
                yield* child.descendants();
            }
        }
    }

    querySelector(selector) {
        return this.querySelectorAll(selector)[0] ?? null;
    }

    querySelectorAll(selector) {
        const className = selector.slice(1);
        return Array.from(this.descendants()).filter(element => element.classes.has(className));
    }
}

// Every LangUtil key resolves to its own name, so assertions can tell which string was chosen.
const createLangUtil = () => new Proxy({
    applyLogoAlt() {
    },
    setWarningMessageOverride() {
    },
    getWarningMessage: () => 'RECOMMENDATION',
    translate: key => key,
    format: key => key,
}, {get: (target, key) => target[key] ?? String(key)});

const quietConsole = {
    warn() {
    }, error() {
    }, log() {
    }
};

const createExclusionsFixture = ({app, responses}) => {
    const container = new FakeElement('div');
    const toasts = [];
    const sent = [];
    const dispatched = [];
    const document = {
        getElementById: id => id === 'exclusionsList' ? container : null,
        createElement: tagName => new FakeElement(tagName),
        createTextNode: text => ({textContent: text}),
        dispatchEvent: event => dispatched.push(event.type),
    };
    const context = vm.createContext({
        console: quietConsole,
        document,
        Node: FakeElement,
        CustomEvent: class {
            constructor(type) {
                this.type = type;
            }
        },
        LangUtil: createLangUtil(),
        OspreyBrowserAPI: {
            runtimeSendMessage: async message => {
                sent.push(message);
                return responses[message.messageType]?.(message) ?? {ok: true};
            },
        },
        OspreyMessageBus: {
            Messages: {
                GET_EXCLUSIONS: 'get', ADD_GLOBAL_EXCLUSION: 'add', REMOVE_GLOBAL_EXCLUSION: 'removeGlobal',
                REMOVE_PROVIDER_EXCLUSION: 'removeProvider', CLEAR_ALLOWED_WEBSITES: 'clear',
            },
        },
        OspreyProviderCatalog: {getDefinition: () => null, resolveIconUrl: () => ''},
        OspreyToast: {show: (message, isError = false) => toasts.push([message, isError])},
        OspreyUrlService: {
            parseHttpUrl: () => null,
            canonicalizeHostname: host => String(host),
        },
    });
    load(context, 'pages/settings/ui/form-helpers.js');
    load(context, 'pages/settings/ui/exclusions-page.js');
    return {
        container, toasts, sent, dispatched,
        page: context.OspreyExclusionsPage,
        runtime: {effectiveState: {app}},
    };
};

test('exclusions page hides adding under DisableUserAllowlist and says entries are not applied', async () => {
    const fixture = createExclusionsFixture({
        app: {disableUserAllowlist: true, lockUserAllowlist: false},
        responses: {get: () => ({ok: true, data: {globalAllowPatterns: ['*.example.com'], providers: {}}})},
    });

    await fixture.page.render(fixture.runtime);

    // The background refuses every add under this policy (cache-service addGlobalHost), so no add row.
    assert.equal(fixture.container.querySelector('.excl-add'), null);
    assert.equal(fixture.container.querySelector('.excl-locked-note')?.textContent, 'EXCLUSIONS_DISABLED_NOTE');
    // Removing still works in the background (only LockUserAllowlist refuses it), so the controls stay.
    assert.ok(fixture.container.querySelector('.excl-row-remove'));
    assert.ok(fixture.container.querySelector('.excl-footer'));
});

test('exclusions page reports a policy refusal instead of an invalid address', async () => {
    const fixture = createExclusionsFixture({
        // The page was rendered before the policy arrived, so the add row is still offered.
        app: {},
        responses: {
            get: () => ({ok: true, data: {globalAllowPatterns: [], providers: {}}}),
            add: () => ({ok: false, reason: 'managed'}),
            removeGlobal: () => ({ok: false, reason: 'managed'}),
        },
    });

    await fixture.page.render(fixture.runtime);
    fixture.container.querySelector('.excl-add-input').value = 'example.com';
    fixture.container.querySelector('.excl-add-btn').click();
    await settle();

    assert.deepEqual(fixture.toasts[0], ['EXCLUSIONS_LOCKED_NOTE', true]);
    assert.ok(fixture.dispatched.includes('osprey:settings-changed'));
});

test('options page hides provider controls under HideProviderControls', async () => {
    const nav = new FakeElement('nav');
    const pages = ['providers', 'exclusions', 'about'].map(page => {
        const element = new FakeElement('section');
        element.className = 'settings-page';
        element.dataset.page = page;
        element.hidden = page !== 'providers';
        return element;
    });
    const providerRenders = [];
    const exclusionRenders = [];
    let runtime = {effectiveState: {app: {hideProviderControls: true}, providers: {}}};
    const documentListeners = new Map();
    const document = {
        title: '',
        getElementById: id => id === 'settingsNav' ? nav : null,
        querySelector: () => null,
        querySelectorAll: selector => selector === '.settings-page' ? pages : [],
        createElement: tagName => new FakeElement(tagName),
        createTextNode: text => ({textContent: text}),
        addEventListener: (name, listener) => documentListeners.set(name, listener),
        removeEventListener() {
        },
    };
    const context = vm.createContext({
        console: quietConsole,
        document,
        Node: FakeElement,
        LangUtil: createLangUtil(),
        OspreyBrowserAPI: {api: {runtime: {getManifest: () => ({version: '0.0.0'})}}},
        OspreyProviderList: {render: (...args) => providerRenders.push(args)},
        OspreyExclusionsPage: {
            render: async value => {
                exclusionRenders.push(value);
            }
        },
        OspreyAboutPage: {
            render() {
            }
        },
        OspreyProviderRuntimeFactory: {createRuntime: async () => runtime},
    });
    load(context, 'pages/settings/ui/form-helpers.js');
    load(context, 'pages/settings/ui/settings-controller.js');

    context.SettingsSingleton.initialize();
    await settle();

    const providersButton = nav.children.find(button => button.dataset.page === 'providers');
    assert.equal(providerRenders.length, 0);
    assert.equal(providersButton.hidden, true);
    assert.equal(pages[0].hidden, true);
    assert.equal(pages[1].hidden, false);
    assert.equal(exclusionRenders.length, 1);

    // The hidden nav button cannot be used to reach the controls either.
    providersButton.click();
    assert.equal(providerRenders.length, 0);

    // Lifting the policy brings the Providers page back without a reload.
    runtime = {effectiveState: {app: {hideProviderControls: false}, providers: {}}};
    await documentListeners.get('osprey:settings-changed')();
    assert.equal(providersButton.hidden, false);
    providersButton.click();
    assert.equal(providerRenders.length, 1);
});

const createWarningFixture = ({origin, app = {}, port = null}) => {
    const elements = new Map();
    const document = {
        URL: `chrome-extension://test/warning-page.html?url=${encodeURIComponent('https://blocked.example/')}&or=${origin}&rs=malicious`,
        title: '',
        readyState: 'complete',
        visibilityState: port ? 'visible' : 'hidden',
        documentElement: {style: {}},
        getElementById: id => {
            if (!elements.has(id)) {
                elements.set(id, new FakeElement('div'));
            }
            return elements.get(id);
        },
        querySelector: () => null,
        createElement: tagName => new FakeElement(tagName),
        createTextNode: text => ({textContent: text}),
        addEventListener() {
        },
    };
    const context = vm.createContext({
        URL, URLSearchParams, document,
        console: quietConsole,
        LangUtil: createLangUtil(),
        setTimeout: () => 1,
        setInterval: () => 1,
        clearInterval() {
        },
        addEventListener() {
        },
        OspreyBrowserAPI: {
            runtimeSendMessage: async () => ({ok: true}),
            api: port ? {runtime: {connect: () => port}} : undefined,
        },
        OspreyMessageBus: {
            Messages: {BLOCKED_COUNTER_PING: 'ping', BLOCKED_COUNTER_PONG: 'pong'},
            Ports: {BLOCKED_COUNTER: 'counter'},
        },
        OspreyProviderCatalog: {
            getDefinition: id => id === 'provider' ? {displayName: 'Provider'} : null,
            resolveIconUrl: () => '',
        },
        OspreyProviderStateStore: {getState: async () => ({})},
        OspreyPolicyService: {
            ensureCustomProviders: async () => {
            },
            applyToAppState: async () => ({effectiveApp: app}),
        },
        OspreyReportLinkBuilder: {},
    });
    load(context, 'platform/protection-result.js');
    load(context, 'pages/warning/warning-page.js');
    return {elements, context};
};

test('managed-blocklist warning offers no proceed actions and names the organization policy', async () => {
    const fixture = createWarningFixture({origin: 'managed-blocklist'});
    await settle();

    // The background refuses Continue for a managed block (blocking-service continueToWebsite).
    assert.equal(fixture.elements.get('continueButton').hidden, true);
    assert.equal(fixture.elements.get('allowWebsite').hidden, true);
    assert.equal(fixture.elements.get('warningTitle').textContent, 'POLICY_WARNING_TITLE');
    assert.equal(fixture.elements.get('reportedByLink').textContent, 'MANAGED_BLOCKLIST_NAME');
    assert.equal(fixture.elements.get('backButton').hidden, false);
});

test('provider warnings keep their actions, title, and provider name', async () => {
    const fixture = createWarningFixture({origin: 'provider'});
    await settle();

    assert.equal(fixture.elements.get('continueButton').hidden, false);
    assert.equal(fixture.elements.get('allowWebsite').hidden, false);
    assert.equal(fixture.elements.get('warningTitle').textContent, 'WARNING_TITLE');
    assert.equal(fixture.elements.get('reportedByLink').textContent, 'Provider');
});

test('a managed block reported alongside a provider also hides the proceed actions', async () => {
    const listeners = [];
    const port = {
        onMessage: {addListener: listener => listeners.push(listener)},
        onDisconnect: {
            addListener() {
            }
        },
        postMessage() {
        },
    };
    const fixture = createWarningFixture({origin: 'provider', port});
    await settle();
    assert.equal(fixture.elements.get('continueButton').hidden, false);

    // The background sends the other reporting origins over the blocked-counter port.
    listeners[0]({
        messageType: 'pong', known: true, count: 1, systems: ['managed-blocklist'],
        primaryOrigin: 'provider', primaryResult: 'malicious', remaining: 2, total: 2,
    });

    assert.equal(fixture.elements.get('continueButton').hidden, true);
    assert.equal(fixture.elements.get('allowWebsite').hidden, true);
    assert.equal(fixture.elements.get('warningTitle').textContent, 'POLICY_WARNING_TITLE');
});

test('unknown and domain-intel origins show localized names instead of raw ids', async () => {
    const unknown = createWarningFixture({origin: 'unknown'});
    const intel = createWarningFixture({origin: 'osprey'});
    await settle();
    assert.equal(unknown.elements.get('reportedByLink').textContent, 'UNKNOWN_ORIGIN');
    assert.equal(intel.elements.get('reportedByLink').textContent, 'extensionShortName');
});

test('allowWebsite refuses a URL on the managed blocklist before saving or navigating', async () => {
    const navigated = [];
    const allowed = [];
    const context = vm.createContext({
        URL, console: quietConsole, setTimeout, clearTimeout,
        OspreyPolicyService: {
            getActionRestrictions: async () => ({
                hideWarningProceedButton: false, lockUserAllowlist: false, disableUserAllowlist: false,
            }),
        },
        OspreyBrowserAPI: {
            safeRuntimeURL: value => `chrome-extension://test/${value}`,
            tabsUpdate: async (_, value) => {
                navigated.push(value.url);
            },
        },
        OspreyBadgeService: {
            clear() {
            }
        },
        OspreyCacheService: {
            getManagedListDecision: async () => ({allowed: false, blocked: true}),
            allowPattern: async pattern => {
                allowed.push(pattern);
                return {ok: true};
            },
            clearBlockedForLookup: async () => {
            },
            clearBlockedForProviderLookup: async () => {
            },
        },
        OspreyEventLogService: {
            recordOverride() {
            }
        },
        OspreyMessageBus: {Messages: {}},
        OspreyProviderEngine: {
            abortTab: async () => {
            }
        },
        OspreyProviderRuntimeFactory: {createRuntime: async () => ({providers: []})},
        OspreyResultAggregationService: {
            ensureHydrated: async () => {
            },
            getBlockedContext: () => ({
                url: 'https://bad.example/', origins: ['managed-blocklist'],
                primaryOrigin: 'managed-blocklist', primaryResult: 'malicious',
            }),
            clear() {
            },
            persist: async () => {
            },
        },
    });
    load(context, 'platform/url-service.js');
    load(context, 'background/blocking-service.js');

    const result = await context.OspreyBlockingService.allowWebsite(1, 'https://bad.example/');
    await settle();

    assert.deepEqual(navigated, []);
    assert.deepEqual(allowed, []);
    assert.equal(result.ok, false);
});
