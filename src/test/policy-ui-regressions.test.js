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
