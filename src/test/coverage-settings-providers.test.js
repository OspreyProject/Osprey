/*
 * Copyright (C) 2024-2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
'use strict';

// Behavior tests for the settings page's provider cards, provider list, and form helpers.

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

class FakeNode {
}

// The element the fake document reports as focused; createDocument resets it.
const focusState = {active: null};

// A minimal DOM element: classes, attributes, children with parent links, simple selectors, and listeners.
class FakeElement extends FakeNode {
    constructor(tagName) {
        super();
        this.tagName = String(tagName).toUpperCase();
        this.children = [];
        this.parentNode = null;
        this.attributes = new Map();
        this.listeners = new Map();
        this.dataset = {};
        this.hidden = false;
        this.disabled = false;
        this.checked = false;
        this.textContent = '';
        this.title = '';
        this.value = '';
        this.id = '';
        this.isConnected = true;
        this.classes = new Set();
        this.style = {
            properties: new Map(),
            setProperty(name, value) {
                this.properties.set(name, String(value));
            },
        };
        // The box getBoundingClientRect reports; a test sets it to place the element.
        this.rect = {left: 0, width: 0};
    }

    getBoundingClientRect() {
        return this.rect;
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

    addEventListener(name, listener, options) {
        if (!this.listeners.has(name)) {
            this.listeners.set(name, []);
        }
        this.listeners.get(name).push({listener, options});
    }

    listenerCount(name) {
        return (this.listeners.get(name) || []).length;
    }

    // Calls this element's own listeners, as the browser would for an event reaching it.
    fire(name, props = {}) {
        const event = {
            type: name,
            target: this,
            currentTarget: this,
            defaultPrevented: false,
            propagationStopped: false,
            preventDefault() {
                this.defaultPrevented = true;
            },
            stopPropagation() {
                this.propagationStopped = true;
            },
            ...props,
        };
        for (const {listener} of this.listeners.get(name) || []) {
            listener(event);
        }
        return event;
    }

    adopt(child) {
        if (child instanceof FakeElement) {
            child.parentNode = this;
        }
    }

    append(...children) {
        for (const child of children) {
            this.adopt(child);
            this.children.push(child);
        }
    }

    appendChild(child) {
        this.append(child);
        return child;
    }

    replaceChildren(...children) {
        this.children = [];
        for (const child of children) {
            // A fragment moves its children into the parent.
            if (child instanceof FakeElement && child.tagName === '#FRAGMENT') {
                this.append(...child.children);
            } else {
                this.append(child);
            }
        }
    }

    remove() {
        if (this.parentNode) {
            this.parentNode.children = this.parentNode.children.filter(child => child !== this);
            this.parentNode = null;
        }
    }

    matches(selector) {
        return selector.split(',').map(part => part.trim()).some(part => {
            if (part.startsWith('.')) {
                return this.classes.has(part.slice(1));
            }
            return this.tagName === part.toUpperCase();
        });
    }

    // Like the browser, a disabled control does not take focus.
    focus() {
        if (!this.disabled) {
            focusState.active = this;
        }
    }

    contains(node) {
        for (let current = node; current; current = current.parentNode) {
            if (current === this) {
                return true;
            }
        }
        return false;
    }

    closest(selector) {
        for (let node = this; node; node = node.parentNode) {
            if (node.matches(selector)) {
                return node;
            }
        }
        return null;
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
        return Array.from(this.descendants()).filter(element => element.matches(selector));
    }

    get text() {
        return this.children.map(child => child instanceof FakeElement ? child.text : child.textContent).join('')
            || this.textContent;
    }
}

class FakeText extends FakeNode {
    constructor(text) {
        super();
        this.textContent = text;
    }
}

// Every LangUtil key resolves to its own name, so assertions can tell which string was chosen.
const createLangUtil = () => new Proxy({
    translate: key => `t:${key}`,
    format: (key, ...args) => `${key}:${args.join(',')}`,
}, {get: (target, key) => target[key] ?? String(key)});

const createConsole = () => {
    const errors = [];
    const warnings = [];
    return {
        errors, warnings,
        console: {
            error: (...args) => errors.push(args),
            warn: (...args) => warnings.push(args),
            log() {
            },
        },
    };
};

// URL that counts how often the page parses, so the logo cache can be observed.
const createCountingURL = () => {
    const counter = {count: 0};
    class CountingURL extends URL {
        constructor(...args) {
            counter.count += 1;
            super(...args);
        }
    }
    return {CountingURL, counter};
};

const createDocument = (elements = {}) => {
    const dispatched = [];
    const listeners = [];
    focusState.active = null;
    return {
        dispatched,
        listeners,
        addEventListener: (type, listener) => listeners.push({type, listener}),
        // Calls the document's own listeners for an event that bubbled up to it.
        fire(type, props = {}) {
            for (const entry of listeners.filter(item => item.type === type)) {
                entry.listener({type, ...props});
            }
        },
        get activeElement() {
            return focusState.active;
        },
        baseURI: 'chrome-extension://osprey/pages/settings/settings.html',
        getElementById: id => elements[id] ?? null,
        createElement: tagName => new FakeElement(tagName),
        createTextNode: text => new FakeText(text),
        createDocumentFragment: () => new FakeElement('#fragment'),
        dispatchEvent: event => dispatched.push(event.type),
    };
};

class FakeCustomEvent {
    constructor(type) {
        this.type = type;
    }
}

// Store whose calls are recorded and whose results each test can set (a value, or an Error to reject with).
const createStore = (results = {}) => {
    const calls = [];
    const make = name => (...args) => {
        calls.push([name, ...args]);
        const result = typeof results[name] === 'function' ? results[name](...args) : results[name];
        return result instanceof Error ? Promise.reject(result) : Promise.resolve(result);
    };
    return {
        calls,
        setProviderEnabled: make('setProviderEnabled'),
        setProviderApiKey: make('setProviderApiKey'),
        setBypassBlockingThreshold: make('setBypassBlockingThreshold'),
        setBlockCategory: make('setBlockCategory'),
        resetDefaultProviders: make('resetDefaultProviders'),
        resetAll: make('resetAll'),
        setDisableAllProviders: make('setDisableAllProviders'),
    };
};

const createCardFixture = ({
    browserAPI,
    storeResults,
    icon = () => '',
    requiresApiKey = () => true,
    definitions = [],
    elements = {},
    importExport,
    withList = false,
    withLangUtil = true,
} = {}) => {
    const {console, errors, warnings} = createConsole();
    const {CountingURL, counter} = createCountingURL();
    const document = createDocument(elements);
    const toasts = [];
    const opened = [];
    const store = createStore(storeResults);
    // Timers the test runs by hand: tick(ms) runs every timer due within ms.
    const timers = {now: 0, next: 1, pending: new Map()};
    timers.tick = ms => {
        timers.now += ms;
        for (const [id, timer] of [...timers.pending]) {
            if (timer.at <= timers.now) {
                timers.pending.delete(id);
                timer.fn();
            }
        }
    };
    const globals = {
        console,
        document,
        setTimeout: (fn, ms) => {
            const id = timers.next++;
            timers.pending.set(id, {fn, at: timers.now + ms});
            return id;
        },
        clearTimeout: id => timers.pending.delete(id),
        getComputedStyle: element => ({borderLeftWidth: element.borderLeftWidth ?? '1px'}),
        URL: CountingURL,
        Node: FakeNode,
        CustomEvent: FakeCustomEvent,
        open: (...args) => opened.push(args),
        OspreyProviderCatalog: {
            resolveIconUrl: (definition, depth) => icon(definition, depth),
            requiresApiKey: definition => requiresApiKey(definition),
            getAllDefinitions: () => definitions,
        },
        OspreyProviderStateStore: store,
        // Records whether a toast persists only when that differs from the default (errors persist).
        OspreyToast: {
            show: (message, isError = false, persist = isError) => toasts.push(persist === isError ?
                [message, isError] : [message, isError, persist]),
        },
    };
    if (withLangUtil) {
        globals.LangUtil = createLangUtil();
    }
    if (browserAPI) {
        globals.OspreyBrowserAPI = browserAPI;
    }
    if (importExport) {
        globals.OspreyImportExportPage = importExport;
    }
    const context = vm.createContext(globals);
    load(context, 'pages/settings/ui/form-helpers.js');
    load(context, 'pages/settings/ui/provider-card.js');
    if (withList) {
        load(context, 'pages/settings/ui/provider-list.js');
    }
    return {
        context, document, toasts, opened, store, errors, warnings, timers, urlCounter: counter,
        helpers: context.OspreyFormHelpers,
        card: context.OspreyProviderCard,
        list: context.OspreyProviderList,
    };
};

const builtIn = (extra = {}) => ({
    id: 'alpha',
    kind: 'proxy_builtin',
    displayName: 'Alpha Shield',
    ...extra,
});

const direct = (extra = {}) => ({
    id: 'delta',
    kind: 'direct_static',
    displayName: 'Delta Scan',
    ...extra,
});

const parts = item => ({
    header: item.querySelector('.provider-header'),
    toggle: item.querySelector('.toggle-switch'),
    expand: item.querySelector('.expand-arrow'),
    body: item.querySelector('.provider-body'),
});

// ---------------------------------------------------------------- form-helpers

test('createElement applies properties, booleans, role, aria, dataset, attributes, and children', () => {
    const {helpers} = createCardFixture();
    const child = new FakeElement('i');

    const element = helpers.createElement('a', {
        id: 'x',
        className: 'one two',
        href: 'https://example.com/',
        tabIndex: 0,
        disabled: 1,
        hidden: 0,
        role: 'link',
        ariaLabel: 'Label',
        ariaChecked: false,
        dataset: {keep: 5, skipUndefined: undefined, skipNull: null},
        attributes: {'data-a': 'b', gone: undefined, alsoGone: null},
    }, 'text', [child, [null, undefined, false, 0]]);

    assert.equal(element.tagName, 'A');
    assert.equal(element.id, 'x');
    assert.equal(element.className, 'one two');
    assert.equal(element.href, 'https://example.com/');
    assert.equal(element.tabIndex, 0);
    assert.equal(element.disabled, true);
    assert.equal(element.hidden, false);
    assert.equal(element.getAttribute('role'), 'link');
    assert.equal(element.getAttribute('aria-label'), 'Label');
    assert.equal(element.getAttribute('aria-checked'), 'false');
    assert.equal(element.getAttribute('aria-expanded'), null);
    assert.deepEqual({...element.dataset}, {keep: '5'});
    assert.equal(element.getAttribute('data-a'), 'b');
    assert.equal(element.getAttribute('gone'), null);
    assert.equal(element.getAttribute('alsoGone'), null);
    // Strings and numbers become text nodes; null, undefined, and false are dropped; nested arrays flatten.
    assert.equal(element.children.length, 3);
    assert.ok(element.children[0] instanceof FakeText);
    assert.equal(element.children[0].textContent, 'text');
    assert.equal(element.children[1], child);
    assert.equal(element.children[2].textContent, '0');
});

test('createElement accepts missing options and no children', () => {
    const {helpers} = createCardFixture();
    const element = helpers.createElement('span', null);

    assert.equal(element.tagName, 'SPAN');
    assert.equal(element.className, '');
    assert.equal(element.children.length, 0);
    assert.equal(element.attributes.size, 0);
});

test('sanitizeMultiline normalizes line breaks, drops NUL, trims, and limits length', () => {
    const {helpers} = createCardFixture();

    assert.equal(helpers.sanitizeMultiline('  a\r\nb\rc\u0000d  '), 'a\nb\ncd');
    assert.equal(helpers.sanitizeMultiline(null), '');
    assert.equal(helpers.sanitizeMultiline(undefined), '');
    assert.equal(helpers.sanitizeMultiline('x'.repeat(5000)).length, 4096);
    assert.equal(helpers.sanitizeMultiline('abcdef', 3), 'abc');
});

test('normalizeProviderName collapses control characters and whitespace and caps at 64', () => {
    const {helpers} = createCardFixture();

    assert.equal(helpers.normalizeProviderName('  My\u0000\u0007 \t Provider\n '), 'My Provider');
    assert.equal(helpers.normalizeProviderName(null), '');
    assert.equal(helpers.normalizeProviderName('n'.repeat(100)).length, 64);
});

test('normalizeApiKey trims and caps the key at maxAPIKeyLength', () => {
    const {helpers} = createCardFixture();

    assert.equal(helpers.maxAPIKeyLength, 2048);
    assert.equal(helpers.normalizeApiKey('  key\r\n  '), 'key');
    assert.equal(helpers.normalizeApiKey('k'.repeat(3000)).length, 2048);
});

test('createReadOnlyInput renders a disabled, read-only, single-line input', () => {
    const {helpers} = createCardFixture();
    const input = helpers.createReadOnlyInput(' a\nb ');

    assert.equal(input.tagName, 'INPUT');
    assert.equal(input.type, 'text');
    assert.equal(input.value, 'a b');
    assert.equal(input.disabled, true);
    assert.equal(input.readOnly, true);
    assert.equal(input.spellcheck, false);
    assert.equal(input.className, 'field-input');
});

test('createFieldGroup links the label to the control and keeps an existing id', () => {
    const {helpers} = createCardFixture();

    const input = new FakeElement('input');
    const group = helpers.createFieldGroup('Name', input);
    const label = group.children[0];
    assert.equal(group.className, 'field-group');
    assert.equal(label.tagName, 'LABEL');
    assert.equal(label.textContent, 'Name');
    assert.match(input.id, /^osprey-field-\d+$/);
    assert.equal(label.htmlFor, input.id);
    assert.deepEqual(group.children, [label, input]);

    // A wrapper is searched for its control; an existing id is kept; tag and help nodes are placed.
    const wrapper = new FakeElement('div');
    const select = new FakeElement('select');
    select.id = 'chosen';
    wrapper.append(select);
    const tag = new FakeElement('span');
    const help = new FakeElement('p');
    const second = helpers.createFieldGroup('Pick', wrapper, tag, help);
    const secondLabel = second.children[0];
    assert.equal(select.id, 'chosen');
    assert.equal(secondLabel.htmlFor, 'chosen');
    assert.equal(secondLabel.children[0], ' ');
    assert.equal(secondLabel.children[1], tag);
    assert.deepEqual(second.children, [secondLabel, help, wrapper]);

    // Each new control gets its own generated id.
    const other = new FakeElement('textarea');
    helpers.createFieldGroup('Other', other);
    assert.notEqual(other.id, input.id);
});

test('createFieldGroup leaves the label unlinked when there is no control', () => {
    const {helpers} = createCardFixture();

    const empty = helpers.createFieldGroup('None', null);
    assert.equal(empty.children[0].htmlFor, undefined);
    assert.equal(empty.children.length, 1);

    // A wrapper without a control inside, and a non-element node, leave the label unlinked too.
    const wrapper = new FakeElement('div');
    assert.equal(helpers.createFieldGroup('Wrap', wrapper).children[0].htmlFor, undefined);
    const plain = new FakeText('text');
    const group = helpers.createFieldGroup('Plain', plain);
    assert.equal(group.children[0].htmlFor, undefined);
    assert.equal(group.children[1], plain);
});

test('createPasswordField toggles between hidden and visible text with matching labels', () => {
    const {helpers} = createCardFixture();
    const {wrapper, input} = helpers.createPasswordField({value: 'secret', dataset: {field: 'apiKey'}});
    const button = wrapper.children[1];
    const icon = button.querySelector('.eye-icon');

    assert.equal(wrapper.className, 'password-field-wrap');
    assert.equal(wrapper.children[0], input);
    assert.equal(input.type, 'password');
    assert.equal(input.value, 'secret');
    assert.equal(input.autocomplete, 'new-password');
    assert.equal(input.spellcheck, false);
    assert.equal(input.dataset.field, 'apiKey');
    assert.equal(button.getAttribute('aria-label'), 'SHOW_API_KEY');
    assert.equal(button.getAttribute('aria-pressed'), 'false');
    assert.ok(icon.classList.contains('eye-closed'));

    const event = button.fire('click');
    assert.equal(event.propagationStopped, true);
    assert.equal(input.type, 'text');
    assert.equal(button.getAttribute('aria-label'), 'HIDE_API_KEY');
    assert.equal(button.getAttribute('aria-pressed'), 'true');
    assert.ok(icon.classList.contains('eye-open'));
    assert.ok(!icon.classList.contains('eye-closed'));

    button.fire('click');
    assert.equal(input.type, 'password');
    assert.equal(button.getAttribute('aria-label'), 'SHOW_API_KEY');
    assert.equal(button.getAttribute('aria-pressed'), 'false');
    assert.ok(icon.classList.contains('eye-closed'));

    // Without the icon the toggle still switches the input.
    button.children = [];
    button.fire('click');
    assert.equal(input.type, 'text');
});

test('createPasswordField falls back to English labels when LangUtil is not loaded', () => {
    const {helpers} = createCardFixture({withLangUtil: false});
    const {wrapper, input} = helpers.createPasswordField({});
    const button = wrapper.children[1];

    assert.equal(input.value, '');
    assert.equal(button.getAttribute('aria-label'), 'Show');
    button.fire('click');
    assert.equal(button.getAttribute('aria-label'), 'Hide');
});

// ---------------------------------------------------------------- provider-card

test('buildProviderCard returns null for a missing definition or an unknown kind', () => {
    const {card} = createCardFixture();

    assert.equal(card.buildProviderCard(null, {}), null);
    assert.equal(card.buildProviderCard({id: 'x', kind: 'custom'}, {}), null);
});

test('built-in card renders header, indicators, website link, and bypass control', () => {
    const {card} = createCardFixture({icon: () => 'https://cdn.example/alpha.png'});
    const item = card.buildProviderCard(builtIn({
        tags: ['proxy', 'partner'],
        website: 'https://alpha.example/',
        bypassBlockingThreshold: true,
    }), {enabled: true});
    const {header, toggle, expand, body} = parts(item);

    assert.ok(item.classList.contains('provider-item'));
    assert.ok(item.classList.contains('built-in'));
    assert.equal(item.dataset.id, 'alpha');
    const logo = header.querySelector('IMG');
    assert.equal(logo.src, 'https://cdn.example/alpha.png');
    assert.equal(logo.alt, 'providerLogoAlt:Alpha Shield');
    assert.equal(logo.getAttribute('referrerpolicy'), 'no-referrer');
    assert.equal(header.querySelector('.provider-name').textContent, 'Alpha Shield');
    // Each badge's name and tooltip say what it means.
    for (const [selector, text] of [['.proxy-badge', 'INDICATOR_IP_HIDDEN'], ['.partner-badge', 'INDICATOR_PARTNER']]) {
        assert.equal(header.querySelector(selector).getAttribute('aria-label'), text);
        assert.equal(header.querySelector(selector).getAttribute('data-tooltip'), text);
    }
    assert.ok(toggle.classList.contains('on'));
    assert.equal(toggle.getAttribute('aria-checked'), 'true');
    assert.equal(toggle.getAttribute('aria-label'), 'Alpha Shield');
    // The expand button is a different control from the switch, so it is not named only after the provider.
    assert.notEqual(expand.getAttribute('aria-label'), toggle.getAttribute('aria-label'));
    assert.equal(expand.getAttribute('aria-label'), 'providerOptionsLabel:Alpha Shield');
    assert.equal(expand.hidden, false);
    const link = body.querySelector('.provider-website-link');
    assert.equal(link.getAttribute('aria-label'), 'Alpha Shield, WEBSITE_LINK');
    assert.equal(link.title, 'OPEN_PROVIDER_WEBSITE');
    // The bypass checkbox follows the definition default when the state has none.
    const checkbox = body.querySelector('.provider-bypass-checkbox');
    assert.equal(checkbox.checked, true);
    assert.equal(checkbox.id, 'bypass-threshold-alpha');
    assert.equal(body.querySelector('.provider-block-categories'), null);
});

test('built-in card without tags, website, or name uses fallbacks', () => {
    const {card} = createCardFixture();
    const item = card.buildProviderCard(builtIn({displayName: '  ', tags: 'proxy'}), undefined);
    const {header, toggle, body} = parts(item);

    assert.equal(header.querySelector('.provider-logo-fallback').getAttribute('aria-hidden'), 'true');
    assert.equal(header.querySelector('.provider-name').textContent, 'Unnamed Provider');
    assert.equal(header.querySelector('.proxy-badge'), null);
    assert.ok(toggle.classList.contains('off'));
    assert.equal(body.querySelector('.provider-website-link'), null);
    assert.equal(body.querySelector('.provider-bypass-checkbox').checked, false);
});

test('website links accept only http and https addresses', () => {
    const {card} = createCardFixture();
    const linkFor = website => parts(card.buildProviderCard(builtIn({website}), {}))
        .body.querySelector('.provider-website-link');

    assert.ok(linkFor('http://alpha.example/'));
    assert.equal(linkFor('javascript:alert(1)'), null);
    assert.equal(linkFor('relative/path'), null);
    assert.equal(linkFor('http://['), null);
    assert.equal(linkFor(null), null);
    assert.equal(linkFor('   '), null);
});

test('website link opens through the browser API on click, Enter, and Space only', async () => {
    const created = [];
    const {card, opened} = createCardFixture({
        browserAPI: {tabsCreate: async options => created.push(options)},
    });
    const link = parts(card.buildProviderCard(builtIn({website: 'https://alpha.example/a'}), {}))
        .body.querySelector('.provider-website-link');

    const click = link.fire('click');
    assert.equal(click.defaultPrevented, true);
    assert.equal(click.propagationStopped, true);
    const enter = link.fire('keydown', {key: 'Enter'});
    assert.equal(enter.defaultPrevented, true);
    link.fire('keydown', {key: ' '});
    const tab = link.fire('keydown', {key: 'Tab'});
    assert.equal(tab.defaultPrevented, false);
    await settle();

    assert.deepEqual(created.map(options => options.url), [
        'https://alpha.example/a', 'https://alpha.example/a', 'https://alpha.example/a',
    ]);
    assert.equal(opened.length, 0);
});

test('website link falls back to window.open when the browser API fails or is missing', async () => {
    const failing = createCardFixture({
        browserAPI: {tabsCreate: async () => Promise.reject(new Error('denied'))},
    });
    failing.card.buildProviderCard(builtIn({website: 'https://alpha.example/'}), {})
        .querySelector('.provider-website-link').fire('click');
    await settle();
    assert.deepEqual(failing.opened, [['https://alpha.example/', '_blank', 'noopener']]);
    assert.match(failing.errors[0][0], /provider 'alpha'/);

    // A definition without an id is reported as 'unknown'.
    failing.card.buildProviderCard(builtIn({id: '', website: 'https://beta.example/'}), {})
        .querySelector('.provider-website-link').fire('click');
    await settle();
    assert.match(failing.errors[1][0], /provider 'unknown'/);

    const missing = createCardFixture({browserAPI: {}});
    missing.card.buildProviderCard(builtIn({website: 'https://alpha.example/'}), {})
        .querySelector('.provider-website-link').fire('click');
    assert.deepEqual(missing.opened, [['https://alpha.example/', '_blank', 'noopener']]);
});

test('provider logos accept https and extension sources, reject others, and cache results', () => {
    let iconUrl = '';
    const {card, urlCounter} = createCardFixture({icon: () => iconUrl});
    const logoFor = url => {
        iconUrl = url;
        return parts(card.buildProviderCard(builtIn(), {})).header.children[0];
    };

    for (const url of ['chrome-extension://osprey/a.png', 'moz-extension://osprey/a.png', 'data:image/png;base64,AA']) {
        assert.equal(logoFor(url).src, url);
    }
    // A relative source resolves against the extension page.
    assert.equal(logoFor('icons/b.png').src, 'chrome-extension://osprey/pages/settings/icons/b.png');
    assert.ok(logoFor('http://insecure.example/a.png').classList.contains('provider-logo-fallback'));
    assert.ok(logoFor('http://[').classList.contains('provider-logo-fallback'));

    // Repeated sources come from the cache, without parsing again, and give the same result.
    const before = urlCounter.count;
    assert.equal(logoFor('icons/b.png').src, 'chrome-extension://osprey/pages/settings/icons/b.png');
    assert.ok(logoFor('http://insecure.example/a.png').classList.contains('provider-logo-fallback'));
    assert.equal(urlCounter.count, before);
});

test('logo cache evicts the least recently used source beyond 100 entries', () => {
    let iconUrl = '';
    const {card, urlCounter} = createCardFixture({icon: () => iconUrl});
    const logoFor = url => {
        iconUrl = url;
        return parts(card.buildProviderCard(builtIn(), {})).header.children[0];
    };

    logoFor('https://cdn.example/0.png');
    logoFor('https://cdn.example/1.png');
    // Using 0 again makes 1 the least recently used entry.
    logoFor('https://cdn.example/0.png');
    for (let i = 2; i <= 100; i++) {
        logoFor(`https://cdn.example/${i}.png`);
    }

    let before = urlCounter.count;
    assert.equal(logoFor('https://cdn.example/0.png').src, 'https://cdn.example/0.png');
    assert.equal(urlCounter.count, before, '0 is still cached');

    before = urlCounter.count;
    assert.equal(logoFor('https://cdn.example/1.png').src, 'https://cdn.example/1.png');
    assert.equal(urlCounter.count, before + 1, '1 was evicted and is parsed again');
});

test('header click expands and collapses an enabled card and ignores toggle-area clicks', () => {
    const {card} = createCardFixture();
    const item = card.buildProviderCard(builtIn(), {enabled: true});
    const {header, expand} = parts(item);

    header.fire('click');
    assert.ok(item.classList.contains('expanded'));
    assert.equal(expand.getAttribute('aria-expanded'), 'true');

    header.fire('click', {target: header.querySelector('.provider-toggle-wrap')});
    assert.ok(item.classList.contains('expanded'));

    header.fire('click', {target: header.querySelector('.provider-name')});
    assert.ok(!item.classList.contains('expanded'));
    assert.equal(expand.getAttribute('aria-expanded'), 'false');

    // Without an expand button the card still toggles.
    expand.remove();
    header.fire('click');
    assert.ok(item.classList.contains('expanded'));
});

test('toggle switch persists the new state on click, Enter, and Space', async () => {
    const {card, store} = createCardFixture();
    const item = card.buildProviderCard(builtIn(), {enabled: false});
    const {toggle} = parts(item);

    const click = toggle.fire('click');
    assert.equal(click.propagationStopped, true);
    assert.ok(toggle.classList.contains('on'));
    assert.equal(toggle.getAttribute('aria-checked'), 'true');

    const enter = toggle.fire('keydown', {key: 'Enter'});
    assert.equal(enter.defaultPrevented, true);
    assert.ok(toggle.classList.contains('off'));
    toggle.fire('keydown', {key: ' '});
    const other = toggle.fire('keydown', {key: 'a'});
    assert.equal(other.defaultPrevented, false);
    await settle();

    assert.deepEqual(store.calls, [
        ['setProviderEnabled', 'alpha', true],
        ['setProviderEnabled', 'alpha', false],
        ['setProviderEnabled', 'alpha', true],
    ]);
});

test('toggle switch reverts and reports when saving the state fails', async () => {
    const {card, toasts, errors} = createCardFixture({storeResults: {setProviderEnabled: new Error('fail')}});
    const item = card.buildProviderCard(builtIn(), {enabled: true});
    const {toggle} = parts(item);

    toggle.fire('click');
    assert.ok(toggle.classList.contains('off'));
    await settle();

    assert.ok(toggle.classList.contains('on'));
    assert.equal(toggle.getAttribute('aria-checked'), 'true');
    assert.deepEqual(toasts, [['TOAST_FAILED_TO_UPDATE_STATE', true]]);
    assert.match(errors[0][0], /enabled state for provider 'alpha'/);
});

test('bypass checkbox saves changes and reverts on failure', async () => {
    const ok = createCardFixture();
    const checkbox = ok.card.buildProviderCard(builtIn({bypassBlockingThreshold: true}),
        {bypassBlockingThreshold: false}).querySelector('.provider-bypass-checkbox');
    // A stored boolean wins over the definition default.
    assert.equal(checkbox.checked, false);
    checkbox.checked = true;
    checkbox.fire('change');
    await settle();
    assert.deepEqual(ok.store.calls, [['setBypassBlockingThreshold', 'alpha', true]]);
    assert.equal(checkbox.checked, true);

    const failing = createCardFixture({storeResults: {setBypassBlockingThreshold: new Error('fail')}});
    const box = failing.card.buildProviderCard(builtIn(), {}).querySelector('.provider-bypass-checkbox');
    box.checked = true;
    box.fire('change');
    await settle();
    assert.equal(box.checked, false);
    assert.deepEqual(failing.toasts, [['TOAST_FAILED_TO_SAVE', true]]);
    assert.match(failing.errors[0][0], /bypass threshold for provider 'alpha'/);
});

test('block categories render user-visible entries with stored or default values', async () => {
    const {card, store} = createCardFixture();
    const item = card.buildProviderCard(builtIn({
        blockCategories: [
            {key: 'ads', label: 'adsLabel', tooltip: 'adsTip', defaultEnabled: true},
            {key: 'adult', label: 'adultLabel', tooltip: 'adultTip'},
            {key: 'stored', label: 'storedLabel', tooltip: 'storedTip', defaultEnabled: false},
            {key: 'hidden', label: 'hiddenLabel', tooltip: 'hiddenTip', managedOnly: true},
        ],
    }), {blockCategories: {stored: true, adult: 'yes'}});

    const container = item.querySelector('.provider-block-categories');
    const rows = container.children;
    assert.equal(rows.length, 3);
    const boxes = rows.map(row => row.querySelector('INPUT'));
    assert.deepEqual(boxes.map(box => box.id), [
        'block-category-alpha-ads', 'block-category-alpha-adult', 'block-category-alpha-stored',
    ]);
    // A non-boolean stored value falls back to the category default.
    assert.deepEqual(boxes.map(box => box.checked), [true, false, true]);
    assert.equal(rows[0].querySelector('.field-tip').textContent, 't:adsTip');
    assert.equal(rows[0].querySelector('.provider-bypass-label-text').textContent, 't:adsLabel');

    boxes[1].checked = true;
    boxes[1].fire('change');
    await settle();
    assert.deepEqual(store.calls, [['setBlockCategory', 'alpha', 'adult', true]]);
});

test('each provider option explains itself in a tooltip behind a help button, as in the Osprey console', () => {
    const optionHelp = item => item.querySelectorAll('.provider-option').map(option => {
        // The explanation is no longer printed under the option.
        assert.equal(option.querySelector('.provider-option-hint'), null);
        // Not the page's .field-label, which is the API key field's uppercase caption.
        assert.equal(option.classList.contains('field-label'), false);
        const box = option.querySelector('INPUT');
        const help = option.querySelector('.field-help');
        const tip = option.querySelector('.field-tip');
        // The button sits beside the label, not in it, so pressing it never toggles the option.
        assert.equal(help.closest('.provider-bypass-row'), null);
        assert.equal(help.tagName, 'BUTTON');
        assert.equal(help.type, 'button');
        assert.equal(help.disabled, false);
        assert.equal(help.getAttribute('aria-controls'), tip.id);
        assert.equal(help.getAttribute('aria-expanded'), 'false');
        assert.equal(tip.getAttribute('role'), 'tooltip');
        assert.equal(tip.hidden, true);
        assert.equal(box.getAttribute('aria-describedby'), tip.id);
        return [box.id, help.getAttribute('aria-label'), tip.textContent];
    });
    const definition = builtIn({blockCategories: [{key: 'ads', label: 'adsLabel', tooltip: 'adsTip'}]});

    // Locked options still explain themselves: only the checkbox is disabled.
    for (const runtime of [null, {effectiveState: {app: {lockProviderSettings: true}}}]) {
        const {card} = createCardFixture();
        assert.deepEqual(optionHelp(card.buildProviderCard(definition, {}, runtime)), [
            ['bypass-threshold-alpha', 'optionHelpLabel:BYPASS_BLOCKING_THRESHOLD', 'BYPASS_BLOCKING_THRESHOLD_TOOLTIP'],
            ['block-category-alpha-ads', 'optionHelpLabel:t:adsLabel', 't:adsTip'],
        ]);
    }
});

test('an option tooltip opens on focus, click, or a resting pointer, and closes on blur, leaving, or Escape', () => {
    const {card, document, timers} = createCardFixture();
    const item = card.buildProviderCard(builtIn({blockCategories: [{key: 'ads', label: 'l', tooltip: 't'}]}), {});
    const [first, second] = item.querySelectorAll('.provider-option');
    const help = first.querySelector('.field-help');
    const tip = first.querySelector('.field-tip');
    const label = first.querySelector('.provider-bypass-row');
    const isOpen = () => [tip.hidden === false, help.getAttribute('aria-expanded')];

    // Focus opens it at once, with its arrow under the icon's center; blur closes it.
    help.rect = {left: 130, width: 24};
    tip.rect = {left: 100, width: 200};
    help.focus();
    help.fire('focus');
    assert.deepEqual(isOpen(), [true, 'true']);
    assert.equal(tip.style.properties.get('--tip-arrow-x'), '41px');
    focusState.active = null;
    help.fire('blur');
    assert.deepEqual(isOpen(), [false, 'false']);
    // A border width that does not parse counts as none.
    tip.borderLeftWidth = '';
    help.fire('click');
    assert.equal(tip.style.properties.get('--tip-arrow-x'), '42px');
    help.fire('blur');

    // A pointer opens it only after resting 300ms; passing over it never flashes it open.
    help.fire('mouseenter');
    timers.tick(299);
    assert.deepEqual(isOpen(), [false, 'false']);
    help.fire('mouseleave', {relatedTarget: label});
    timers.tick(10);
    assert.deepEqual(isOpen(), [false, 'false']);
    help.fire('mouseenter');
    timers.tick(300);
    assert.deepEqual(isOpen(), [true, 'true']);
    // Entering again while open starts no second timer.
    help.fire('mouseenter');
    assert.equal(timers.pending.size, 0);

    // It stays open while the pointer moves onto the tooltip, and closes once it leaves both.
    help.fire('mouseleave', {relatedTarget: tip});
    assert.deepEqual(isOpen(), [true, 'true']);
    tip.fire('mouseleave', {relatedTarget: help});
    assert.deepEqual(isOpen(), [true, 'true']);
    tip.fire('mouseleave', {relatedTarget: label});
    assert.deepEqual(isOpen(), [false, 'false']);

    // A focused button keeps its tooltip open when the pointer leaves; leaving the window closes the rest.
    help.focus();
    help.fire('focus');
    help.fire('mouseleave', {relatedTarget: null});
    assert.deepEqual(isOpen(), [true, 'true']);
    focusState.active = null;
    help.fire('mouseleave', {relatedTarget: null});
    assert.deepEqual(isOpen(), [false, 'false']);

    // A click opens it at once, even with a hover timer running.
    help.fire('mouseenter');
    help.fire('click');
    assert.deepEqual(isOpen(), [true, 'true']);
    assert.equal(timers.pending.size, 0);

    // Escape closes every open tooltip; other keys leave them open.
    const otherHelp = second.querySelector('.field-help');
    otherHelp.fire('click');
    document.fire('keydown', {key: 'Enter'});
    assert.deepEqual(isOpen(), [true, 'true']);
    document.fire('keydown', {key: 'Escape'});
    assert.deepEqual(isOpen(), [false, 'false']);
    assert.equal(otherHelp.getAttribute('aria-expanded'), 'false');
    assert.equal(second.querySelector('.field-tip').hidden, true);
    // One Escape listener serves every card the page builds.
    card.buildProviderCard(builtIn({id: 'beta'}), {});
    assert.equal(document.listeners.filter(entry => entry.type === 'keydown').length, 1);
});

test('block category change reverts and reports when saving fails', async () => {
    const {card, toasts, errors} = createCardFixture({storeResults: {setBlockCategory: new Error('fail')}});
    const box = card.buildProviderCard(builtIn({
        blockCategories: [{key: 'ads', label: 'l', tooltip: 't', defaultEnabled: true}],
    }), {}).querySelector('.provider-block-categories').querySelector('INPUT');

    box.checked = false;
    box.fire('change');
    await settle();
    assert.equal(box.checked, true);
    assert.deepEqual(toasts, [['TOAST_FAILED_TO_SAVE', true]]);
    assert.match(errors[0][0], /block category 'ads' for provider 'alpha'/);
});

test('block categories are omitted when every entry is managed-only', () => {
    const {card} = createCardFixture();
    const item = card.buildProviderCard(builtIn({
        blockCategories: [{key: 'x', label: 'l', tooltip: 't', managedOnly: true}],
    }), {});

    assert.equal(item.querySelector('.provider-block-categories'), null);
});

test('locked built-in card disables its controls and ignores clicks', async () => {
    const runtimes = [
        {effectiveState: {app: {lockProviderSettings: true}}},
        {providerManagedIds: new Set(['alpha'])},
    ];

    for (const runtime of runtimes) {
        const {card, store} = createCardFixture();
        const item = card.buildProviderCard(builtIn({
            blockCategories: [{key: 'ads', label: 'l', tooltip: 't'}],
        }), {enabled: true}, runtime);
        const {toggle, expand} = parts(item);

        assert.equal(toggle.tabIndex, -1);
        assert.equal(toggle.getAttribute('aria-disabled'), 'true');
        assert.ok(toggle.classList.contains('disabled'));
        for (const row of item.querySelectorAll('.provider-bypass-row')) {
            assert.ok(row.classList.contains('disabled'));
            assert.equal(row.querySelector('INPUT').disabled, true);
            assert.equal(row.querySelector('INPUT').listenerCount('change'), 0);
        }
        // Still expandable, since the policy did not turn the provider off.
        assert.equal(expand.hidden, false);

        toggle.fire('click');
        await settle();
        assert.ok(toggle.classList.contains('on'));
        assert.deepEqual(store.calls, []);
    }
});

test('a managed provider locks only the controls for the fields the policy sets', async () => {
    const definition = builtIn({
        blockCategories: [{key: 'ads', label: 'l', tooltip: 't'}, {key: 'adult', label: 'l', tooltip: 't'}],
    });
    // As the policy service reports them: which fields ManagedProviderSettings sets for each provider.
    const runtimeFor = fields => ({
        providerManagedIds: new Set(['alpha']),
        providerManagedFields: new Map([['alpha', {
            enabled: false, bypassBlockingThreshold: false, requestTimeoutMs: false, blockCategories: new Set(), ...fields,
        }]]),
    });
    const input = (item, id) => item.querySelectorAll('INPUT').find(element => element.id === id);
    const locked = item => ({
        toggle: parts(item).toggle.getAttribute('aria-disabled') === 'true',
        bypass: input(item, 'bypass-threshold-alpha').disabled,
        ads: input(item, 'block-category-alpha-ads').disabled,
        adult: input(item, 'block-category-alpha-adult').disabled,
    });

    const {card, store} = createCardFixture();
    const timeoutOnly = card.buildProviderCard(definition, {enabled: true}, runtimeFor({requestTimeoutMs: true}));
    assert.deepEqual(locked(timeoutOnly), {toggle: false, bypass: false, ads: false, adult: false});

    // The unmanaged toggle still saves.
    parts(timeoutOnly).toggle.fire('click');
    await settle();
    assert.deepEqual(store.calls, [['setProviderEnabled', 'alpha', false]]);

    assert.deepEqual(locked(card.buildProviderCard(definition, {enabled: true}, runtimeFor({enabled: true}))),
        {toggle: true, bypass: false, ads: false, adult: false});
    assert.deepEqual(locked(card.buildProviderCard(definition, {enabled: true}, runtimeFor({bypassBlockingThreshold: true}))),
        {toggle: false, bypass: true, ads: false, adult: false});
    assert.deepEqual(locked(card.buildProviderCard(definition, {enabled: true}, runtimeFor({blockCategories: new Set(['ads'])}))),
        {toggle: false, bypass: false, ads: true, adult: false});
});

test('a managed direct provider locks only the toggle or bypass the policy sets', () => {
    const runtimeFor = fields => ({
        providerManagedIds: new Set(['delta']),
        providerManagedFields: new Map([['delta', {
            enabled: false, bypassBlockingThreshold: false, requestTimeoutMs: false, blockCategories: new Set(), ...fields,
        }]]),
    });
    const locked = item => ({
        toggle: item.querySelector('.toggle-switch').getAttribute('aria-disabled') === 'true',
        bypass: item.querySelectorAll('INPUT').find(element => element.id === 'bypass-threshold-delta').disabled,
        key: item.querySelector('.field-input').disabled,
    });
    const {card} = createCardFixture();
    const build = fields => card.buildProviderCard(direct(), {enabled: true, apiKey: 'k'}, runtimeFor(fields));

    assert.deepEqual(locked(build({requestTimeoutMs: true})), {toggle: false, bypass: false, key: false});
    assert.deepEqual(locked(build({enabled: true})), {toggle: true, bypass: false, key: false});
    assert.deepEqual(locked(build({bypassBlockingThreshold: true})), {toggle: false, bypass: true, key: false});
});

test('disable-all gates expansion on the card being enabled', () => {
    const {card} = createCardFixture();
    const runtime = {effectiveState: {app: {disableAllProviders: true}}};
    const item = card.buildProviderCard(builtIn(), {enabled: true}, runtime);
    const {header, toggle, expand} = parts(item);

    assert.equal(item.dataset.expandGate, 'enabled');
    // The arrow stays in place (so the row does not shift) but cannot be used.
    assert.equal(expand.hidden, false);
    assert.equal(expand.disabled, true);
    assert.equal(expand.getAttribute('aria-expanded'), 'false');
    assert.ok(toggle.classList.contains('disabled'));

    // The toggle is on, so a header click expands the card.
    header.fire('click');
    assert.ok(item.classList.contains('expanded'));

    // Once the toggle shows off, a header click collapses the card and leaves the arrow disabled.
    toggle.classList.remove('on');
    header.fire('click');
    assert.ok(!item.classList.contains('expanded'));
    assert.equal(expand.hidden, false);
    assert.equal(expand.disabled, true);

    // A gated card whose header lost its toggle counts as enabled.
    toggle.remove();
    header.fire('click');
    assert.ok(item.classList.contains('expanded'));
});

test('a gated card without an expand button still collapses', () => {
    const {card} = createCardFixture();
    const item = card.buildProviderCard(builtIn(), {enabled: false},
        {effectiveState: {app: {disableAllProviders: true}}});
    const {header, expand} = parts(item);

    expand.remove();
    item.classList.add('expanded');
    header.fire('click');
    assert.ok(!item.classList.contains('expanded'));
});

test('commercially disabled card turns off, explains why, and cannot expand', () => {
    const {card} = createCardFixture();
    const item = card.buildProviderCard(builtIn(), {enabled: true},
        {commercialDisabledIds: new Set(['alpha'])});
    const {toggle, expand} = parts(item);

    assert.ok(item.classList.contains('commercial-disabled'));
    assert.equal(item.title, 'COMMERCIAL_DISABLED_TOOLTIP');
    assert.equal(item.dataset.expandGate, 'enabled');
    assert.ok(toggle.classList.contains('off'));
    assert.equal(toggle.getAttribute('aria-checked'), 'false');
    assert.equal(expand.hidden, false);
    assert.equal(expand.disabled, true);
});

test('direct card renders the API key field, links, and a disabled apply button', () => {
    const {card} = createCardFixture();
    const item = card.buildProviderCard(direct({
        apiKeyUrl: 'https://delta.example/keys',
        website: 'https://delta.example/',
    }), {enabled: true, apiKey: 'saved'});
    const {body, toggle} = parts(item);

    assert.ok(item.classList.contains('direct-provider'));
    assert.ok(toggle.classList.contains('on'));
    const input = body.querySelector('.field-input');
    assert.equal(input.type, 'password');
    assert.equal(input.value, 'saved');
    assert.equal(input.disabled, false);
    assert.equal(input.dataset.field, 'apiKey');
    const keyLink = body.querySelector('.api-key-link-text');
    assert.equal(keyLink.getAttribute('aria-label'), 'Delta Scan, GET_API_KEY');
    assert.equal(keyLink.title, '');
    assert.equal(body.querySelector('.provider-website-link').getAttribute('aria-label'), 'Delta Scan, WEBSITE_LINK');
    const apply = body.querySelector('.apply-btn');
    assert.equal(apply.disabled, true);
    assert.ok(!apply.classList.contains('is-changed'));
});

test('direct card enables apply only while the key differs from the saved key', () => {
    const {card} = createCardFixture();
    const item = card.buildProviderCard(direct({displayName: '', apiKeyUrl: 'https://delta.example/keys'}),
        {apiKey: 'saved'});
    const input = item.querySelector('.field-input');
    const apply = item.querySelector('.apply-btn');

    // Without a display name, the API key link's accessible name falls back to the provider id.
    assert.equal(item.querySelector('.provider-name').textContent, 'Unnamed Provider');
    assert.equal(item.querySelector('.api-key-link-text').getAttribute('aria-label'), 'delta, GET_API_KEY');

    input.value = 'changed';
    input.fire('input');
    assert.equal(apply.disabled, false);
    assert.ok(apply.classList.contains('is-changed'));

    input.value = ' saved ';
    input.fire('input');
    assert.equal(apply.disabled, true);
});

test('direct card starts with apply disabled when the saved key needs cleanup to display', () => {
    const {card} = createCardFixture();

    for (const apiKey of [' padded ', 'x'.repeat(3000), 'line\r\nbreak']) {
        const item = card.buildProviderCard(direct(), {apiKey});
        const apply = item.querySelector('.apply-btn');
        assert.equal(apply.disabled, true, JSON.stringify(apiKey.slice(0, 12)));
        assert.ok(!apply.classList.contains('is-changed'));

        // Typing back the value the field opened with still leaves nothing to apply.
        const input = item.querySelector('.field-input');
        input.fire('input');
        assert.equal(apply.disabled, true);
    }
});

test('direct card saves a new API key and announces the change', async () => {
    const {card, store, toasts, document} = createCardFixture();
    const item = card.buildProviderCard(direct(), {enabled: false, apiKey: ''});
    const input = item.querySelector('.field-input');
    const apply = item.querySelector('.apply-btn');

    // A disabled apply button does nothing.
    apply.fire('click');
    await settle();
    assert.deepEqual(store.calls, []);

    input.value = '  new-key \r\n';
    input.fire('input');
    apply.fire('click');
    await settle();

    assert.deepEqual(store.calls, [['setProviderApiKey', 'delta', 'new-key']]);
    assert.deepEqual(toasts, [['TOAST_SAVED', false]]);
    assert.deepEqual(document.dispatched, ['osprey:settings-changed']);
});

test('direct card clearing the API key also turns the provider off', async () => {
    const {card, store, toasts} = createCardFixture();
    const item = card.buildProviderCard(direct(), {enabled: true, apiKey: 'old'});
    const input = item.querySelector('.field-input');
    const toggle = item.querySelector('.toggle-switch');

    input.value = '';
    input.fire('input');
    item.querySelector('.apply-btn').fire('click');
    await settle();

    assert.deepEqual(store.calls, [
        ['setProviderApiKey', 'delta', ''],
        ['setProviderEnabled', 'delta', false],
    ]);
    assert.ok(toggle.classList.contains('off'));
    assert.deepEqual(toasts, [['TOAST_SAVED', false]]);
});

test('direct card reports a failed API key save', async () => {
    const {card, toasts, errors, document} = createCardFixture({storeResults: {setProviderApiKey: new Error('x')}});
    const item = card.buildProviderCard(direct(), {apiKey: ''});
    const input = item.querySelector('.field-input');

    input.value = 'k';
    input.fire('input');
    item.querySelector('.apply-btn').fire('click');
    await settle();

    assert.deepEqual(toasts, [['TOAST_FAILED_TO_SAVE', true]]);
    assert.match(errors[0][0], /API key settings for provider 'delta'/);
    assert.deepEqual(document.dispatched, []);
});

test('direct card refuses to enable without a saved API key', async () => {
    const {card, store, toasts} = createCardFixture();
    const item = card.buildProviderCard(direct(), {enabled: false, apiKey: '   '});
    const {toggle, expand} = parts(item);

    toggle.fire('click');
    await settle();

    assert.deepEqual(toasts, [['TOAST_SAVE_API_KEY_FIRST', true]]);
    assert.ok(toggle.classList.contains('off'));
    assert.deepEqual(store.calls, []);
    // An ungated card stays expandable.
    assert.equal(expand.hidden, false);
});

test('direct card with no stored key, or no stored state, refuses to enable', async () => {
    const {card, store, toasts} = createCardFixture();
    card.buildProviderCard(direct(), {enabled: false}).querySelector('.toggle-switch').fire('click');
    const noState = card.buildProviderCard(direct({id: 'zeta'}), undefined);
    assert.equal(noState.querySelector('.field-input').value, '');
    noState.querySelector('.toggle-switch').fire('click');
    await settle();

    assert.deepEqual(toasts, [['TOAST_SAVE_API_KEY_FIRST', true], ['TOAST_SAVE_API_KEY_FIRST', true]]);
    assert.deepEqual(store.calls, []);
});

test('direct card enables with a saved key, and turns off without checking the key', async () => {
    const {card, store} = createCardFixture();
    const withKey = card.buildProviderCard(direct(), {enabled: false, apiKey: 'k'});
    withKey.querySelector('.toggle-switch').fire('click');

    const enabledWithoutKey = card.buildProviderCard(direct({id: 'epsilon'}), {enabled: true});
    enabledWithoutKey.querySelector('.toggle-switch').fire('click');
    await settle();

    assert.deepEqual(store.calls, [
        ['setProviderEnabled', 'delta', true],
        ['setProviderEnabled', 'epsilon', false],
    ]);
});

test('direct card that needs no API key enables without one', async () => {
    const {card, store} = createCardFixture({requiresApiKey: () => false});
    card.buildProviderCard(direct(), {enabled: false}).querySelector('.toggle-switch').fire('click');
    await settle();

    assert.deepEqual(store.calls, [['setProviderEnabled', 'delta', true]]);
});

test('direct card under a settings lock disables the key field, toggle, and apply', async () => {
    const {card, store} = createCardFixture();
    const item = card.buildProviderCard(direct(), {enabled: true, apiKey: 'k'},
        {effectiveState: {app: {lockProviderSettings: true}}});
    const input = item.querySelector('.field-input');
    const apply = item.querySelector('.apply-btn');
    const toggle = item.querySelector('.toggle-switch');

    assert.equal(input.disabled, true);
    assert.equal(toggle.getAttribute('aria-disabled'), 'true');
    assert.equal(item.querySelector('.provider-bypass-checkbox').disabled, true);
    assert.equal(apply.disabled, true);

    // Even a changed value cannot enable apply while the fields are locked.
    input.value = 'changed';
    input.fire('input');
    assert.equal(apply.disabled, true);

    apply.fire('click');
    toggle.fire('click');
    await settle();
    assert.deepEqual(store.calls, []);
});

test('direct card managed by policy keeps the key field but locks the toggle', () => {
    const {card} = createCardFixture();
    const item = card.buildProviderCard(direct(), {enabled: true, apiKey: 'k'},
        {providerManagedIds: new Set(['delta'])});

    assert.equal(item.querySelector('.field-input').disabled, false);
    assert.equal(item.querySelector('.toggle-switch').tabIndex, -1);
    assert.equal(item.querySelector('.provider-bypass-checkbox').disabled, true);
});

test('direct card under disable-all or commercial disable locks fields and gates expansion', () => {
    const {card} = createCardFixture();

    const master = card.buildProviderCard(direct(), {enabled: true, apiKey: 'k'},
        {effectiveState: {app: {disableAllProviders: true}}});
    assert.equal(master.dataset.expandGate, 'enabled');
    assert.equal(master.querySelector('.expand-arrow').hidden, false);
    assert.equal(master.querySelector('.expand-arrow').disabled, true);
    assert.equal(master.querySelector('.field-input').disabled, true);

    const commercial = card.buildProviderCard(direct(), {enabled: true, apiKey: 'k'},
        {commercialDisabledIds: new Set(['delta'])});
    assert.ok(commercial.classList.contains('commercial-disabled'));
    assert.ok(commercial.querySelector('.toggle-switch').classList.contains('off'));
    assert.equal(commercial.querySelector('.field-input').disabled, true);
});

// ---------------------------------------------------------------- provider-list

const listDefinitions = [
    builtIn(),
    direct({id: 'delta'}),
    {id: 'custom-1', kind: 'custom', displayName: 'Custom'},
];

const createListFixture = (options = {}) => {
    const container = new FakeElement('div');
    container.id = 'providerList';
    const fixture = createCardFixture({
        withList: true,
        definitions: listDefinitions,
        elements: {providerList: container},
        ...options,
    });
    return {...fixture, container};
};

// The provider section, then the footer that holds the disable-all switch and the reset.
const listParts = container => ({
    toggle: container.children[1].children[0].querySelector('.toggle-switch'),
    section: container.children[0],
    footer: container.children[1],
});

test('render builds the disable-all row, built-in section, and reset footer', () => {
    const builtControls = [];
    const {list, container} = createListFixture({
        importExport: {buildControls: runtime => {
            builtControls.push(runtime);
            return new FakeElement('div');
        }},
    });
    const runtime = {effectiveState: {app: {}}};

    list.render({providers: {alpha: {enabled: true}}, app: {}}, runtime);

    assert.equal(container.children.length, 2);
    const {toggle, section, footer} = listParts(container);
    assert.ok(footer.children[0].classList.contains('master-disable-row'));
    assert.equal(footer.children[0].querySelector('.master-disable-label').textContent, 'MASTER_DISABLE_ALL');
    assert.ok(toggle.classList.contains('off'));
    assert.equal(toggle.tabIndex, 0);
    assert.equal(section.children[0].textContent, 'PROVIDERS_SECTION');
    const inner = section.querySelector('.provider-list-inner');
    // Only built-in and direct kinds are listed; a provider without state is shown off.
    assert.deepEqual(inner.children.map(item => item.dataset.id), ['alpha', 'delta']);
    assert.ok(inner.children[0].querySelector('.toggle-switch').classList.contains('on'));
    assert.ok(inner.children[1].querySelector('.toggle-switch').classList.contains('off'));
    assert.ok(!inner.classList.contains('providers-locked'));
    // Protection keeps only its own reset; the settings-wide actions live on About.
    const buttons = footer.querySelectorAll('BUTTON');
    assert.deepEqual(buttons.map(button => button.id), ['resetDefaultProvidersBtn']);
    assert.deepEqual(buttons.map(button => button.disabled), [false]);
    assert.equal(footer.children.length, 2);
    assert.deepEqual(builtControls, []);
});

test('the disable-all switch sits in the footer after the provider list, not above it', () => {
    const {list, container} = createListFixture();
    list.render({providers: {}, app: {}}, {effectiveState: {app: {}}});

    // The list starts with the providers; turning everything off is a rare, costly action at the end.
    assert.ok(container.children[0].classList.contains('provider-section'));
    const footer = container.children.at(-1);
    assert.ok(footer.classList.contains('reset-footer'));
    assert.ok(footer.children[0].classList.contains('master-disable-row'));
    assert.ok(footer.children[1].classList.contains('reset-footer-row'));
});

test('the provider list explains the blocking threshold under its label', () => {
    const {list, container} = createListFixture();
    list.render({providers: {}, app: {}}, {effectiveState: {app: {}}});

    const section = container.children[0];
    assert.deepEqual(section.children.slice(0, 2).map(child => [child.classList.contains('section-label'), child.textContent]),
        [[true, 'PROVIDERS_SECTION'], [false, 'PROVIDERS_THRESHOLD_NOTE']]);
    assert.ok(section.children[1].classList.contains('section-description'));
    // The label is a heading, so a screen reader's heading list reaches the provider list.
    assert.equal(section.children[0].tagName, 'H2');
});

test('the provider list has no badge legend; each badge explains itself on hover or focus', () => {
    const {list, container} = createListFixture({definitions: [builtIn({tags: ['proxy', 'partner']}), direct()]});
    list.render({providers: {}, app: {}}, {effectiveState: {app: {}}});

    assert.equal(container.querySelector('.badge-legend'), null);
    assert.equal(container.querySelector('.legend-icon'), null);
    // Each card's badges keep their name and tooltip ('built-in card renders header, indicators, ...').
});

test('render marks providers locked under disable-all and without provider state', () => {
    const {list, container} = createListFixture();

    list.render({app: {disableAllProviders: true}});

    const {toggle, section, footer} = listParts(container);
    assert.ok(toggle.classList.contains('on'));
    assert.equal(toggle.getAttribute('aria-checked'), 'true');
    assert.ok(section.querySelector('.provider-list-inner').classList.contains('providers-locked'));
    // The footer holds the disable-all row and the reset row.
    assert.equal(footer.children.length, 2);
});

test('render disables the reset buttons and master toggle under a policy lock', async () => {
    for (const app of [{disableSettingsReset: true}, {lockProviderSettings: true}]) {
        const {list, container, store} = createListFixture();
        list.render({providers: {}}, {effectiveState: {app}});
        const {toggle, footer} = listParts(container);

        for (const button of footer.querySelectorAll('BUTTON')) {
            assert.equal(button.disabled, true);
            container.fire('click', {target: button});
        }
        if (app.lockProviderSettings) {
            assert.equal(toggle.tabIndex, -1);
            assert.equal(toggle.getAttribute('aria-disabled'), 'true');
            assert.ok(toggle.classList.contains('disabled'));
            toggle.fire('click');
            toggle.fire('keydown', {key: 'Enter'});
        }
        await settle();
        assert.deepEqual(store.calls, []);
    }
});

test('master toggle enables and disables all providers by click and keyboard', async () => {
    const {list, container, store, toasts, document} = createListFixture();
    list.render({providers: {}, app: {disableAllProviders: false}});
    const {toggle} = listParts(container);

    toggle.fire('click');
    await settle();
    assert.deepEqual(store.calls, [['setDisableAllProviders', true]]);
    // Red, since protection is now off, but it reports a change that worked, so it fades on its own.
    assert.deepEqual(toasts, [['TOAST_ALL_PROVIDERS_DISABLED', true, false]]);
    assert.deepEqual(document.dispatched, ['osprey:settings-changed']);

    toggle.classList.add('on');
    const enter = toggle.fire('keydown', {key: 'Enter'});
    assert.equal(enter.defaultPrevented, true);
    const other = toggle.fire('keydown', {key: 'x'});
    assert.equal(other.defaultPrevented, false);
    await settle();
    assert.deepEqual(store.calls[1], ['setDisableAllProviders', false]);
    assert.deepEqual(toasts[1], ['TOAST_ALL_PROVIDERS_ENABLED', false]);

    toggle.fire('keydown', {key: ' '});
    await settle();
    assert.equal(store.calls.length, 3);
});

test('re-rendering after a settings action keeps expanded cards open and keyboard focus in place', () => {
    const {list, container, document} = createListFixture({requiresApiKey: () => false});
    const runtime = {effectiveState: {app: {}}};
    const cards = () => container.children[0].querySelector('.provider-list-inner').children;
    const card = id => cards().find(item => item.dataset.id === id);
    list.render({providers: {alpha: {enabled: true}, delta: {enabled: true}}, app: {}}, runtime);

    // The user opens the Delta card, enters a key, and presses Apply.
    const header = card('delta').querySelector('.provider-header');
    header.fire('click', {target: header});
    const keyField = card('delta').querySelectorAll('INPUT').find(input => input.dataset.field === 'apiKey');
    keyField.value = 'new-key';
    keyField.fire('input');
    card('delta').querySelector('.apply-btn').focus();

    // Apply dispatches osprey:settings-changed, and the page renders the saved state again.
    list.render({providers: {alpha: {enabled: true}, delta: {enabled: true, apiKey: 'new-key'}}, app: {}}, runtime);
    assert.equal(card('delta').classList.contains('expanded'), true, 'the card the user opened stays open');
    assert.equal(card('delta').querySelector('.expand-arrow').getAttribute('aria-expanded'), 'true');
    assert.equal(card('alpha').classList.contains('expanded'), false);
    // Apply is disabled again once the key is saved, so focus stays on the card's own expand button.
    assert.equal(document.activeElement, card('delta').querySelector('.expand-arrow'));

    // A keyboard user turns on disable-all: focus stays on the new switch, and the locked cards close.
    listParts(container).toggle.focus();
    // The settings page renders the runtime's effective state, so state and runtime agree.
    const disabledAll = {providers: {alpha: {enabled: true}, delta: {enabled: true}}, app: {disableAllProviders: true}};
    list.render(disabledAll, {effectiveState: disabledAll});
    assert.equal(document.activeElement, listParts(container).toggle);
    assert.equal(card('delta').classList.contains('expanded'), false, 'a card that can no longer expand is not opened');

    // Focus outside the list is left alone.
    const elsewhere = new FakeElement('button');
    elsewhere.focus();
    list.render({providers: {}, app: {}}, runtime);
    assert.equal(document.activeElement, elsewhere);
});

test('re-rendering returns focus to the same field, and leaves it when the focused card is gone', () => {
    const definitions = [builtIn(), direct({id: 'delta'})];
    const {list, container, document} = createListFixture({definitions, requiresApiKey: () => false});
    const runtime = {effectiveState: {app: {}}};
    const card = id => container.children[0].querySelector('.provider-list-inner').children.find(item => item.dataset.id === id);
    const keyField = () => card('delta').querySelectorAll('INPUT').find(input => input.dataset.field === 'apiKey');
    list.render({providers: {delta: {enabled: true}}, app: {}}, runtime);

    keyField().focus();
    list.render({providers: {delta: {enabled: true}}, app: {}}, runtime);
    assert.equal(document.activeElement, keyField());

    // The catalog no longer lists the provider whose field had focus.
    const focused = keyField();
    definitions.pop();
    list.render({providers: {}, app: {}}, runtime);
    assert.equal(card('delta'), undefined);
    assert.equal(document.activeElement, focused);
});

test('the reset button restores default providers through event delegation', async () => {
    const {list, container, store, toasts, document} = createListFixture();
    list.render({providers: {}});
    const {footer} = listParts(container);
    const [resetProviders] = footer.querySelectorAll('BUTTON');

    container.fire('click', {target: resetProviders});
    await settle();

    assert.deepEqual(store.calls, [['resetDefaultProviders']]);
    assert.deepEqual(toasts, [['TOAST_DEFAULT_PROVIDERS_RESTORED', false]]);
    assert.deepEqual(document.dispatched, ['osprey:settings-changed']);

    // Clicks elsewhere, and on other reset buttons (Reset All now lives on About), do nothing.
    container.fire('click', {target: footer});

    for (const id of ['somethingElse', 'resetAllBtn']) {
        const otherReset = new FakeElement('button');
        otherReset.className = 'reset-btn';
        otherReset.id = id;
        container.fire('click', {target: otherReset});
    }
    await settle();
    assert.equal(store.calls.length, 1);
});

test('a failed reset reports the error instead of success', async () => {
    const {list, container, toasts, errors, document} = createListFixture({
        storeResults: {resetDefaultProviders: new Error('nope')},
    });
    list.render({providers: {}});

    container.fire('click', {target: listParts(container).footer.querySelectorAll('BUTTON')[0]});
    await settle();

    assert.deepEqual(toasts, [['TOAST_FAILED_TO_SAVE', true]]);
    assert.equal(errors[0][0], 'ProviderList failed to reset default providers');
    assert.deepEqual(document.dispatched, []);
});

test('render reuses a connected container and rebinds after it is replaced', () => {
    const elements = {};
    const first = new FakeElement('div');
    elements.providerList = first;
    const {list, warnings} = createCardFixture({withList: true, definitions: listDefinitions, elements});

    list.render({providers: {}});
    list.render({providers: {}});
    assert.equal(first.listenerCount('click'), 1);
    assert.equal(first.children.length, 2);

    // The page replaced the container: the new one is found and gets its own listener.
    first.isConnected = false;
    const second = new FakeElement('div');
    elements.providerList = second;
    list.render({providers: {}});
    assert.equal(second.listenerCount('click'), 1);
    assert.equal(second.children.length, 2);

    // With no container in the page, render warns and stops.
    second.isConnected = false;
    delete elements.providerList;
    list.render({providers: {}});
    assert.deepEqual(warnings, [["'providerList' not found in SettingsPage DOM."]]);
});
