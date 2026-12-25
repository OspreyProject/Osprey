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

// A minimal DOM: elements with a real tree, class lists, bubbling events, and simple selectors.
class FakeNode {
    constructor(ownerDocument) {
        this.ownerDocument = ownerDocument;
        this.parentNode = null;
    }

    get isConnected() {
        let node = this;

        while (node.parentNode) {
            node = node.parentNode;
        }
        return node === this.ownerDocument.documentElement;
    }

    remove() {
        if (this.parentNode) {
            const siblings = this.parentNode.children;
            siblings.splice(siblings.indexOf(this), 1);
            this.parentNode = null;
        }
    }
}

class FakeText extends FakeNode {
    constructor(ownerDocument, text) {
        super(ownerDocument);
        this.textContent = String(text);
    }
}

const parseSelector = selector => selector.split(',').map(part => {
    const match = /^([a-z]+)?((?:\.[\w-]+)*)(?:#([\w-]+))?$/.exec(part.trim());

    if (!match) {
        throw new Error(`Unsupported selector: ${part}`);
    }
    return {
        tag: match[1] ? match[1].toUpperCase() : null,
        classes: match[2] ? match[2].slice(1).split('.') : [],
        id: match[3] || null,
    };
});

class FakeElement extends FakeNode {
    constructor(ownerDocument, tagName) {
        super(ownerDocument);
        this.tagName = String(tagName).toUpperCase();
        this.children = [];
        this.attributes = new Map();
        this.listeners = new Map();
        this.dataset = {};
        this.style = {};
        this.classes = new Set();
        this.ownText = '';
        this.clicks = 0;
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
            add: name => classes.add(name),
            remove: name => classes.delete(name),
            contains: name => classes.has(name),
            toggle: name => {
                if (classes.has(name)) {
                    classes.delete(name);
                    return false;
                }
                classes.add(name);
                return true;
            },
        };
    }

    get textContent() {
        return this.ownText + this.children.map(child => child.textContent).join('');
    }

    set textContent(value) {
        for (const child of this.children) {
            child.parentNode = null;
        }
        this.children = [];
        this.ownText = String(value);
    }

    setAttribute(name, value) {
        this.attributes.set(name, String(value));
    }

    getAttribute(name) {
        return this.attributes.has(name) ? this.attributes.get(name) : null;
    }

    appendChild(node) {
        node.remove();
        node.parentNode = this;
        this.children.push(node);
        return node;
    }

    append(...nodes) {
        for (const node of nodes) {
            this.appendChild(node);
        }
    }

    replaceChildren(...nodes) {
        for (const child of this.children) {
            child.parentNode = null;
        }
        this.children = [];
        this.ownText = '';
        this.append(...nodes);
    }

    addEventListener(type, listener) {
        if (!this.listeners.has(type)) {
            this.listeners.set(type, []);
        }
        this.listeners.get(type).push(listener);
    }

    dispatchEvent(event) {
        event.target ??= this;
        event.defaultPrevented ??= false;
        event.preventDefault ??= function preventDefault() {
            this.defaultPrevented = true;
        };

        let node = this;

        while (node) {
            for (const listener of node.listeners?.get(event.type) ?? []) {
                listener.call(node, event);
            }
            node = node.parentNode;
        }
        return event;
    }

    click() {
        this.clicks += 1;
        this.dispatchEvent({type: 'click'});
    }

    focus() {
        this.ownerDocument.activeElement = this;
    }

    matchesOne(parsed) {
        return (!parsed.tag || parsed.tag === this.tagName)
            && (!parsed.id || parsed.id === this.id)
            && parsed.classes.every(name => this.classes.has(name));
    }

    matches(selector) {
        return parseSelector(selector).some(parsed => this.matchesOne(parsed));
    }

    closest(selector) {
        let node = this;

        while (node instanceof FakeElement) {
            if (node.matches(selector)) {
                return node;
            }
            node = node.parentNode;
        }
        return null;
    }

    querySelectorAll(selector) {
        const found = [];
        const walk = element => {
            for (const child of element.children) {
                if (child instanceof FakeElement) {
                    if (child.matches(selector)) {
                        found.push(child);
                    }
                    walk(child);
                }
            }
        };
        walk(this);
        return found;
    }

    querySelector(selector) {
        return this.querySelectorAll(selector)[0] ?? null;
    }
}

const createDocument = ({withBody = true} = {}) => {
    const listeners = new Map();
    const document = {
        readyState: 'complete',
        title: '',
        activeElement: null,
        createElement: tag => new FakeElement(document, tag),
        createTextNode: text => new FakeText(document, text),
        getElementById: id => document.documentElement.querySelector(`#${id}`),
        querySelector: selector => document.documentElement.querySelector(selector),
        querySelectorAll: selector => document.documentElement.querySelectorAll(selector),
        addEventListener: (type, listener, options) => {
            if (!listeners.has(type)) {
                listeners.set(type, []);
            }
            listeners.get(type).push({listener, options});
        },
        removeEventListener: (type, listener) => {
            listeners.set(type, (listeners.get(type) ?? []).filter(entry => entry.listener !== listener));
        },
        dispatchEvent: event => {
            for (const {listener} of listeners.get(event.type) ?? []) {
                listener(event);
            }
            return true;
        },
        listenersFor: type => listeners.get(type) ?? [],
    };
    document.documentElement = new FakeElement(document, 'html');
    document.body = null;

    if (withBody) {
        document.body = document.documentElement.appendChild(new FakeElement(document, 'body'));
    }
    return document;
};

// Adds an element with an id (and optional classes) to the body.
const addElement = (document, tag, id, className = '') => {
    const element = document.createElement(tag);

    if (id) {
        element.id = id;
    }
    element.className = className;
    (document.body ?? document.documentElement).appendChild(element);
    return element;
};

// Every LangUtil constant reads back as its own name, and format() shows the key and arguments.
const createLangUtil = () => new Proxy({}, {
    get: (_, key) => {
        if (key === 'format') {
            return (name, args = []) => (args.length ? `${name}:${args.join('|')}` : name);
        }
        return typeof key === 'string' ? key : undefined;
    },
});

const createConsole = () => {
    const logs = {warn: [], error: []};
    return {
        logs,
        console: {
            warn: (...args) => logs.warn.push(args),
            error: (...args) => logs.error.push(args),
        },
    };
};

class FakeCustomEvent {
    constructor(type, init = {}) {
        this.type = type;
        this.detail = init.detail;
    }
}

const createBaseContext = (document, extra = {}) => {
    const {logs, console} = createConsole();
    const context = vm.createContext({
        URL, Promise, Object, Array, String, Boolean, Map, Infinity,
        document, Node: FakeNode, LangUtil: createLangUtil(), CustomEvent: FakeCustomEvent, console,
        ...extra,
    });
    load(context, 'pages/settings/ui/form-helpers.js');
    return {context, logs};
};

const texts = (root, selector) => root.querySelectorAll(selector).map(element => element.textContent);

// --- settings-page.js ---

test('settings page initializes the controller right away once the document has loaded', () => {
    const document = createDocument();
    let calls = 0;
    const context = vm.createContext({document, SettingsSingleton: {initialize: () => calls++}});
    load(context, 'pages/settings/settings-page.js');
    assert.equal(calls, 1);
    assert.equal(document.listenersFor('DOMContentLoaded').length, 0);
});

test('settings page waits for DOMContentLoaded while the document is still loading', () => {
    const document = createDocument();
    document.readyState = 'loading';
    let calls = 0;
    const context = vm.createContext({document, SettingsSingleton: {initialize: () => calls++}});
    load(context, 'pages/settings/settings-page.js');
    assert.equal(calls, 0);

    const [registered] = document.listenersFor('DOMContentLoaded');
    assert.deepEqual({...registered.options}, {once: true});
    registered.listener();
    assert.equal(calls, 1);
});

test('settings page does nothing when the controller is missing', () => {
    for (const readyState of ['loading', 'complete']) {
        const document = createDocument();
        document.readyState = readyState;
        const context = vm.createContext({document});
        assert.doesNotThrow(() => load(context, 'pages/settings/settings-page.js'));

        for (const {listener} of document.listenersFor('DOMContentLoaded')) {
            assert.doesNotThrow(() => listener());
        }
    }
});

// --- about-page.js ---

const createAbout = ({api, withContainer = true, withBackup = false, resetAll} = {}) => {
    const document = createDocument();
    const container = withContainer ? addElement(document, 'div', 'aboutList') : null;
    const storeCalls = [];
    const shown = [];
    const {context, logs} = createBaseContext(document, {
        OspreyBrowserAPI: {api: api === undefined ? {runtime: {getManifest: () => ({version: '9.8.7'})}} : api},
        OspreyProviderStateStore: {
            resetAll: resetAll ?? (async () => {
                storeCalls.push('resetAll');
            }),
        },
        OspreyToast: {show: (message, isError = false) => shown.push([message, isError])},
    });

    if (withBackup) {
        load(context, 'pages/settings/ui/import-export-page.js');
    }
    load(context, 'pages/settings/ui/about-page.js');
    const settingsChanged = [];
    document.addEventListener('osprey:settings-changed', event => settingsChanged.push(event));
    return {document, container, context, logs, storeCalls, shown, settingsChanged, about: context.OspreyAboutPage};
};

// The section's own buttons; the confirmation panels' buttons have no id.
const backupButtons = container => container.querySelectorAll('button').filter(button => button.id)
    .map(button => [button.id, button.textContent, Boolean(button.disabled)]);

// Clicks the confirm button of the confirmation that is open under root.
const confirmOpenPanel = root => {
    const open = root.querySelectorAll('.confirm-panel').filter(panel => !panel.hidden);
    assert.equal(open.length, 1, 'exactly one confirmation is open');
    open[0].querySelector('.confirm-panel-confirm').click();
};

test('about page holds export, import, and reset all in a backup and reset section', async () => {
    const fixture = createAbout({withBackup: true});
    const {container, about} = fixture;
    about.render({effectiveState: {app: {}}});

    // Settings-wide actions sit with the other settings-wide information, not after the provider list.
    assert.deepEqual(texts(container, '.section-label'), ['ABOUT_LABEL', 'BACKUP_AND_RESET_LABEL']);
    // Section labels are headings, so a screen reader's heading list reaches each section.
    assert.deepEqual(container.querySelectorAll('.section-label').map(label => label.tagName), ['H2', 'H2']);
    assert.deepEqual(backupButtons(container), [
        ['exportSettingsBtn', 'EXPORT_SETTINGS', false],
        ['importSettingsBtn', 'IMPORT_SETTINGS', false],
        ['resetAllBtn', 'RESET_ALL', false],
    ]);

    // Reset All asks first: one click changes nothing.
    container.querySelector('#resetAllBtn').click();
    await settle();
    assert.deepEqual(fixture.storeCalls, []);
    const [panel] = container.querySelectorAll('.confirm-panel').filter(candidate => !candidate.hidden);
    assert.ok(panel, 'a confirmation opens');
    assert.equal(container.querySelector('#resetAllBtn').getAttribute('aria-controls'), panel.id);
    assert.equal(panel.querySelector('.confirm-panel-text').textContent, 'RESET_ALL_CONFIRM');
    assert.equal(panel.querySelector('.confirm-panel-confirm').textContent, 'RESET_ALL_CONFIRM_BUTTON');

    // Confirmed, it restores every setting, says so, and lets the page render the new state.
    panel.querySelector('.confirm-panel-confirm').click();
    await settle();
    assert.deepEqual(fixture.storeCalls, ['resetAll']);
    assert.deepEqual(fixture.shown, [['TOAST_ALL_SETTINGS_RESTORED', false]]);
    assert.equal(fixture.settingsChanged.length, 1);
});

test('the backup and reset section follows the settings policies', async () => {
    // Before the runtime is known, or while a policy hides provider controls, the section is absent.
    for (const runtime of [undefined, null, {effectiveState: {app: {hideProviderControls: true}}}]) {
        const {container, about} = createAbout({withBackup: true});
        about.render(runtime);
        assert.deepEqual(texts(container, '.section-label'), ['ABOUT_LABEL']);
        assert.equal(container.querySelectorAll('button').length, 0);
    }

    // Without the import and export page, About shows only itself.
    const bare = createAbout();
    bare.about.render({effectiveState: {app: {}}});
    assert.deepEqual(texts(bare.container, '.section-label'), ['ABOUT_LABEL']);

    // A lock keeps Export available and disables Import and Reset All, which then do nothing.
    for (const app of [{lockProviderSettings: true}, {disableSettingsReset: true}]) {
        const fixture = createAbout({withBackup: true});
        fixture.about.render({effectiveState: {app}});
        assert.deepEqual(backupButtons(fixture.container).map(([id, , disabled]) => [id, disabled]),
            [['exportSettingsBtn', false], ['importSettingsBtn', true], ['resetAllBtn', true]]);
        fixture.container.querySelector('#resetAllBtn').click();
        await settle();
        assert.deepEqual(fixture.storeCalls, []);
    }
});

test('a failed reset all reports the error, and the focused control keeps focus across renders', async () => {
    const fixture = createAbout({
        withBackup: true,
        resetAll: async () => {
            throw new Error('nope');
        },
    });
    const {container, about, document} = fixture;
    const runtime = {effectiveState: {app: {}}};
    about.render(runtime);

    container.querySelector('#resetAllBtn').click();
    confirmOpenPanel(container);
    await settle();
    assert.deepEqual(fixture.shown, [['TOAST_FAILED_TO_SAVE', true]]);
    assert.equal(fixture.logs.error[0][0], 'ImportExportPage failed to reset all settings');
    assert.equal(fixture.settingsChanged.length, 0);

    // A reset or import renders the page again; the keyboard user stays on the same control.
    container.querySelector('#importSettingsBtn').focus();
    about.render(runtime);
    assert.equal(document.activeElement, container.querySelector('#importSettingsBtn'));

    // A control that is disabled after the render, and focus outside the page, are left alone.
    about.render({effectiveState: {app: {lockProviderSettings: true}}});
    assert.notEqual(document.activeElement, container.querySelector('#importSettingsBtn'));
    const elsewhere = addElement(document, 'button', 'elsewhere');
    elsewhere.focus();
    about.render(runtime);
    assert.equal(document.activeElement, elsewhere);
});

test('about page renders the app name, version, notices, and external links', () => {
    const {container, about} = createAbout();
    about.render();

    assert.deepEqual(texts(container, '.section-label'), ['ABOUT_LABEL']);
    assert.deepEqual(texts(container, '.about-app-name'), ['TITLE']);
    assert.deepEqual(texts(container, '.about-meta'), [
        'aboutVersion:9.8.7', 'ABOUT_LICENSE_NOTICE', 'ABOUT_COPYRIGHT_NOTICE',
    ]);

    const links = container.querySelectorAll('a');
    assert.deepEqual(links.map(link => [link.textContent, link.href]), [
        ['aboutChangelog', 'https://github.com/OspreyProject/Osprey/releases'],
        ['aboutGithub', 'https://github.com/OspreyProject/Osprey'],
        ['aboutWebsite', 'https://osprey.ac'],
        ['aboutPrivacy', 'https://osprey.ac/privacy'],
        ['aboutTerms', 'https://osprey.ac/terms'],
    ]);

    for (const link of links) {
        assert.equal(link.target, '_blank');
        assert.equal(link.rel, 'noopener noreferrer');
    }

    // Rendering again replaces the section instead of adding a second one.
    about.render();
    assert.equal(container.querySelectorAll('.settings-section').length, 1);
});

test('about page shows an empty version when the manifest has none or cannot be read', () => {
    const cases = [
        {api: undefined, expected: 'aboutVersion:9.8.7', errors: 0},
        {api: null, expected: 'aboutVersion:', errors: 0},
        {api: {runtime: {getManifest: () => ({})}}, expected: 'aboutVersion:', errors: 0},
        {
            api: {
                runtime: {
                    getManifest: () => {
                        throw new Error('no manifest');
                    }
                }
            }, expected: 'aboutVersion:', errors: 1
        },
    ];

    for (const {api, expected, errors} of cases) {
        const {container, about, logs} = createAbout({api});
        about.render();
        assert.equal(container.querySelector('.about-meta').textContent, expected);
        assert.equal(logs.error.length, errors);
    }
});

test('about page warns and renders nothing without its container, and finds a container added later', () => {
    const {document, about, logs} = createAbout({withContainer: false});
    about.render();
    assert.equal(logs.warn.length, 1);
    assert.match(logs.warn[0][0], /aboutList/);

    const container = addElement(document, 'div', 'aboutList');
    about.render();
    assert.equal(container.querySelectorAll('.settings-section').length, 1);

    // A container that left the document is looked up again.
    container.remove();
    const replacement = addElement(document, 'div', 'aboutList');
    about.render();
    assert.equal(replacement.querySelectorAll('.settings-section').length, 1);
});

// --- toast.js ---

const createToast = ({withBody = true} = {}) => {
    const document = createDocument({withBody});
    const frames = [];
    const timers = new Map();
    const cleared = [];
    let nextTimer = 1;
    const {context} = createBaseContext(document, {
        requestAnimationFrame: callback => frames.push(callback),
        setTimeout: (callback, delay) => {
            const id = nextTimer++;
            timers.set(id, {callback, delay});
            return id;
        },
        clearTimeout: id => {
            cleared.push(id);
            timers.delete(id);
        },
    });
    load(context, 'pages/settings/ui/toast.js');
    const runFrames = () => {
        while (frames.length) {
            frames.shift()();
        }
    };
    const container = document.documentElement.querySelector('.toast-container');
    return {document, context, toast: context.OspreyToast, frames, runFrames, timers, cleared, container};
};

test('toast creates a polite live region up front', () => {
    const {document, container} = createToast();
    assert.equal(container.parentNode, document.body);
    assert.equal(container.getAttribute('role'), 'status');
    assert.equal(container.getAttribute('aria-live'), 'polite');
    assert.equal(container.children.length, 0);
});

test('toast falls back to the document element when there is no body', () => {
    const {document, container} = createToast({withBody: false});
    assert.equal(container.parentNode, document.documentElement);
});

test('toast shows success and error messages, and hides a success after five seconds', () => {
    const {toast, container, runFrames, timers} = createToast();
    toast.show('Saved');
    toast.show('Broken', true);

    const cards = container.children;
    assert.deepEqual(cards.map(card => card.querySelector('.toast-message').textContent), ['Saved', 'Broken']);
    assert.ok(cards[0].classList.contains('toast-success'));
    assert.ok(cards[1].classList.contains('toast-error'));
    assert.ok(!cards[0].classList.contains('toast-visible'));
    assert.equal(cards[0].style.display, '');

    runFrames();
    assert.ok(cards[0].classList.contains('toast-visible'));
    assert.ok(cards[1].classList.contains('toast-visible'));

    // Only the success has a timer; the error stays.
    assert.equal(timers.size, 1);
    const [first] = timers.values();
    assert.equal(first.delay, 5000);
    first.callback();
    assert.ok(!cards[0].classList.contains('toast-visible'));
    assert.ok(cards[1].classList.contains('toast-visible'));
});

test('an error toast stays until it is dismissed, with a close button keyboards can reach', () => {
    const {toast, container, runFrames, timers} = createToast();
    toast.show('Failed to save', true);
    runFrames();
    const [card] = container.children;

    // No timer hides it; it is still showing after any amount of time.
    assert.equal(timers.size, 0);
    assert.ok(card.classList.contains('toast-visible'));
    assert.equal(card.querySelector('.toast-message').textContent, 'Failed to save');

    const close = card.querySelector('button.toast-close');
    assert.ok(close);
    assert.equal(close.getAttribute('type'), 'button');
    assert.equal(close.getAttribute('aria-label'), 'TOAST_DISMISS_LABEL');
    close.click();
    assert.ok(!card.classList.contains('toast-visible'));

    // A success toast in the same slot has no close button and keeps its five-second timer.
    toast.show('Saved');
    assert.equal(card.querySelector('button.toast-close'), null);
    assert.equal(card.querySelector('.toast-message').textContent, 'Saved');
    assert.deepEqual([...timers.values()].map(timer => timer.delay), [5000]);
});

test('a red notice of a change that worked fades after five seconds with no close button', () => {
    const {toast, container, runFrames, timers} = createToast();
    toast.show('Failed to save', true);
    toast.show('All protection providers disabled.', true, false);
    runFrames();
    const [failure, notice] = container.children;

    assert.ok(notice.classList.contains('toast-error'), 'it keeps its red color');
    assert.equal(notice.querySelector('button.toast-close'), null);
    assert.deepEqual([...timers.values()].map(timer => timer.delay), [5000]);
    // The change worked, so the earlier failure no longer applies.
    assert.ok(!failure.classList.contains('toast-visible'));

    [...timers.values()][0].callback();
    assert.ok(!notice.classList.contains('toast-visible'));
});

test('a later success clears error toasts it supersedes', () => {
    const {toast, container, runFrames} = createToast();
    toast.show('Failed to save', true);
    toast.show('Saved');
    runFrames();
    const [error, success] = container.children;
    assert.ok(!error.classList.contains('toast-visible'));
    assert.ok(success.classList.contains('toast-visible'));
});

test('toast does not reveal a card that was dismissed before its animation frame', () => {
    const {toast, container, runFrames} = createToast();
    toast.show('Quick');
    const [card] = container.children;
    card.click();
    runFrames();
    assert.ok(!card.classList.contains('toast-visible'));
});

test('clicking a toast dismisses it and clears its timer; other clicks do nothing', () => {
    const {toast, container, runFrames, cleared, timers} = createToast();
    toast.show('One');
    toast.show('Two');
    runFrames();
    const [one, two] = container.children;

    // A click on the container itself, outside any card.
    container.click();
    assert.ok(one.classList.contains('toast-visible'));

    one.click();
    assert.ok(!one.classList.contains('toast-visible'));
    assert.ok(two.classList.contains('toast-visible'));
    assert.deepEqual(cleared, [1]);

    // Clicking an already dismissed card, or letting its old timer fire, changes nothing more.
    one.click();
    assert.deepEqual(cleared, [1]);
    assert.ok(!timers.has(1));
});

test('toast reuses the oldest card when all five slots are showing', () => {
    const {toast, container, runFrames, cleared} = createToast();

    for (let i = 1; i <= 5; i++) {
        toast.show(`Message ${i}`);
    }
    runFrames();
    assert.equal(container.children.length, 5);

    toast.show('Message 6');
    assert.equal(container.children.length, 5);
    assert.deepEqual(cleared, [1]);
    assert.deepEqual(container.children.map(card => card.textContent),
        ['Message 6', 'Message 2', 'Message 3', 'Message 4', 'Message 5']);

    toast.show('Message 7');
    assert.deepEqual(cleared, [1, 2]);
    assert.equal(container.children[1].textContent, 'Message 7');
    runFrames();
    assert.ok(container.children.every(card => card.classList.contains('toast-visible')));
});

test('toast hides a card once its fade-out transition ends', () => {
    const {toast, container, runFrames} = createToast();
    toast.show('Fading');
    runFrames();
    const [card] = container.children;

    // The fade-in finishing leaves the visible card shown.
    card.dispatchEvent({type: 'transitionend'});
    assert.equal(card.style.display, '');

    card.click();
    card.dispatchEvent({type: 'transitionend'});
    assert.equal(card.style.display, 'none');

    // Transitions of other elements are ignored.
    const other = new FakeElement(card.ownerDocument, 'span');
    container.appendChild(other);
    other.dispatchEvent({type: 'transitionend'});
    assert.equal(other.style.display, undefined);
    container.dispatchEvent({type: 'transitionend', target: {}});
});

// --- exclusions-page.js ---

const messageTypes = ['GET_EXCLUSIONS', 'ADD_GLOBAL_EXCLUSION', 'REMOVE_GLOBAL_EXCLUSION',
    'REMOVE_PROVIDER_EXCLUSION', 'CLEAR_ALLOWED_WEBSITES'];

const createExclusions = ({data = {}, withContainer = true} = {}) => {
    const document = createDocument();
    const container = withContainer ? addElement(document, 'div', 'exclusionsList') : null;
    const sent = [];
    const shown = [];
    const fixture = {
        data,
        // Default: every request succeeds; tests replace this per message type.
        handler: message => (message.messageType === 'GET_EXCLUSIONS' ? {ok: true, data: fixture.data} : {ok: true}),
    };
    const definitions = {
        alpha: {displayName: 'Alpha Intel', icon: 'alpha'},
        beta: {displayName: '  '},
    };
    const {context, logs} = createBaseContext(document, {
        OspreyBrowserAPI: {
            runtimeSendMessage: async message => {
                sent.push(message);
                return fixture.handler(message);
            },
        },
        OspreyMessageBus: {Messages: Object.fromEntries(messageTypes.map(name => [name, name]))},
        OspreyProviderCatalog: {
            getDefinition: id => definitions[id] ?? null,
            resolveIconUrl: (definition, scale) => (definition?.icon ? `icons/${definition.icon}@${scale}x.png` : null),
        },
        OspreyToast: {show: (message, isError = false) => shown.push([message, isError])},
    });
    load(context, 'platform/url-service.js');
    load(context, 'pages/settings/ui/exclusions-page.js');
    const settingsChanged = [];
    document.addEventListener('osprey:settings-changed', event => settingsChanged.push(event));
    Object.assign(fixture, {
        document, container, context, logs, sent, shown, settingsChanged,
        page: context.OspreyExclusionsPage,
        sentOf: type => sent.filter(message => message.messageType === type),
    });
    return fixture;
};

const runtimeWith = (app = {}) => ({effectiveState: {app}});

test('exclusions page lists trusted sites sorted by host and groups bypasses by site', async () => {
    const fixture = createExclusions({
        data: {
            globalAllowPatterns: ['*.zeta.com', 'alpha.org', null],
            providers: {
                beta: [{lookupKey: 'https://www.Shop.example/checkout'}, {lookupKey: 'other.example'}],
                alpha: [{lookupKey: 'https://shop.example/'}],
                '': [{lookupKey: 'ftp://files.example/x'}],
                gamma: [{}],
            },
        },
    });
    await fixture.page.render(runtimeWith());
    const {container} = fixture;

    assert.deepEqual(texts(container, '.excl-row-host'), ['', 'alpha.org', 'zeta.com']);
    // Each section label is a heading a screen reader can jump to.
    assert.ok(container.querySelectorAll('.section-label').length >= 2);
    assert.ok(container.querySelectorAll('.section-label').every(label => label.tagName === 'H2'));
    // One Remove per trusted site (3) and per bypass entry (5).
    assert.equal(container.querySelectorAll('.excl-row-remove').length, 8);
    assert.equal(container.querySelectorAll('.excl-add-input').length, 1);
    assert.equal(container.querySelectorAll('.excl-locked-note').length, 0);
    assert.equal(container.querySelectorAll('.excl-footer').length, 1);

    // Bypass cards are sorted by host; a lookup key without a scheme, or one that is not http(s), is a bare host.
    assert.deepEqual(texts(container, '.excl-item-host'),
        ['', 'ftp://files.example/x', 'other.example', 'shop.example']);
    const cards = container.querySelectorAll('.excl-item');
    const shopCard = cards[3];
    assert.equal(shopCard.querySelector('.excl-count').textContent, '2');

    // Entries inside a card are sorted by provider name; a blank display name falls back to the id.
    assert.deepEqual(texts(shopCard, '.excl-entry-name'), ['Alpha Intel', 'beta']);
    assert.deepEqual(texts(shopCard, '.excl-entry-detail'), ['/checkout']);
    const [alphaEntry, betaEntry] = shopCard.querySelectorAll('.excl-entry');
    assert.equal(alphaEntry.querySelector('img').src, 'icons/alpha@2x.png');
    assert.equal(betaEntry.querySelector('img'), null);
    assert.ok(betaEntry.querySelector('.excl-dot-provider'));
    assert.equal(betaEntry.querySelector('.excl-row-remove').getAttribute('aria-label'),
        'REMOVE_EXCLUSION_LABEL: beta - shop.example');

    // A provider with an empty id shows the fallback name.
    assert.deepEqual(texts(cards[1], '.excl-entry-name'), ['PROVIDER_NAME_FALLBACK']);
    assert.deepEqual(texts(cards[0], '.excl-entry-name'), ['gamma']);
});

test('a hostname on the exclusions page wraps only after a dot, never inside a label', async () => {
    const fixture = createExclusions({
        data: {
            globalAllowPatterns: ['my-bank-portal.co.uk', 'localhost'],
            providers: {alpha: [{lookupKey: 'https://login.my-bank-portal.co.uk/'}]},
        },
    });
    await fixture.page.render(runtimeWith());
    const parts = element => element.children.map(node => node.tagName ?? node.textContent);

    const [local, bank] = fixture.container.querySelectorAll('.excl-row-host');
    assert.equal(bank.textContent, 'my-bank-portal.co.uk');
    assert.deepEqual(parts(bank), ['my-bank-portal.', 'WBR', 'co.', 'WBR', 'uk']);
    assert.deepEqual(parts(local), ['localhost']);

    const card = fixture.container.querySelector('.excl-item-host');
    assert.equal(card.textContent, 'login.my-bank-portal.co.uk');
    assert.deepEqual(parts(card), ['login.', 'WBR', 'my-bank-portal.', 'WBR', 'co.', 'WBR', 'uk']);
});

test('each exclusions section says what its entries do, with the real expiry of ignored warnings', async () => {
    const descriptions = async (app, lang = 'en') => {
        const fixture = createExclusions();
        fixture.document.documentElement.lang = lang;
        await fixture.page.render(runtimeWith(app));
        return fixture.container.querySelectorAll('.excl-section').map(section => {
            const description = section.querySelector('.excl-section-description');
            return description ? description.textContent : null;
        });
    };

    // 604800 seconds is the default (provider-state-store.js); the policy allows 60 to 2592000.
    assert.deepEqual(await descriptions({cacheExpirationSeconds: 604800}),
        ['TRUSTED_SITES_DESCRIPTION', 'bypassesDescription:7 days']);
    assert.deepEqual((await descriptions({cacheExpirationSeconds: 86400}))[1], 'bypassesDescription:1 day');
    assert.deepEqual((await descriptions({cacheExpirationSeconds: 7200}))[1], 'bypassesDescription:2 hours');
    assert.deepEqual((await descriptions({cacheExpirationSeconds: 60}))[1], 'bypassesDescription:1 minute');
    assert.deepEqual((await descriptions({cacheExpirationSeconds: 90}))[1], 'bypassesDescription:1.5 minutes');
    // The number and unit follow the page's language.
    assert.deepEqual((await descriptions({cacheExpirationSeconds: 604800}, 'de'))[1], 'bypassesDescription:7 Tage');
    // A page with no language tag uses the browser's own locale.
    const browserDays = new Intl.NumberFormat(undefined, {style: 'unit', unit: 'day', unitDisplay: 'long'}).format(7);
    assert.deepEqual((await descriptions({cacheExpirationSeconds: 604800}, ''))[1], `bypassesDescription:${browserDays}`);
    // The settings runtime always carries a normalized expiry; without one, no duration is guessed.
    assert.deepEqual(await descriptions({}), ['TRUSTED_SITES_DESCRIPTION', null]);
    // A locked list still applies, but a disabled one does not, so its sites are checked after all.
    assert.deepEqual(await descriptions({lockUserAllowlist: true, cacheExpirationSeconds: 3600}),
        ['TRUSTED_SITES_DESCRIPTION', 'bypassesDescription:1 hour']);
    assert.deepEqual(await descriptions({disableUserAllowlist: true, cacheExpirationSeconds: 3600}),
        [null, 'bypassesDescription:1 hour']);
});

test('exclusions page removes trusted sites and bypasses with the same labeled control', async () => {
    const fixture = createExclusions({
        data: {globalAllowPatterns: ['*.trusted.example'], providers: {alpha: [{lookupKey: 'https://shop.example/'}]}},
    });
    await fixture.page.render(runtimeWith());
    const {container} = fixture;
    const trustedRemove = container.querySelector('.excl-row').querySelector('button');
    const bypassRemove = container.querySelector('.excl-entry').querySelector('button');

    // Both say Remove on screen and look the same; each one's name says what it removes.
    assert.equal(bypassRemove.textContent, 'REMOVE_EXCLUSION_LABEL');
    assert.equal(bypassRemove.className, trustedRemove.className);
    assert.equal(trustedRemove.textContent, 'REMOVE_EXCLUSION_LABEL');
    assert.equal(trustedRemove.getAttribute('aria-label'), 'REMOVE_EXCLUSION_LABEL: trusted.example');
    assert.equal(bypassRemove.getAttribute('aria-label'), 'REMOVE_EXCLUSION_LABEL: Alpha Intel - shop.example');
});

test('exclusions page shows empty states for missing or malformed data', async () => {
    for (const data of [undefined, {globalAllowPatterns: 'x', providers: 'y'}, {globalAllowPatterns: [], providers: null}]) {
        const fixture = createExclusions({data});
        await fixture.page.render(runtimeWith());
        assert.deepEqual(texts(fixture.container, '.excl-empty'), ['NO_TRUSTED_SITES', 'NO_BYPASSES']);
        assert.equal(fixture.container.querySelectorAll('.excl-list').length, 0);
    }
});

test('a locked allowlist is read-only and says so', async () => {
    const fixture = createExclusions({
        data: {globalAllowPatterns: ['a.com'], providers: {alpha: [{lookupKey: 'b.com'}]}},
    });
    await fixture.page.render(runtimeWith({lockUserAllowlist: true}));
    const {container} = fixture;
    assert.deepEqual(texts(container, '.excl-locked-note'), ['EXCLUSIONS_LOCKED_NOTE']);
    assert.equal(container.querySelectorAll('.excl-add-input').length, 0);
    assert.equal(container.querySelectorAll('.excl-row-remove').length, 0);
    assert.equal(container.querySelectorAll('.reset-providers-btn').length, 0);
    assert.equal(container.querySelectorAll('.reset-all-btn').length, 0);
    assert.deepEqual(texts(container, '.excl-row-host'), ['a.com']);
});

test('a disabled allowlist hides adding but still allows removing, and wins over the lock note', async () => {
    const fixture = createExclusions({data: {globalAllowPatterns: ['a.com'], providers: {}}});
    await fixture.page.render(runtimeWith({disableUserAllowlist: true}));
    assert.deepEqual(texts(fixture.container, '.excl-locked-note'), ['EXCLUSIONS_DISABLED_NOTE']);
    assert.equal(fixture.container.querySelectorAll('.excl-add-input').length, 0);
    assert.equal(fixture.container.querySelectorAll('.excl-row-remove').length, 1);
    assert.equal(fixture.container.querySelectorAll('.excl-footer').length, 1);

    await fixture.page.render(runtimeWith({disableUserAllowlist: true, lockUserAllowlist: true}));
    assert.deepEqual(texts(fixture.container, '.excl-locked-note'), ['EXCLUSIONS_DISABLED_NOTE']);
    assert.equal(fixture.container.querySelectorAll('.excl-row-remove').length, 0);
});

test('exclusions page shows a load error when the exclusions cannot be read', async () => {
    const failures = [
        () => ({ok: false}),
        () => null,
        () => {
            throw new Error('port closed');
        },
    ];

    for (const failure of failures) {
        const fixture = createExclusions();
        fixture.handler = failure;
        await fixture.page.render(runtimeWith());
        assert.deepEqual(texts(fixture.container, '.excl-empty'), ['EXCLUSIONS_LOAD_ERROR']);
        assert.equal(fixture.container.children.length, 1);
        assert.equal(fixture.logs.error.length, 1);
    }
});

test('exclusions page warns without its container and keeps the last runtime for later renders', async () => {
    const fixture = createExclusions({withContainer: false});
    await fixture.page.render(runtimeWith({lockUserAllowlist: true}));
    assert.equal(fixture.logs.warn.length, 1);
    assert.equal(fixture.sent.length, 0);

    const container = addElement(fixture.document, 'div', 'exclusionsList');
    await fixture.page.render();
    assert.deepEqual(texts(container, '.excl-locked-note'), ['EXCLUSIONS_LOCKED_NOTE']);
});

test('adding a site reports the result, re-renders, and returns focus to the add field', async () => {
    const fixture = createExclusions({data: {globalAllowPatterns: [], providers: {}}});
    await fixture.page.render(runtimeWith());
    const responses = [{ok: true, added: true, host: 'new.example'}, {ok: true, added: false, host: 'new.example'}];
    fixture.handler = message => (message.messageType === 'GET_EXCLUSIONS'
        ? {ok: true, data: fixture.data} : responses.shift());

    const input = fixture.container.querySelector('.excl-add-input');
    input.value = '  new.example  ';
    fixture.container.querySelector('.excl-add-btn').click();
    await settle();
    assert.deepEqual(fixture.sentOf('ADD_GLOBAL_EXCLUSION').map(message => message.host), ['new.example']);
    assert.deepEqual(fixture.shown, [['toastExclusionAdded:new.example', false]]);
    assert.equal(fixture.document.activeElement, fixture.container.querySelector('.excl-add-input'));
    assert.notEqual(fixture.container.querySelector('.excl-add-input'), input);

    // Enter in the field adds too; other keys do not.
    const input2 = fixture.container.querySelector('.excl-add-input');
    input2.value = 'new.example';
    const other = input2.dispatchEvent({type: 'keydown', key: 'a'});
    assert.equal(other.defaultPrevented, false);
    const enter = input2.dispatchEvent({type: 'keydown', key: 'Enter'});
    assert.equal(enter.defaultPrevented, true);
    await settle();
    assert.deepEqual(fixture.shown[1], ['toastExclusionExists:new.example', false]);
    assert.equal(fixture.sentOf('ADD_GLOBAL_EXCLUSION').length, 2);
});

test('adding an empty value only focuses the field', async () => {
    const fixture = createExclusions();
    await fixture.page.render(runtimeWith());
    fixture.document.activeElement = null;
    fixture.container.querySelector('.excl-add-btn').click();
    await settle();
    assert.equal(fixture.sentOf('ADD_GLOBAL_EXCLUSION').length, 0);
    assert.equal(fixture.document.activeElement, fixture.container.querySelector('.excl-add-input'));
    assert.deepEqual(fixture.shown, []);
});

test('adding an empty value without a container does nothing', async () => {
    const fixture = createExclusions();
    await fixture.page.render(runtimeWith());
    const button = fixture.container.querySelector('.excl-add-btn');
    fixture.container.remove();
    button.click();
    await settle();
    assert.equal(fixture.document.activeElement, null);
    assert.equal(fixture.sentOf('ADD_GLOBAL_EXCLUSION').length, 0);
});

test('a refused add shows why, and a managed refusal also refreshes settings', async () => {
    const cases = [
        {response: {ok: false, reason: 'invalid'}, toast: ['TOAST_EXCLUSION_INVALID', true], refresh: 0},
        {response: {ok: false, reason: 'managed'}, toast: ['EXCLUSIONS_LOCKED_NOTE', true], refresh: 1},
        {response: {ok: false}, toast: ['TOAST_FAILED_TO_SAVE', true], refresh: 0},
        {response: undefined, toast: ['TOAST_FAILED_TO_SAVE', true], refresh: 0},
    ];

    for (const {response, toast, refresh} of cases) {
        const fixture = createExclusions();
        await fixture.page.render(runtimeWith());
        fixture.handler = message => (message.messageType === 'GET_EXCLUSIONS' ? {ok: true, data: {}} : response);
        fixture.container.querySelector('.excl-add-input').value = 'bad';
        fixture.container.querySelector('.excl-add-btn').click();
        await settle();
        assert.deepEqual(fixture.shown, [toast]);
        assert.equal(fixture.settingsChanged.length, refresh);
        // A refused add does not re-render the list.
        assert.equal(fixture.sentOf('GET_EXCLUSIONS').length, 1);
    }
});

test('a failing add request shows a save error and frees the page for the next action', async () => {
    const fixture = createExclusions();
    await fixture.page.render(runtimeWith());
    fixture.handler = message => {
        if (message.messageType === 'GET_EXCLUSIONS') {
            return {ok: true, data: {}};
        }
        throw new Error('disconnected');
    };
    fixture.container.querySelector('.excl-add-input').value = 'x.com';
    fixture.container.querySelector('.excl-add-btn').click();
    await settle();
    assert.deepEqual(fixture.shown, [['TOAST_FAILED_TO_SAVE', true]]);
    assert.equal(fixture.logs.error.length, 1);

    fixture.container.querySelector('.excl-add-btn').click();
    await settle();
    assert.equal(fixture.sentOf('ADD_GLOBAL_EXCLUSION').length, 2);
});

test('a second action while one is running is ignored', async () => {
    const fixture = createExclusions({data: {globalAllowPatterns: ['a.com'], providers: {}}});
    await fixture.page.render(runtimeWith());
    let release;
    fixture.handler = message => {
        if (message.messageType === 'GET_EXCLUSIONS') {
            return {ok: true, data: fixture.data};
        }
        return new Promise(resolve => {
            release = () => resolve({ok: true});
        });
    };
    const remove = fixture.container.querySelector('.excl-row-remove');
    remove.click();
    remove.click();
    fixture.container.querySelector('.reset-all-btn').click();
    await settle();
    assert.equal(fixture.sentOf('REMOVE_GLOBAL_EXCLUSION').length, 1);
    assert.equal(fixture.sentOf('CLEAR_ALLOWED_WEBSITES').length, 0);
    assert.equal(fixture.container.querySelector('.confirm-panel').hidden, true, 'clear all does not ask while busy');
    release();
    await settle();
    assert.deepEqual(fixture.shown, [['TOAST_EXCLUSION_REMOVED', false]]);
});

test('an add that lands while the allowlist became locked or disabled does not focus the hidden field', async () => {
    for (const flag of ['lockUserAllowlist', 'disableUserAllowlist']) {
        const fixture = createExclusions();
        const runtime = runtimeWith();
        await fixture.page.render(runtime);
        fixture.handler = message => (message.messageType === 'GET_EXCLUSIONS'
            ? {ok: true, data: {}} : {ok: true, added: true, host: 'x.com'});
        fixture.container.querySelector('.excl-add-input').value = 'x.com';
        runtime.effectiveState.app[flag] = true;
        fixture.document.activeElement = null;
        fixture.container.querySelector('.excl-add-btn').click();
        await settle();
        assert.equal(fixture.document.activeElement, null);
        assert.equal(fixture.container.querySelectorAll('.excl-add-input').length, 0);

        // Once the policy is lifted, the pending focus is applied on the next render.
        runtime.effectiveState.app[flag] = false;
        await fixture.page.render();
        assert.equal(fixture.document.activeElement, fixture.container.querySelector('.excl-add-input'));
    }
});

test('removing a trusted site reports success or failure and re-renders', async () => {
    for (const [response, toast] of [[{ok: true}, ['TOAST_EXCLUSION_REMOVED', false]],
        [{ok: false, reason: 'managed'}, ['EXCLUSIONS_LOCKED_NOTE', true]], [null, ['TOAST_FAILED_TO_SAVE', true]]]) {
        const fixture = createExclusions({data: {globalAllowPatterns: ['*.a.com'], providers: {}}});
        await fixture.page.render(runtimeWith());
        fixture.handler = message => (message.messageType === 'GET_EXCLUSIONS' ? {ok: true, data: fixture.data} : response);
        fixture.container.querySelector('.excl-row-remove').click();
        await settle();
        assert.deepEqual(fixture.sentOf('REMOVE_GLOBAL_EXCLUSION').map(message => message.pattern), ['*.a.com']);
        assert.deepEqual(fixture.shown, [toast]);
        assert.equal(fixture.sentOf('GET_EXCLUSIONS').length, 2);
    }
});

test('clearing all allowed websites reports success or failure and re-renders', async () => {
    for (const [response, toast] of [[{ok: true}, ['CLEAR_ALLOWED_WEBSITES_MESSAGE', false]],
        [{ok: false}, ['TOAST_FAILED_TO_SAVE', true]]]) {
        const fixture = createExclusions();
        await fixture.page.render(runtimeWith());
        fixture.handler = message => (message.messageType === 'GET_EXCLUSIONS' ? {ok: true, data: {}} : response);
        fixture.container.querySelector('.reset-all-btn').click();
        await settle();
        confirmOpenPanel(fixture.container);
        await settle();
        assert.equal(fixture.sentOf('CLEAR_ALLOWED_WEBSITES').length, 1);
        assert.deepEqual(fixture.shown, [toast]);
        // One read for the first render, one to count what the question names, one after clearing.
        assert.equal(fixture.sentOf('GET_EXCLUSIONS').length, 3);
    }
});

test('clear all asks first, counts both lists it removes, and clears only on confirm', async () => {
    const fixture = createExclusions({data: {globalAllowPatterns: ['a.com', 'b.com'], providers: bypassData().providers}});
    await fixture.page.render(runtimeWith());
    const clear = fixture.container.querySelector('.reset-all-btn');

    // A website excluded in another tab after this page rendered is cleared too, so it is counted.
    fixture.data = {globalAllowPatterns: ['a.com', 'b.com', 'c.com'], providers: bypassData().providers};
    clear.click();
    await settle();
    assert.equal(fixture.sentOf('CLEAR_ALLOWED_WEBSITES').length, 0, 'one click clears nothing');
    const panel = fixture.container.querySelector('.confirm-panel');
    assert.ok(panel, 'a confirmation opens');
    assert.equal(panel.hidden, false);
    assert.equal(panel.querySelector('.confirm-panel-text').textContent, 'CLEAR_ALL_CONFIRM');
    assert.deepEqual(texts(panel, '.confirm-panel-detail'), ['TRUSTED_SITES_LABEL: 3', 'BYPASSES_LABEL: 1']);
    assert.equal(fixture.document.activeElement, panel);
    assert.equal(clear.getAttribute('aria-expanded'), 'true');

    // Cancel and Escape close it without clearing and return focus to the button.
    panel.querySelector('.confirm-panel-cancel').click();
    assert.equal(panel.hidden, true);
    assert.equal(clear.getAttribute('aria-expanded'), 'false');
    assert.equal(fixture.document.activeElement, clear);
    clear.click();
    await settle();
    const escape = panel.dispatchEvent({type: 'keydown', key: 'Escape'});
    assert.ok(escape.defaultPrevented);
    assert.equal(panel.hidden, true);
    panel.dispatchEvent({type: 'keydown', key: 'Enter'});
    assert.equal(fixture.sentOf('CLEAR_ALLOWED_WEBSITES').length, 0);

    // The confirm button repeats the action, and clears.
    clear.click();
    await settle();
    const confirm = panel.querySelector('.confirm-panel-confirm');
    assert.equal(confirm.textContent, 'CLEAR_ALL_CONFIRM_BUTTON');
    confirm.click();
    await settle();
    assert.equal(fixture.sentOf('CLEAR_ALLOWED_WEBSITES').length, 1);
    assert.deepEqual(fixture.shown, [['CLEAR_ALLOWED_WEBSITES_MESSAGE', false]]);
});

test('clear all still asks when the lists cannot be counted, without numbers', async () => {
    for (const failure of [{ok: false}, 'reject']) {
        const fixture = createExclusions();
        await fixture.page.render(runtimeWith());
        fixture.handler = message => {
            if (message.messageType !== 'GET_EXCLUSIONS') {
                return {ok: true};
            }

            if (failure === 'reject') {
                throw new Error('lost');
            }
            return failure;
        };
        fixture.container.querySelector('.reset-all-btn').click();
        await settle();
        const panel = fixture.container.querySelector('.confirm-panel');
        assert.equal(panel.hidden, false);
        assert.equal(panel.querySelector('.confirm-panel-text').textContent, 'CLEAR_ALL_CONFIRM');
        assert.deepEqual(texts(panel, '.confirm-panel-detail'), []);
        assert.equal(panel.querySelector('.confirm-panel-details').hidden, true);
        assert.equal(fixture.logs.error.length, failure === 'reject' ? 1 : 0);
        assert.equal(fixture.sentOf('CLEAR_ALLOWED_WEBSITES').length, 0);
    }
});

const bypassData = () => ({
    globalAllowPatterns: [],
    providers: {
        alpha: [{lookupKey: 'https://site.example/a'}],
        beta: [{lookupKey: 'site.example'}],
    },
});

test('removing one bypass sends only that entry; remove-all sends every entry for the site', async () => {
    const fixture = createExclusions({data: bypassData()});
    await fixture.page.render(runtimeWith());
    const card = fixture.container.querySelector('.excl-item');

    // The card already says each entry expires, so a row carries no Temporary label, only Remove.
    const trailing = card.querySelector('.excl-entry-trailing');
    assert.equal(trailing.querySelector('.excl-temp-badge'), null);
    assert.deepEqual(trailing.children.map(child => child.className), ['reset-btn reset-providers-btn excl-row-remove']);

    card.querySelector('.excl-row-remove').click();
    await settle();
    assert.deepEqual(fixture.sentOf('REMOVE_PROVIDER_EXCLUSION').map(({providerId, lookupKey}) => [providerId, lookupKey]),
        [['alpha', 'https://site.example/a']]);
    // An ignored warning is not an exclusion, so the toast names what was removed.
    assert.deepEqual(fixture.shown, [['TOAST_IGNORED_WARNING_REMOVED', false]]);

    fixture.sent.length = 0;
    fixture.container.querySelector('.excl-item').querySelector('.excl-remove-all').click();
    await settle();
    assert.deepEqual(fixture.sentOf('REMOVE_PROVIDER_EXCLUSION').map(({providerId}) => providerId).sort(),
        ['alpha', 'beta']);
    assert.equal(fixture.sentOf('GET_EXCLUSIONS').length, 1);
    assert.deepEqual(fixture.shown[1], ['TOAST_IGNORED_WARNINGS_REMOVED', false]);
});

test('a partly failed bypass removal reports the failure and still re-renders', async () => {
    const cases = [
        // One refused by policy: the managed message wins.
        {responses: {alpha: {ok: true}, beta: {ok: false, reason: 'managed'}}, toast: ['EXCLUSIONS_LOCKED_NOTE', true]},
        // One rejected outright and one plain failure: a generic save error.
        {responses: {alpha: 'reject', beta: {ok: false}}, toast: ['TOAST_FAILED_TO_SAVE', true]},
    ];

    for (const {responses, toast} of cases) {
        const fixture = createExclusions({data: bypassData()});
        await fixture.page.render(runtimeWith());
        fixture.handler = message => {
            if (message.messageType === 'GET_EXCLUSIONS') {
                return {ok: true, data: fixture.data};
            }
            const response = responses[message.providerId];

            if (response === 'reject') {
                throw new Error('lost');
            }
            return response;
        };
        fixture.container.querySelector('.excl-item').querySelector('.excl-remove-all').click();
        await settle();
        assert.deepEqual(fixture.shown, [toast]);
        assert.equal(fixture.sentOf('GET_EXCLUSIONS').length, 2);
    }
});

test('a bypass card expands and collapses by click, Enter, or Space', async () => {
    const fixture = createExclusions({data: bypassData()});
    await fixture.page.render(runtimeWith());
    const card = fixture.container.querySelector('.excl-item');
    const header = card.querySelector('.provider-header');
    assert.equal(header.getAttribute('aria-expanded'), 'false');
    assert.equal(header.getAttribute('role'), 'button');

    header.click();
    assert.ok(card.classList.contains('expanded'));
    assert.equal(header.getAttribute('aria-expanded'), 'true');

    const enter = header.dispatchEvent({type: 'keydown', key: 'Enter'});
    assert.ok(enter.defaultPrevented);
    assert.equal(header.getAttribute('aria-expanded'), 'false');

    header.dispatchEvent({type: 'keydown', key: ' '});
    assert.equal(header.getAttribute('aria-expanded'), 'true');

    const tab = header.dispatchEvent({type: 'keydown', key: 'Tab'});
    assert.equal(tab.defaultPrevented, false);
    assert.equal(header.getAttribute('aria-expanded'), 'true');
});

// --- import-export-page.js ---

const createImportExport = ({state, importState} = {}) => {
    const document = createDocument();
    const shown = [];
    const downloads = [];
    const revoked = [];
    const timers = [];
    const imported = [];
    let getStateCalls = 0;
    const store = {
        getState: state ?? (async () => {
            getStateCalls++;
            return {
                version: 3,
                app: {theme: 'dark', lockProviderSettings: true, disableSettingsReset: false, lockUserAllowlist: true},
                providers: {alpha: {enabled: true, apiKey: 'secret'}},
            };
        }),
        importState: importState ?? (async payload => {
            imported.push(payload);
        }),
    };
    const {context, logs} = createBaseContext(document, {
        Blob, Date, JSON,
        URL: {
            createObjectURL: blob => {
                downloads.push({blob});
                return `blob:${downloads.length}`;
            },
            revokeObjectURL: url => revoked.push(url),
        },
        setTimeout: (callback, delay) => timers.push({callback, delay}),
        OspreyProviderStateStore: store,
        OspreyToast: {show: (message, isError = false) => shown.push([message, isError])},
    });
    load(context, 'pages/settings/ui/import-export-page.js');
    const settingsChanged = [];
    document.addEventListener('osprey:settings-changed', event => settingsChanged.push(event));
    const fixture = {
        document, context, logs, shown, downloads, revoked, timers, imported, settingsChanged,
        page: context.OspreyImportExportPage, getStateCalls: () => getStateCalls,
    };
    fixture.build = runtime => {
        const controls = fixture.page.buildControls(runtime);
        document.body.appendChild(controls);
        fixture.exportButton = controls.querySelector('#exportSettingsBtn');
        fixture.importButton = controls.querySelector('#importSettingsBtn');
        fixture.fileInput = controls.querySelector('#importSettingsInput');
        return controls;
    };
    fixture.chooseFile = file => {
        fixture.fileInput.files = file === undefined ? undefined : [file];
        fixture.fileInput.value = 'C:\\fakepath\\settings.json';
        fixture.fileInput.dispatchEvent({type: 'change'});
    };
    return fixture;
};

const jsonFile = (value, size) => {
    const text = typeof value === 'string' ? value : JSON.stringify(value);
    return {size: size ?? text.length, text: async () => text};
};

test('import and export controls are built with an accept filter and a hidden file input', () => {
    const fixture = createImportExport();
    fixture.build();
    assert.equal(fixture.exportButton.textContent, 'EXPORT_SETTINGS');
    assert.equal(fixture.importButton.textContent, 'IMPORT_SETTINGS');
    assert.equal(fixture.importButton.disabled, false);
    assert.equal(fixture.fileInput.type, 'file');
    assert.equal(fixture.fileInput.hidden, true);
    assert.equal(fixture.fileInput.accept, 'application/json,.json');

    fixture.importButton.click();
    assert.equal(fixture.fileInput.clicks, 1);
});

test('import is disabled when provider settings are locked or resets are disabled', () => {
    for (const app of [{lockProviderSettings: true}, {disableSettingsReset: true}]) {
        const fixture = createImportExport();
        fixture.build({effectiveState: {app}});
        assert.equal(fixture.importButton.disabled, true);
    }
    const fixture = createImportExport();
    fixture.build({});
    assert.equal(fixture.importButton.disabled, false);
});

test('export downloads a dated settings file and revokes its URL afterward', async () => {
    const fixture = createImportExport();
    fixture.build();
    await fixture.exportButton.listeners.get('click')[0]();

    assert.equal(fixture.downloads.length, 1);
    const anchor = fixture.document.body.querySelectorAll('a');
    assert.equal(anchor.length, 0, 'the temporary link is removed after the click');
    const exported = JSON.parse(await fixture.downloads[0].blob.text());
    assert.equal(fixture.downloads[0].blob.type, 'application/json');
    assert.equal(exported.type, 'osprey-settings');
    assert.equal(exported.version, 3);
    assert.equal(exported.state.version, 3);
    assert.deepEqual(exported.state.app, {theme: 'dark'});
    assert.deepEqual(exported.state.providers, {alpha: {enabled: true}});
    assert.ok(!Number.isNaN(Date.parse(exported.exportedAt)));
    assert.deepEqual(fixture.shown, [['TOAST_SETTINGS_EXPORTED', false]]);

    assert.equal(fixture.timers.length, 1);
    assert.equal(fixture.timers[0].delay, 1000);
    assert.deepEqual(fixture.revoked, []);
    fixture.timers[0].callback();
    assert.deepEqual(fixture.revoked, ['blob:1']);
});

test('export names the file after the local date', async () => {
    const fixture = createImportExport();
    let downloadName = null;
    const createElement = fixture.document.createElement;
    fixture.document.createElement = tag => {
        const element = createElement(tag);

        if (tag === 'a') {
            element.click = () => {
                downloadName = element.download;
                assert.equal(element.rel, 'noopener');
                assert.equal(element.style.display, 'none');
                assert.ok(element.isConnected);
            };
        }
        return element;
    };
    fixture.build();
    const before = new Date();
    await fixture.exportButton.listeners.get('click')[0]();
    const pad = value => String(value).padStart(2, '0');
    assert.equal(downloadName,
        `osprey-settings-${before.getFullYear()}-${pad(before.getMonth() + 1)}-${pad(before.getDate())}.json`);
});

test('a failed export shows a save error, and a second click during an export is ignored', async () => {
    let release;
    const fixture = createImportExport({
        state: () => new Promise((_, reject) => {
            release = () => reject(new Error('storage'));
        }),
    });
    fixture.build();
    const click = fixture.exportButton.listeners.get('click')[0];
    const first = click();
    await click();
    // An import attempted during the export is ignored too.
    fixture.chooseFile(jsonFile({app: {}, providers: {}}));
    await settle();
    release();
    await first;
    assert.deepEqual(fixture.shown, [['TOAST_FAILED_TO_SAVE', true]]);
    assert.equal(fixture.downloads.length, 0);
    assert.deepEqual(fixture.imported, []);
    assert.equal(fixture.logs.error.length, 1);
});

test('importing an envelope or a bare state applies it and announces the change', async () => {
    const envelopeState = {version: 3, app: {theme: 'light'}, providers: {}};
    const bare = {app: {theme: 'dark'}, providers: {alpha: {enabled: false}}};

    for (const [content, expected] of [[{type: 'osprey-settings', state: envelopeState}, envelopeState], [bare, bare]]) {
        const fixture = createImportExport();
        fixture.build();
        fixture.chooseFile(jsonFile(content));
        assert.equal(fixture.fileInput.value, '', 'the input is cleared so the same file can be chosen again');
        await settle();
        confirmOpenPanel(fixture.document.body);
        await settle();
        assert.deepEqual(JSON.parse(JSON.stringify(fixture.imported)), [expected]);
        assert.deepEqual(fixture.shown, [['TOAST_SETTINGS_IMPORTED', false]]);
        assert.equal(fixture.settingsChanged.length, 1);
    }
});

test('import asks first, naming the chosen file, and applies it only on confirm', async () => {
    const fixture = createImportExport();
    fixture.build();
    fixture.chooseFile({...jsonFile({app: {theme: 'light'}, providers: {}}), name: 'osprey-settings-2026-12-01.json'});
    await settle();
    assert.deepEqual(fixture.imported, [], 'choosing a file changes nothing yet');
    const panel = fixture.document.body.querySelector('.confirm-panel');
    assert.ok(panel, 'a confirmation opens');
    assert.equal(panel.hidden, false);
    assert.equal(panel.querySelector('.confirm-panel-text').textContent, 'importConfirm:osprey-settings-2026-12-01.json');
    assert.equal(panel.querySelector('.confirm-panel-confirm').textContent, 'IMPORT_CONFIRM_BUTTON');

    panel.querySelector('.confirm-panel-confirm').click();
    await settle();
    assert.equal(fixture.imported.length, 1);
    assert.deepEqual(fixture.shown, [['TOAST_SETTINGS_IMPORTED', false]]);
});

test('an import file that cannot be read shows a save error and asks nothing', async () => {
    const fixture = createImportExport();
    fixture.build();
    fixture.chooseFile({size: 10, text: async () => {
        throw new Error('gone');
    }});
    await settle();
    assert.deepEqual(fixture.imported, []);
    assert.deepEqual(fixture.shown, [['TOAST_FAILED_TO_SAVE', true]]);
    assert.equal(fixture.logs.error[0][0], 'ImportExportPage failed to read the import file');
    assert.ok(fixture.document.body.querySelectorAll('.confirm-panel').every(panel => panel.hidden));
});

test('an import confirmed while an export runs is refused', async () => {
    let release;
    const fixture = createImportExport({
        state: () => new Promise(resolve => {
            release = () => resolve({version: 3, app: {}, providers: {}});
        }),
    });
    fixture.build();
    fixture.chooseFile(jsonFile({app: {}, providers: {}}));
    await settle();
    const exporting = fixture.exportButton.listeners.get('click')[0]();
    confirmOpenPanel(fixture.document.body);
    await settle();
    assert.deepEqual(fixture.imported, []);
    assert.deepEqual(fixture.shown, [['TOAST_FAILED_TO_SAVE', true]]);
    release();
    await exporting;
});

test('a reset all confirmed after a lock arrived does nothing', async () => {
    const fixture = createAbout({withBackup: true});
    const runtime = {effectiveState: {app: {}}};
    fixture.about.render(runtime);
    fixture.container.querySelector('#resetAllBtn').click();
    runtime.effectiveState.app.disableSettingsReset = true;
    confirmOpenPanel(fixture.container);
    await settle();
    assert.deepEqual(fixture.storeCalls, []);
    assert.deepEqual(fixture.shown, []);
});

test('an import confirmed after a lock arrived is refused', async () => {
    const fixture = createImportExport();
    const runtime = {effectiveState: {app: {}}};
    fixture.build(runtime);
    fixture.chooseFile(jsonFile({app: {}, providers: {}}));
    await settle();
    runtime.effectiveState.app.lockProviderSettings = true;
    confirmOpenPanel(fixture.document.body);
    await settle();
    assert.deepEqual(fixture.imported, []);
    assert.deepEqual(fixture.shown, [['TOAST_FAILED_TO_SAVE', true]]);
    assert.equal(fixture.settingsChanged.length, 0);
});

test('invalid, oversized, or unrecognized import files are rejected without importing', async () => {
    const files = [
        jsonFile('{not json'),
        jsonFile('null'),
        jsonFile('7'),
        jsonFile({state: 'nope', app: {}}),
        jsonFile({app: {}}),
        jsonFile({app: 'x', providers: {}}),
        jsonFile({app: {}, providers: 'x'}),
        jsonFile({type: 'osprey-settings', state: {}}),
        jsonFile({type: 'osprey-settings', state: {app: {}, providers: []}}),
        jsonFile({type: 'osprey-settings', state: {app: [], providers: {}}}),
        jsonFile({type: 'other-settings', state: {app: {}, providers: {}}}),
        jsonFile({type: 'other-settings', app: {}, providers: {}}),
        jsonFile({app: [], providers: {}}),
        jsonFile({app: {}, providers: {}}, 1024 * 1024 + 1),
    ];

    for (const file of files) {
        const fixture = createImportExport();
        fixture.build();
        fixture.chooseFile(file);
        await settle();
        assert.deepEqual(fixture.imported, []);
        assert.deepEqual(fixture.shown, [['TOAST_IMPORT_INVALID', true]]);
        assert.equal(fixture.settingsChanged.length, 0);
        // A rejected file asks nothing.
        assert.ok(fixture.document.body.querySelectorAll('.confirm-panel').every(panel => panel.hidden));
    }

    // Exactly the size limit is still read.
    const fixture = createImportExport();
    fixture.build();
    fixture.chooseFile(jsonFile({app: {}, providers: {}}, 1024 * 1024));
    await settle();
    confirmOpenPanel(fixture.document.body);
    await settle();
    assert.equal(fixture.imported.length, 1);
});

test('import does nothing without a file and refuses under a lock', async () => {
    const fixture = createImportExport();
    fixture.build();
    fixture.chooseFile(undefined);
    fixture.fileInput.files = [];
    fixture.fileInput.dispatchEvent({type: 'change'});
    await settle();
    assert.deepEqual(fixture.shown, []);

    const locked = createImportExport();
    locked.build({effectiveState: {app: {lockProviderSettings: true}}});
    locked.chooseFile(jsonFile({app: {}, providers: {}}));
    await settle();
    assert.deepEqual(locked.imported, []);
    assert.deepEqual(locked.shown, [['TOAST_FAILED_TO_SAVE', true]]);
});

test('a failed import shows a save error and allows a retry', async () => {
    let attempts = 0;
    const fixture = createImportExport({
        importState: async () => {
            attempts++;
            throw new Error('locked');
        },
    });
    fixture.build();
    fixture.chooseFile(jsonFile({app: {}, providers: {}}));
    await settle();
    confirmOpenPanel(fixture.document.body);
    await settle();
    assert.deepEqual(fixture.shown, [['TOAST_FAILED_TO_SAVE', true]]);
    assert.equal(fixture.settingsChanged.length, 0);
    assert.equal(fixture.logs.error.length, 1);

    fixture.chooseFile(jsonFile({app: {}, providers: {}}));
    await settle();
    confirmOpenPanel(fixture.document.body);
    await settle();
    assert.equal(attempts, 2);
});

// --- settings-controller.js ---

const createController = ({
    withNav = true, withFooter = true, api, createRuntime, preset, withExclusions = true, withAbout = true, browser = {},
    hash = '',
} = {}) => {
    const document = createDocument();
    const nav = withNav ? addElement(document, 'nav', 'settingsNav') : null;
    const pages = {};

    for (const page of ['providers', 'exclusions', 'about']) {
        pages[page] = addElement(document, 'section', null, 'settings-page');
        pages[page].dataset.page = page;
    }

    const windowListeners = [];

    if (withFooter) {
        addElement(document, 'span', 'version');
        // Models layout: a hidden heading has no width, and its text needs textWidth pixels.
        const heading = addElement(document, 'h1', null, 'banner-heading');
        heading.availableWidth = 400;
        heading.textWidth = 200;
        Object.defineProperty(heading, 'clientWidth', {
            get: () => heading.hidden ? 0 : Math.min(heading.availableWidth, heading.textWidth),
        });
        Object.defineProperty(heading, 'scrollWidth', {get: () => heading.hidden ? 0 : heading.textWidth});
        addElement(document, 'span', null, 'bannerText');
        addElement(document, 'button', 'welcomeButton');
        addElement(document, 'button', 'themeToggle');
    }

    const calls = {providers: [], exclusions: [], about: 0, aboutRuntimes: []};
    const runtimes = [];
    const fixture = {document, nav, pages, calls, runtimes};
    fixture.createRuntime = createRuntime ?? (async () => {
        const runtime = fixture.nextRuntime ?? {effectiveState: {app: {}}};
        runtimes.push(runtime);
        return runtime;
    });
    // The address bar: replaceState swaps the URL without a history entry, the way the page keeps its tab.
    const location = {pathname: '/pages/settings/settings-page.html', search: '', hash};
    const replacedUrls = [];
    fixture.location = location;
    fixture.replacedUrls = replacedUrls;
    const extra = {
        location,
        history: {
            state: null,
            replaceState: (state, unused, url) => {
                replacedUrls.push(url);
                location.hash = url.startsWith('#') ? url : '';
            },
        },
        addEventListener: (type, listener) => windowListeners.push({type, listener}),
        removeEventListener: (type, listener) => {
            const index = windowListeners.findIndex(entry => entry.type === type && entry.listener === listener);

            if (index !== -1) {
                windowListeners.splice(index, 1);
            }
        },
        OspreyBrowserAPI: {api: api === undefined ? {runtime: {getManifest: () => ({version: '1.2.3'})}} : api, ...browser},
        OspreyProviderList: {render: (state, runtime) => calls.providers.push([state, runtime])},
        OspreyProviderRuntimeFactory: {createRuntime: options => fixture.createRuntime(options)},
    };

    if (withExclusions) {
        extra.OspreyExclusionsPage = {
            render: async runtime => {
                calls.exclusions.push(runtime);
            },
        };
    }

    if (withAbout) {
        extra.OspreyAboutPage = {
            render: runtime => {
                calls.about++;
                calls.aboutRuntimes.push(runtime);
            },
        };
    }

    if (preset) {
        extra.SettingsSingleton = preset;
    }
    const {context, logs} = createBaseContext(document, extra);
    load(context, 'pages/settings/ui/settings-controller.js');
    Object.assign(fixture, {context, logs, windowListeners, controller: context.SettingsSingleton});
    fixture.navButton = page => nav.querySelectorAll('.nav-item').find(button => button.dataset.page === page);
    fixture.visiblePages = () => Object.keys(pages).filter(page => !pages[page].hidden);
    return fixture;
};

test('the settings controller keeps an existing singleton', () => {
    const preset = {initialize() {
    }, dispose() {
    }};
    const fixture = createController({preset});
    assert.equal(fixture.controller, preset);
});

test('initializing builds the navigation, shows the providers page, and fills the footer', async () => {
    const fixture = createController();
    fixture.controller.initialize();
    const buttons = fixture.nav.querySelectorAll('.nav-item');
    assert.deepEqual(buttons.map(button => [button.dataset.page, button.textContent]),
        [['providers', 'NAV_PROVIDERS'], ['exclusions', 'NAV_EXCLUSIONS'], ['about', 'NAV_ABOUT']]);
    // The open tab is the current page of the settings navigation, not a pressed toggle; "false" is not exposed.
    assert.deepEqual(buttons.map(button => button.getAttribute('aria-current')), ['page', 'false', 'false']);
    assert.deepEqual(buttons.map(button => button.getAttribute('aria-pressed')), [null, null, null]);
    assert.ok(buttons[0].classList.contains('active'));
    assert.deepEqual(fixture.visiblePages(), ['providers']);

    await settle();
    assert.equal(fixture.calls.providers.length, 1);
    assert.equal(fixture.calls.providers[0][0], fixture.runtimes[0].effectiveState);
    assert.equal(fixture.calls.providers[0][1], fixture.runtimes[0]);
    assert.equal(fixture.document.title, 'SETTINGS_TITLE');
    assert.equal(fixture.document.getElementById('version').textContent, '1.2.3');
    assert.equal(fixture.document.querySelector('.bannerText').textContent, 'TITLE');
    const toggle = fixture.document.getElementById('themeToggle');
    assert.equal(toggle.getAttribute('aria-label'), 'THEME_TOGGLE_LABEL');
    assert.equal(toggle.getAttribute('title'), 'THEME_TOGGLE_LABEL');

    // Initializing twice changes nothing.
    fixture.controller.initialize();
    await settle();
    assert.equal(fixture.nav.querySelectorAll('.nav-item').length, 3);
    assert.equal(fixture.runtimes.length, 1);
});

test('the header title is hidden while it does not fit on one line, and comes back when it does', async () => {
    const fixture = createController();
    const heading = fixture.document.querySelector('.banner-heading');
    const resize = () => fixture.windowListeners.filter(entry => entry.type === 'resize')
        .forEach(entry => entry.listener());

    // A narrow phone: the title needs more room than the header leaves between the logo and buttons.
    heading.availableWidth = 120;
    fixture.controller.initialize();
    await settle();
    assert.equal(heading.hidden, true);

    // The window widens enough for the title.
    heading.availableWidth = 400;
    resize();
    assert.equal(heading.hidden, false);

    // And narrows again.
    heading.availableWidth = 150;
    resize();
    assert.equal(heading.hidden, true);

    // Initializing again after a dispose does not add a second resize listener.
    fixture.controller.dispose();
    fixture.controller.initialize();
    await settle();
    assert.equal(fixture.windowListeners.filter(entry => entry.type === 'resize').length, 1);
});

test('the help button reopens the welcome page in a new tab', async () => {
    const opened = [];
    const fixture = createController({
        browser: {
            safeRuntimeURL: path => `chrome-extension://osprey/${path}`,
            tabsCreate: async properties => {
                opened.push({...properties});
            },
        },
    });
    fixture.controller.initialize();
    await settle();

    const help = fixture.document.getElementById('welcomeButton');
    assert.equal(help.getAttribute('aria-label'), 'WELCOME_BUTTON_LABEL');
    assert.equal(help.getAttribute('title'), 'WELCOME_BUTTON_LABEL');

    help.click();
    await settle();
    assert.deepEqual(opened, [{url: 'chrome-extension://osprey/pages/welcome/welcome-page.html', active: true}]);

    // Initializing again after a dispose does not make one click open two tabs.
    fixture.controller.dispose();
    fixture.controller.initialize();
    await settle();
    help.click();
    await settle();
    assert.equal(opened.length, 2);
});

test('the help button falls back to window.open when the tab cannot be created', async () => {
    const fixture = createController({
        browser: {
            safeRuntimeURL: path => `chrome-extension://osprey/${path}`,
            tabsCreate: async () => {
                throw new Error('tabs unavailable');
            },
        },
    });
    const windows = [];
    fixture.context.open = (...args) => windows.push(args);
    fixture.controller.initialize();
    await settle();

    fixture.document.getElementById('welcomeButton').click();
    await settle();
    assert.deepEqual(windows, [['chrome-extension://osprey/pages/welcome/welcome-page.html', '_blank', 'noopener']]);
    assert.equal(fixture.logs.error.length, 1);
});

test('the footer copes with missing elements and a missing or empty manifest version', async () => {
    for (const api of [null, {runtime: {getManifest: () => ({})}}]) {
        const fixture = createController({api, withFooter: false});
        fixture.controller.initialize();
        await settle();
        assert.equal(fixture.document.title, 'SETTINGS_TITLE');
        assert.equal(fixture.logs.error.length, 0);
    }

    const fixture = createController({api: {runtime: {getManifest: () => ({})}}});
    fixture.controller.initialize();
    await settle();
    assert.equal(fixture.document.getElementById('version').textContent, '');
});

test('a footer failure during initialization is logged', async () => {
    const fixture = createController({
        api: {
            runtime: {
                getManifest: () => {
                    throw new Error('manifest');
                }
            }
        },
    });
    fixture.controller.initialize();
    await settle();
    assert.equal(fixture.logs.error.length, 1);
    assert.match(fixture.logs.error[0][0], /initialization failed/);
    // The page itself still rendered before the footer failed.
    assert.equal(fixture.calls.providers.length, 1);
});

test('navigation switches pages and renders each with the current runtime', async () => {
    const fixture = createController();
    fixture.controller.initialize();
    await settle();

    fixture.navButton('exclusions').click();
    await settle();
    assert.deepEqual(fixture.visiblePages(), ['exclusions']);
    assert.deepEqual(fixture.calls.exclusions, [fixture.runtimes[0]]);
    assert.equal(fixture.navButton('exclusions').getAttribute('aria-current'), 'page');
    assert.equal(fixture.navButton('providers').getAttribute('aria-current'), 'false');

    fixture.navButton('about').click();
    assert.deepEqual(fixture.visiblePages(), ['about']);
    assert.equal(fixture.calls.about, 1);
    // About gets the runtime, which decides its Backup and reset section.
    assert.deepEqual(fixture.calls.aboutRuntimes, [fixture.runtimes[0]]);

    fixture.navButton('providers').click();
    assert.deepEqual(fixture.visiblePages(), ['providers']);
    assert.equal(fixture.calls.providers.length, 2);

    // A settings change re-renders the active page with the new runtime.
    fixture.navButton('exclusions').click();
    fixture.document.dispatchEvent(new FakeCustomEvent('osprey:settings-changed'));
    await settle();
    assert.equal(fixture.calls.exclusions.at(-1), fixture.runtimes[1]);
});

test('the open tab is kept in the address, so a reload or a link comes back to it', async () => {
    // A reload of settings-page.html#exclusions opens Exclusions, not Protection.
    const fixture = createController({hash: '#exclusions'});
    fixture.controller.initialize();
    await settle();
    assert.deepEqual(fixture.visiblePages(), ['exclusions']);
    assert.equal(fixture.navButton('exclusions').getAttribute('aria-current'), 'page');
    assert.deepEqual(fixture.calls.exclusions, [fixture.runtimes[0]]);
    assert.equal(fixture.calls.providers.length, 0);
    assert.deepEqual(fixture.replacedUrls, []);

    // Switching tabs updates the address without adding history entries; Protection is the plain URL.
    fixture.navButton('about').click();
    assert.equal(fixture.location.hash, '#about');
    fixture.navButton('providers').click();
    assert.equal(fixture.location.hash, '');
    assert.deepEqual(fixture.replacedUrls, ['#about', '/pages/settings/settings-page.html']);

    // Editing the address (or following a link) to another tab opens it.
    fixture.location.hash = '#exclusions';
    fixture.windowListeners.filter(entry => entry.type === 'hashchange').forEach(entry => entry.listener());
    assert.deepEqual(fixture.visiblePages(), ['exclusions']);

    // After dispose, address changes no longer drive the page.
    fixture.controller.dispose();
    assert.equal(fixture.windowListeners.filter(entry => entry.type === 'hashchange').length, 0);
});

test('an unknown tab in the address opens Protection, and a refused tab puts the address back', async () => {
    const unknown = createController({hash: '#nowhere'});
    unknown.controller.initialize();
    await settle();
    assert.deepEqual(unknown.visiblePages(), ['providers']);
    assert.equal(unknown.location.hash, '');

    // Policy hides Protection: a link to it lands on Exclusions, and the address says so.
    const hidden = createController({hash: '#providers'});
    hidden.nextRuntime = {effectiveState: {app: {hideProviderControls: true}}};
    hidden.controller.initialize();
    await settle();
    assert.deepEqual(hidden.visiblePages(), ['exclusions']);
    assert.equal(hidden.location.hash, '#exclusions');

    hidden.location.hash = '#providers';
    hidden.windowListeners.filter(entry => entry.type === 'hashchange').forEach(entry => entry.listener());
    assert.deepEqual(hidden.visiblePages(), ['exclusions']);
    assert.equal(hidden.location.hash, '#exclusions');
});

test('pages that need a runtime wait for it, while About renders at once', async () => {
    let resolveRuntime;
    const fixture = createController({
        createRuntime: () => new Promise(resolve => {
            resolveRuntime = resolve;
        }),
    });
    fixture.controller.initialize();
    fixture.navButton('exclusions').click();
    assert.deepEqual(fixture.calls.exclusions, []);
    fixture.navButton('providers').click();
    assert.deepEqual(fixture.calls.providers, []);
    fixture.navButton('about').click();
    assert.equal(fixture.calls.about, 1);

    const runtime = {effectiveState: {app: {}}};
    fixture.navButton('exclusions').click();
    resolveRuntime(runtime);
    await settle();
    assert.deepEqual(fixture.calls.exclusions, [runtime]);

    // About rendered first without a runtime (no Backup and reset yet), then with it once known.
    fixture.navButton('about').click();
    assert.deepEqual(fixture.calls.aboutRuntimes, [null, runtime]);
});

test('a settings change while About is open renders it again with the new runtime', async () => {
    const fixture = createController();
    fixture.controller.initialize();
    await settle();
    fixture.navButton('about').click();

    // An import or Reset All on About dispatches a settings change.
    fixture.document.dispatchEvent(new FakeCustomEvent('osprey:settings-changed'));
    await settle();
    assert.deepEqual(fixture.calls.aboutRuntimes, [fixture.runtimes[0], fixture.runtimes[1]]);
});

test('missing exclusions and about pages are skipped without errors', async () => {
    const fixture = createController({withExclusions: false, withAbout: false});
    fixture.controller.initialize();
    await settle();
    assert.doesNotThrow(() => fixture.navButton('exclusions').click());
    assert.doesNotThrow(() => fixture.navButton('about').click());
    assert.deepEqual(fixture.visiblePages(), ['about']);
});

test('hiding provider controls moves to Exclusions and blocks the Providers page until lifted', async () => {
    const fixture = createController();
    fixture.nextRuntime = {effectiveState: {app: {hideProviderControls: true}}};
    fixture.controller.initialize();
    await settle();
    assert.equal(fixture.navButton('providers').hidden, true);
    assert.deepEqual(fixture.visiblePages(), ['exclusions']);
    assert.equal(fixture.navButton('exclusions').getAttribute('aria-current'), 'page');
    assert.deepEqual(fixture.calls.providers, []);
    assert.equal(fixture.calls.exclusions.length, 1);

    fixture.navButton('providers').click();
    assert.deepEqual(fixture.visiblePages(), ['exclusions']);
    assert.deepEqual(fixture.calls.providers, []);

    // Still hidden on About: the active page stays put.
    fixture.navButton('about').click();
    fixture.document.dispatchEvent(new FakeCustomEvent('osprey:settings-changed'));
    await settle();
    assert.deepEqual(fixture.visiblePages(), ['about']);

    // Policy lifted: the button returns and Providers can be opened.
    fixture.nextRuntime = {effectiveState: {app: {}}};
    fixture.document.dispatchEvent(new FakeCustomEvent('osprey:settings-changed'));
    await settle();
    assert.equal(fixture.navButton('providers').hidden, false);
    fixture.navButton('providers').click();
    assert.deepEqual(fixture.visiblePages(), ['providers']);
    assert.equal(fixture.calls.providers.length, 1);
});

test('without a navigation element the controller still applies the provider-controls policy', async () => {
    const fixture = createController({withNav: false});
    fixture.nextRuntime = {effectiveState: {app: {hideProviderControls: true}}};
    fixture.controller.initialize();
    await settle();
    assert.deepEqual(fixture.visiblePages(), ['exclusions']);
    assert.equal(fixture.calls.exclusions.length, 1);
    assert.deepEqual(fixture.calls.providers, []);
});

test('a stale refresh result is discarded in favor of the newer one', async () => {
    const pending = [];
    const fixture = createController({
        createRuntime: () => new Promise(resolve => pending.push(resolve)),
    });
    fixture.controller.initialize();
    fixture.document.dispatchEvent(new FakeCustomEvent('osprey:settings-changed'));
    const older = {effectiveState: {app: {}}, name: 'older'};
    const newer = {effectiveState: {app: {}}, name: 'newer'};
    pending[1](newer);
    await settle();
    pending[0](older);
    await settle();
    assert.equal(fixture.calls.providers.length, 1);
    assert.equal(fixture.calls.providers[0][1], newer);
});

test('a settings change renders the saved state even before storage invalidates the runtime cache', async () => {
    // Models the runtime factory's cache: storage.onChanged has not invalidated it yet when the
    // page's write resolves and announces the change.
    let stored = {app: {}, saved: 'before'};
    let cached = null;
    const fixture = createController({
        createRuntime: async ({fresh = false} = {}) => {
            if (fresh || cached === null) {
                cached = {effectiveState: stored};
            }
            return cached;
        },
    });
    fixture.controller.initialize();
    await settle();
    assert.equal(fixture.calls.providers.at(-1)[0].saved, 'before');

    stored = {app: {}, saved: 'after'};
    fixture.document.dispatchEvent(new FakeCustomEvent('osprey:settings-changed'));
    await settle();
    assert.equal(fixture.calls.providers.at(-1)[0].saved, 'after');
});

test('a failed refresh is logged and leaves the page as it was', async () => {
    const fixture = createController({
        createRuntime: async () => {
            throw new Error('storage');
        },
    });
    fixture.controller.initialize();
    await settle();
    assert.equal(fixture.logs.error.length, 1);
    assert.match(fixture.logs.error[0][0], /failed to refresh state/);
    assert.deepEqual(fixture.calls.providers, []);
    // The footer still fills in after a failed refresh.
    assert.equal(fixture.document.getElementById('version').textContent, '1.2.3');
});

test('dispose stops listening for settings changes and can be followed by initialize', async () => {
    const fixture = createController();
    fixture.controller.dispose();
    assert.equal(fixture.document.listenersFor('osprey:settings-changed').length, 0);

    fixture.controller.initialize();
    await settle();
    assert.equal(fixture.document.listenersFor('osprey:settings-changed').length, 1);
    fixture.controller.dispose();
    fixture.controller.dispose();
    assert.equal(fixture.document.listenersFor('osprey:settings-changed').length, 0);
    fixture.document.dispatchEvent(new FakeCustomEvent('osprey:settings-changed'));
    await settle();
    assert.equal(fixture.runtimes.length, 1);

    // Initializing again listens again without rebuilding the navigation.
    fixture.controller.initialize();
    await settle();
    assert.equal(fixture.nav.querySelectorAll('.nav-item').length, 3);
    assert.equal(fixture.document.listenersFor('osprey:settings-changed').length, 1);
    assert.equal(fixture.runtimes.length, 2);
});
