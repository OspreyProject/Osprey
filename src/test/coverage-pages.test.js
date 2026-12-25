/*
 * Copyright (C) 2024-2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
'use strict';

// Behavior tests for the extension pages (warning, popup, welcome) and the shared theme controller.

const assert = require('node:assert/strict');
const {readFileSync, readdirSync} = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const main = path.join(__dirname, '..', 'main');
const load = (context, file) => vm.runInContext(
    readFileSync(path.join(main, file), 'utf8'), context, {filename: file},
);

// Objects built inside a vm context have that context's prototypes, so compare them as plain JSON.
const plain = value => JSON.parse(JSON.stringify(value));

const settle = async () => {
    for (let i = 0; i < 10; i++) {
        await new Promise(resolve => setImmediate(resolve));
    }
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

const makeElement = (tagName = 'div') => {
    const attributes = new Map();
    const listeners = new Map();
    const classes = new Set();
    let text = '';

    return {
        tagName,
        children: [],
        title: '',
        hidden: false,
        disabled: false,
        alt: '',
        src: '',
        className: '',
        onclick: null,
        get textContent() {
            return text;
        },
        set textContent(value) {
            text = String(value);
            this.children = [];
        },
        classList: {
            contains: name => classes.has(name),
            add: name => {
                classes.add(name);
            },
            remove: name => {
                classes.delete(name);
            },
            toggle: (name, force) => {
                if (force) {
                    classes.add(name);
                } else {
                    classes.delete(name);
                }
            },
        },
        setAttribute: (name, value) => {
            attributes.set(name, String(value));
        },
        getAttribute: name => attributes.has(name) ? attributes.get(name) : null,
        hasAttribute: name => attributes.has(name),
        removeAttribute: name => {
            attributes.delete(name);
        },
        addEventListener: (name, fn) => {
            if (!listeners.has(name)) {
                listeners.set(name, []);
            }
            listeners.get(name).push(fn);
        },
        appendChild(child) {
            this.children.push(child);
            return child;
        },
        // Like the DOM: the element's text becomes the joined text of its new nodes.
        replaceChildren(...nodes) {
            text = nodes.map(node => node.textContent).join('');
            this.children = nodes;
        },
        fire: (name, event) => Promise.all((listeners.get(name) || []).map(fn => fn(event))),
        listeners,
        focusCount: 0,
        focus() {
            this.focusCount++;
        },
    };
};

// LangUtil stand-in: named constants read back as their own name unless overridden.
const makeLang = (overrides = {}) => {
    let warningOverride = '';
    const target = {
        REPORTED_BY_OTHERS: 'and ___ others',
        REPORTED_BY_ALSO: 'Also reported by: ',
        CONTINUE_BUTTON: 'Continue',
        applyLogoAlt: element => {
            if (element) {
                element.alt = 'logo-alt';
            }
        },
        setWarningMessageOverride: value => {
            warningOverride = value;
        },
        getWarningMessage: defaultMessage => warningOverride || defaultMessage || 'Default recommendation',
        format: (key, value) => `${key}(${value})`,
        translate: key => `t:${key}`,
        ...overrides,
    };
    return new Proxy(target, {get: (object, key) => key in object ? object[key] : String(key)});
};

// ---------------------------------------------------------------------------------------------
// Theme controller
// ---------------------------------------------------------------------------------------------

const memoryStorage = initial => {
    const map = new Map();

    if (initial !== undefined) {
        map.set('osprey_dark_mode', initial);
    }
    return {
        getItem: key => map.has(key) ? map.get(key) : null,
        setItem: (key, value) => {
            map.set(key, String(value));
        },
        removeItem: key => {
            map.delete(key);
        },
        map,
    };
};

const fakeStorageApi = ({get, set, addListener} = {}) => {
    const changeListeners = [];
    const writes = [];
    return {
        writes,
        changeListeners,
        storage: {
            local: {
                get,
                set: set ?? (value => {
                    writes.push(plain(value));
                    return Promise.resolve();
                }),
            },
            onChanged: {
                addListener: addListener ?? (fn => changeListeners.push(fn)),
            },
        },
        emit: (changes, area) => changeListeners.forEach(fn => fn(changes, area)),
    };
};

const loadTheme = (options = {}) => {
    const listeners = [];
    const errors = [];
    const document = {
        documentElement: {dataset: {}},
        addEventListener: (name, fn) => listeners.push({name, fn}),
    };
    const globals = {document, Promise, console: {error: (...args) => errors.push(args)}, Object};

    if (options.localStorage !== null) {
        globals.localStorage = options.localStorage ?? memoryStorage(options.mirror);
    }

    for (const key of ['chrome', 'browser', 'OspreyTheme', 'matchMedia']) {
        if (Object.hasOwn(options, key)) {
            globals[key] = options[key];
        }
    }

    const context = vm.createContext(globals);
    load(context, 'shared/theme-controller.js');
    return {
        context,
        theme: context.OspreyTheme,
        document,
        errors,
        mirror: () => globals.localStorage?.map?.get('osprey_dark_mode'),
        click: target => listeners.filter(entry => entry.name === 'click').forEach(entry => entry.fn({target})),
    };
};

// A system color scheme the test can switch, like prefers-color-scheme in a browser.
const systemScheme = dark => {
    const listeners = [];
    return {
        matchMedia: query => ({
            media: query,
            get matches() {
                return query === '(prefers-color-scheme: dark)' && dark;
            },
            addEventListener: (type, fn) => type === 'change' && listeners.push(fn),
        }),
        set: next => {
            dark = next;
            listeners.forEach(fn => fn({matches: next}));
        },
    };
};

test('with no saved choice, the theme follows the system color scheme, also when it changes', async () => {
    const system = systemScheme(false);
    const fixture = loadTheme({chrome: fakeStorageApi({get: () => Promise.resolve({})}), matchMedia: system.matchMedia});

    // A light system theme gets light pages from the first paint and after storage answers.
    assert.equal(fixture.document.documentElement.dataset.theme, 'light');
    await settle();
    assert.equal(fixture.document.documentElement.dataset.theme, 'light');
    // Nothing is pinned, so a later change of the system theme still applies on the next page.
    assert.equal(fixture.mirror(), undefined);

    system.set(true);
    assert.equal(fixture.document.documentElement.dataset.theme, 'dark');
});

test('a saved theme choice wins over the system color scheme', async () => {
    const system = systemScheme(true);
    const fixture = loadTheme({
        mirror: '0', chrome: fakeStorageApi({get: () => Promise.resolve({darkMode: false})}), matchMedia: system.matchMedia,
    });
    await settle();
    assert.equal(fixture.document.documentElement.dataset.theme, 'light');

    system.set(false);
    system.set(true);
    assert.equal(fixture.document.documentElement.dataset.theme, 'light');
});

test('theme starts from the local mirror, then follows the stored preference and refreshes the mirror', async () => {
    const stored = deferred();
    const api = fakeStorageApi({get: () => stored.promise});
    const fixture = loadTheme({mirror: '0', chrome: api});

    // The mirror applies synchronously so the page does not flash the wrong theme.
    assert.equal(fixture.document.documentElement.dataset.theme, 'light');
    assert.equal(fixture.theme.isDarkMode(), false);
    assert.equal(fixture.mirror(), '0');

    stored.resolve({darkMode: true});
    await settle();
    assert.equal(fixture.document.documentElement.dataset.theme, 'dark');
    assert.equal(fixture.theme.isDarkMode(), true);
    assert.equal(fixture.mirror(), '1');
});

test('theme reads a dark mirror and works without any extension storage API', async () => {
    const fixture = loadTheme({mirror: '1'});
    await settle();
    assert.equal(fixture.document.documentElement.dataset.theme, 'dark');

    fixture.theme.setDarkMode(false);
    assert.equal(fixture.document.documentElement.dataset.theme, 'light');
    assert.equal(fixture.mirror(), '0');
    assert.deepEqual(fixture.errors, []);
});

test('theme uses the browser namespace and callback-style storage when chrome is absent', async () => {
    const api = fakeStorageApi({get: (key, callback) => callback?.({[key]: false})});
    const fixture = loadTheme({browser: api});

    // No mirror yet: the default is dark until storage answers.
    assert.equal(fixture.document.documentElement.dataset.theme, 'dark');
    await settle();
    assert.equal(fixture.document.documentElement.dataset.theme, 'light');
    assert.equal(fixture.mirror(), '0');
});

test('theme falls back to dark when the mirror and storage both fail', async () => {
    const throwing = {
        getItem: () => {
            throw new Error('storage disabled');
        },
        setItem: () => {
            throw new Error('storage disabled');
        },
    };
    const rejected = loadTheme({
        localStorage: throwing, chrome: fakeStorageApi({get: () => Promise.reject(new Error('no access'))}),
    });
    await settle();
    assert.equal(rejected.document.documentElement.dataset.theme, 'dark');
    assert.equal(rejected.theme.isDarkMode(), true);

    const thrown = loadTheme({
        localStorage: null, chrome: fakeStorageApi({
            get: () => {
                throw new Error('context invalidated');
            },
        }),
    });
    await settle();
    assert.equal(thrown.document.documentElement.dataset.theme, 'dark');

    // A stored value that is not a boolean is no choice: the default applies and nothing is mirrored.
    const invalid = loadTheme({mirror: '0', chrome: fakeStorageApi({get: () => Promise.resolve({darkMode: 'yes'})})});
    await settle();
    assert.equal(invalid.document.documentElement.dataset.theme, 'dark');
    assert.equal(invalid.mirror(), undefined);

    // A failed read keeps the mirrored choice rather than replacing it with the default.
    const unreadable = loadTheme({mirror: '0', chrome: fakeStorageApi({get: () => Promise.reject(new Error('no access'))})});
    await settle();
    assert.equal(unreadable.document.documentElement.dataset.theme, 'light');
    assert.equal(unreadable.mirror(), '0');
});

test('theme stays dark when the system color scheme cannot be read, and a removed choice follows the system again', async () => {
    const throwingMedia = loadTheme({
        matchMedia: () => {
            throw new Error('unsupported');
        },
    });
    assert.equal(throwingMedia.document.documentElement.dataset.theme, 'dark');

    // A media query list without change events, or whose events cannot be subscribed, still gives the initial scheme.
    const noEvents = loadTheme({matchMedia: () => ({matches: false})});
    assert.equal(noEvents.document.documentElement.dataset.theme, 'light');
    const throwingEvents = loadTheme({
        matchMedia: () => ({
            matches: false, addEventListener: () => {
                throw new Error('unsupported');
            },
        }),
    });
    assert.equal(throwingEvents.document.documentElement.dataset.theme, 'light');

    // Without localStorage, a saved choice and no choice both still apply; only the mirror is skipped.
    for (const [saved, expected] of [[{darkMode: false}, 'light'], [{}, 'light']]) {
        const noMirror = loadTheme({
            localStorage: null, chrome: fakeStorageApi({get: () => Promise.resolve(saved)}), matchMedia: () => ({matches: false}),
        });
        await settle();
        assert.equal(noMirror.document.documentElement.dataset.theme, expected);
        assert.deepEqual(noMirror.errors, []);

        // A localStorage that refuses every write or removal is ignored the same way.
        const refusing = loadTheme({
            localStorage: {
                getItem: () => null,
                setItem: () => {
                    throw new Error('quota');
                },
                removeItem: () => {
                    throw new Error('disabled');
                },
            },
            chrome: fakeStorageApi({get: () => Promise.resolve(saved)}), matchMedia: () => ({matches: false}),
        });
        await settle();
        assert.equal(refusing.document.documentElement.dataset.theme, expected);
        assert.deepEqual(refusing.errors, []);
    }

    const system = systemScheme(false);
    const api = fakeStorageApi({get: () => Promise.resolve({darkMode: true})});
    const fixture = loadTheme({chrome: api, matchMedia: system.matchMedia});
    await settle();
    assert.equal(fixture.document.documentElement.dataset.theme, 'dark');

    // Another page removed the saved choice: follow the light system scheme and drop the mirror.
    api.emit({darkMode: {}}, 'local');
    assert.equal(fixture.document.documentElement.dataset.theme, 'light');
    assert.equal(fixture.mirror(), undefined);

    // A toggle saves a choice, which then holds against system changes.
    fixture.theme.toggle();
    assert.equal(fixture.document.documentElement.dataset.theme, 'dark');
    system.set(false);
    assert.equal(fixture.document.documentElement.dataset.theme, 'dark');
});

test('theme toggle buttons flip the theme and persist it, reporting storage failures', async () => {
    const api = fakeStorageApi({get: () => Promise.resolve({})});
    const fixture = loadTheme({chrome: api});
    await settle();
    assert.equal(fixture.theme.isDarkMode(), true);

    const toggleButton = {closest: selector => selector === '.theme-toggle' ? {} : null};
    fixture.click(toggleButton);
    assert.equal(fixture.document.documentElement.dataset.theme, 'light');
    assert.deepEqual(api.writes, [{darkMode: false}]);

    // Clicks elsewhere, on text nodes, or with no target leave the theme alone.
    fixture.click({closest: () => null});
    fixture.click({});
    fixture.click(null);
    assert.equal(fixture.theme.isDarkMode(), false);

    fixture.theme.toggle();
    assert.equal(fixture.theme.isDarkMode(), true);
    assert.deepEqual(api.writes, [{darkMode: false}, {darkMode: true}]);

    const rejecting = loadTheme({
        chrome: fakeStorageApi({get: () => Promise.resolve({}), set: () => Promise.reject(new Error('quota'))}),
    });
    rejecting.theme.setDarkMode(false);
    await settle();
    assert.equal(rejecting.errors.length, 1);
    assert.equal(rejecting.errors[0][0], 'OspreyTheme failed to persist darkMode');

    const throwing = loadTheme({
        chrome: fakeStorageApi({
            get: () => Promise.resolve({}), set: () => {
                throw new Error('context invalidated');
            },
        }),
    });
    throwing.theme.setDarkMode(false);
    assert.equal(throwing.theme.isDarkMode(), false);
    assert.equal(throwing.errors.length, 1);

    // A set that returns nothing (callback-style API) is not treated as a failure.
    const silent = loadTheme({chrome: fakeStorageApi({get: () => Promise.resolve({}), set: () => undefined})});
    silent.theme.setDarkMode(false);
    await settle();
    assert.deepEqual(silent.errors, []);
});

test('theme follows local storage changes made by other extension pages', async () => {
    const api = fakeStorageApi({get: () => Promise.resolve({darkMode: true})});
    const fixture = loadTheme({chrome: api});
    await settle();

    api.emit({darkMode: {newValue: false}}, 'sync');
    api.emit({other: {newValue: false}}, 'local');
    api.emit(null, 'local');
    assert.equal(fixture.theme.isDarkMode(), true);

    api.emit({darkMode: {newValue: false}}, 'local');
    assert.equal(fixture.theme.isDarkMode(), false);
    assert.equal(fixture.mirror(), '0');

    // Removing the key restores the default.
    api.emit({darkMode: {}}, 'local');
    assert.equal(fixture.theme.isDarkMode(), true);

    const broken = loadTheme({
        chrome: fakeStorageApi({
            get: () => Promise.resolve({darkMode: false}), addListener: () => {
                throw new Error('unsupported');
            },
        }),
    });
    await settle();
    assert.equal(broken.theme.isDarkMode(), false);
});

test('theme keeps an existing controller instead of creating a second one', () => {
    const existing = {isDarkMode: () => 'existing'};
    const fixture = loadTheme({OspreyTheme: existing});
    assert.equal(fixture.context.OspreyTheme, existing);
    assert.equal(fixture.document.documentElement.dataset.theme, undefined);
});

// ---------------------------------------------------------------------------------------------
// Welcome page
// ---------------------------------------------------------------------------------------------

const loadWelcome = (options = {}) => {
    const elements = new Map();
    const documentListeners = [];
    const errors = [];
    let closed = 0;
    const document = {
        title: '',
        readyState: options.readyState ?? 'complete',
        getElementById: id => {
            if (options.noElements) {
                return null;
            }

            if (!elements.has(id)) {
                elements.set(id, makeElement());
            }
            return elements.get(id);
        },
        addEventListener: (name, fn, opts) => documentListeners.push({name, fn, opts}),
        createTextNode: text => ({textContent: text}),
    };
    const globals = {
        document,
        LangUtil: makeLang({
            WARNING_TITLE: 'Warning title', RECOMMENDATION: 'Recommendation', BACK_BUTTON: 'Back',
            ...(options.format ? {format: options.format} : {}),
        }),
        console: {error: (...args) => errors.push(args)},
        close: () => {
            closed++;
        },
    };

    if (options.tabs !== undefined) {
        globals.OspreyBrowserAPI = {
            api: {tabs: options.tabs},
            withCallback: (fn, thisArg, args = []) => Promise.resolve().then(() => fn.apply(thisArg, args)),
        };
    }

    const context = vm.createContext(globals);
    load(context, 'pages/welcome/welcome-page.js');
    return {document, elements, documentListeners, errors, closed: () => closed};
};

test('welcome page has one h1, the logo, named by the page title', () => {
    const html = readFileSync(path.join(__dirname, '..', 'main', 'pages', 'welcome', 'welcome-page.html'), 'utf8');
    const headings = [...html.matchAll(/<h([1-6])\b[^>]*>([\s\S]*?)<\/h\1>/g)];
    assert.deepEqual(headings.map(match => match[1]), ['1', '2', '2', '2'], 'an h1 comes first, before the h2 sections');
    const h1 = headings[0][2];
    // Both logo images sit in it with an empty alt, so the heading is named once, by the title text.
    assert.equal([...h1.matchAll(/<img\b[^>]*\balt=""[^>]*>/g)].length, 2);
    assert.match(h1, /id="logo"/);
    assert.match(h1, /id="logoLight"/);
    assert.match(h1, /id="welcomeTitleText"/);

    // The sample warning has no visible caption; screen readers get its name from aria-label.
    const preview = html.match(/<div class="preview"[^>]*id="warningPreview">([\s\S]*?)<\/div>/)[1];
    assert.doesNotMatch(preview, /previewCaption|preview-caption/);

    // Right after the sample, the page says where addresses go and links the privacy policy.
    const afterPreview = html.slice(html.indexOf('id="warningPreview"'), html.indexOf('id="welcomeIconHeading"'));
    assert.match(afterPreview, /<p class="privacy-note">\s*<span id="welcomePrivacyBody">/);
    // The link sits inside the closing sentence ("See our Privacy Policy for more information.").
    assert.match(afterPreview, /<span id="welcomePrivacyMore">\s*<a id="welcomePrivacyLink" href="https:\/\/osprey\.ac\/privacy" target="_blank" rel="noopener noreferrer"/);
});

test('welcome page translates its text and closes its own tab when done', async () => {
    const removed = [];
    const fixture = loadWelcome({
        tabs: {
            getCurrent: () => Promise.resolve({id: 7}),
            remove: id => {
                removed.push(id);
            },
        },
    });
    const text = id => fixture.elements.get(id).textContent;

    assert.equal(fixture.document.title, 't:welcomeTitle');
    assert.equal(text('welcomeWhyBody'), 't:welcomeWhyBody');
    assert.equal(text('welcomeHowStep2'), 't:welcomeHowStep2');
    assert.equal(text('welcomeIconBody'), 't:welcomeIconBody');
    assert.equal(text('previewTitle'), 'Warning title');
    assert.equal(text('previewText'), 'Recommendation');
    assert.equal(text('previewBack'), 'Back');
    assert.equal(text('doneButton'), 't:welcomeDoneButton');
    assert.equal(fixture.elements.get('warningPreview').getAttribute('aria-label'), 't:welcomeWarningPreviewAlt');
    assert.equal(fixture.elements.has('previewCaption'), false);
    assert.equal(text('welcomePrivacyBody'), 't:welcomePrivacyBody');
    assert.equal(text('welcomePrivacyLink'), 't:aboutPrivacy');
    // The closing sentence holds the link where its translation places it.
    const more = fixture.elements.get('welcomePrivacyMore');
    assert.equal(more.textContent, 'welcomePrivacyMore(t:aboutPrivacy)');
    assert.equal(more.children[1], fixture.elements.get('welcomePrivacyLink'));
    // The h1 around the logo reads the page title, and the script no longer names the logo images.
    assert.equal(text('welcomeTitleText'), 't:welcomeTitle');
    assert.equal(fixture.elements.has('logo'), false);

    fixture.elements.get('doneButton').onclick();
    await settle();
    assert.deepEqual(removed, [7]);
    assert.equal(fixture.closed(), 0);
});

test('a privacy sentence translated without the link placeholder still ends with the link', () => {
    const fixture = loadWelcome({format: () => 'See the policy.'});
    const more = fixture.elements.get('welcomePrivacyMore');
    assert.equal(more.textContent, 'See the policy.t:aboutPrivacy');
    assert.equal(more.children.at(-1), fixture.elements.get('welcomePrivacyLink'));
});

test('welcome page falls back to window.close when it has no tab to remove', async () => {
    const noTab = loadWelcome({tabs: {getCurrent: () => Promise.resolve(undefined), remove: () => assert.fail('no tab')}});
    noTab.elements.get('doneButton').onclick();
    await settle();
    assert.equal(noTab.closed(), 1);

    const failing = loadWelcome({tabs: {getCurrent: () => Promise.reject(new Error('gone')), remove() {}}});
    failing.elements.get('doneButton').onclick();
    await settle();
    assert.equal(failing.closed(), 1);
    assert.equal(failing.errors[0][0], 'WelcomePage failed to close its tab');

    const noTabsApi = loadWelcome({tabs: {}});
    noTabsApi.elements.get('doneButton').onclick();
    assert.equal(noTabsApi.closed(), 1);

    const noBrowserApi = loadWelcome();
    noBrowserApi.elements.get('doneButton').onclick();
    assert.equal(noBrowserApi.closed(), 1);
});

test('welcome page waits for the DOM and tolerates missing elements', () => {
    const fixture = loadWelcome({readyState: 'loading', noElements: true});
    assert.equal(fixture.document.title, '');
    assert.equal(fixture.documentListeners.length, 1);
    assert.equal(fixture.documentListeners[0].name, 'DOMContentLoaded');
    assert.equal(fixture.documentListeners[0].opts.once, true);

    fixture.documentListeners[0].fn();
    assert.equal(fixture.document.title, 't:welcomeTitle');
});

// ---------------------------------------------------------------------------------------------
// Popup page
// ---------------------------------------------------------------------------------------------

const loadPopup = (options = {}) => {
    const elements = new Map();
    const documentListeners = [];
    const logs = {warn: [], error: []};
    const counted = [];
    const queries = [];
    const sentMessages = [];
    let openedOptions = 0;
    let closed = 0;
    const element = id => {
        if (options.noElements) {
            return null;
        }

        if (!elements.has(id)) {
            elements.set(id, makeElement());
        }
        return elements.get(id);
    };
    const document = {
        title: '',
        readyState: options.readyState ?? 'complete',
        getElementById: element,
        querySelector: element,
        addEventListener: (name, fn, opts) => documentListeners.push({name, fn, opts}),
    };
    const globals = {
        URL,
        document,
        LangUtil: makeLang(),
        console: {warn: (...args) => logs.warn.push(args), error: (...args) => logs.error.push(args)},
        OspreyBrowserAPI: {
            runtimeOpenOptionsPage: () => {
                openedOptions++;
                return options.openOptions ? options.openOptions() : Promise.resolve();
            },
            tabsQuery: query => {
                queries.push({...query});
                return options.tabsQuery ? options.tabsQuery(query) : Promise.resolve([{url: 'https://news.example/'}]);
            },
            runtimeSendMessage: message => {
                sentMessages.push({...message});
                return options.sendMessage ? options.sendMessage(message) : Promise.resolve({ok: true, status: 'checked'});
            },
        },
        OspreyProviderStateStore: {
            getState: options.getState ?? (async () => options.state),
            countEnabledProviders: state => {
                counted.push(state);
                return options.enabled ?? 3;
            },
            countTotalProviders: () => options.total ?? 20,
        },
        OspreyPolicyService: {applyToState: async state => ({effectiveState: state})},
    };

    if (options.close !== null) {
        globals.close = () => {
            closed++;
        };
    }

    const context = vm.createContext(globals);
    load(context, 'platform/message-bus.js');
    load(context, 'pages/popup/popup-page.js');
    return {
        context, document, elements, documentListeners, logs, counted, queries, sentMessages,
        openedOptions: () => openedOptions, closed: () => closed,
    };
};

test('popup heading says protection is on, not that the user is secure, in every locale', () => {
    const localesDir = path.join(__dirname, '..', 'main', '_locales');

    for (const locale of readdirSync(localesDir)) {
        const messages = JSON.parse(readFileSync(path.join(localesDir, locale, 'messages.json'), 'utf8'));
        assert.equal(messages.statusHeadingSecure, undefined, locale);
        assert.equal(typeof messages.statusHeadingOn?.message, 'string', locale);
        // With every provider off, the heading is the plain opposite of "Protection is on".
        assert.equal(typeof messages.statusHeadingOff?.message, 'string', locale);
        assert.notEqual(messages.statusHeadingOff.message, messages.statusHeadingOn.message, locale);
        assert.equal(messages.statusHeadingNoProviders, undefined, locale);
        // A site Osprey checks as usual gets no line, so the string is gone.
        assert.equal(messages.siteStatusChecked, undefined, locale);
        // The partner badge's tooltip is a title, not a sentence.
        assert.doesNotMatch(messages.indicatorPartner.message, /[.。]$/u, locale);
    }

    const english = JSON.parse(readFileSync(path.join(localesDir, 'en', 'messages.json'), 'utf8'));
    assert.equal(english.statusHeadingOn.message, 'Protection is on');
    assert.equal(english.statusHeadingOff.message, 'Protection is off');
    assert.equal(english.indicatorPartner.message, 'Official Osprey Partner');
});

test('popup says how Osprey treats the site in the current tab', async () => {
    const fixture = loadPopup();
    await settle();
    const line = fixture.elements.get('siteStatus');
    assert.deepEqual(fixture.queries, [{active: true, currentWindow: true}]);
    assert.deepEqual(fixture.sentMessages, [{messageType: 'getSiteStatus', url: 'https://news.example/'}]);
    // A site Osprey checks as usual needs no line: the heading already says protection is on.
    assert.equal(line.hidden, true);
    assert.equal(line.textContent, '');

    for (const [status, text] of [
        ['excluded', 'SITE_STATUS_EXCLUDED'],
        ['admin-allowed', 'SITE_STATUS_ADMIN_ALLOWED'],
        ['internal', 'SITE_STATUS_INTERNAL'],
        ['unsupported', 'SITE_STATUS_UNSUPPORTED'],
        ['blocked', 'SITE_STATUS_BLOCKED'],
    ]) {
        const other = loadPopup({sendMessage: async () => ({ok: true, status})});
        await settle();
        assert.equal(other.elements.get('siteStatus').textContent, text, status);
        assert.equal(other.elements.get('siteStatus').hidden, false, status);
    }
});

test('popup leaves the site line hidden when it cannot tell', async () => {
    const cases = [
        {sendMessage: async () => ({ok: false})},
        {sendMessage: async () => ({ok: true, status: 'unknown'})},
        {sendMessage: async () => undefined},
        {sendMessage: async () => {
            throw new Error('no receiver');
        }},
        {tabsQuery: async () => []},
        {tabsQuery: async () => [{}]},
        {tabsQuery: async () => {
            throw new Error('no tabs');
        }},
    ];

    for (const [index, options] of cases.entries()) {
        const fixture = loadPopup(options);
        await settle();
        const line = fixture.elements.get('siteStatus');
        assert.equal(line.hidden, true, String(index));
        assert.equal(line.textContent, '', String(index));
    }

    const noTabUrl = loadPopup({tabsQuery: async () => [{}]});
    await settle();
    assert.deepEqual(noTabUrl.sentMessages, []);
    const disabled = loadPopup({enabled: 0});
    await settle();
    // With no provider on, the heading already says nothing is checked, so the line is never shown.
    assert.deepEqual(disabled.queries, []);
    assert.equal(disabled.elements.has('siteStatus'), false);

    // A popup without the line asks nothing.
    const noLine = loadPopup({noElements: true});
    await settle();
    assert.deepEqual(noLine.queries, []);
});

test('popup shows protection status, organization branding, and opens settings', async () => {
    const fixture = loadPopup({
        state: {
            app: {
                brandName: '  Acme Security ',
                brandLogoUrl: 'https://cdn.acme.example/logo.png',
                supportUrl: ' https://help.acme.example/support ',
            },
        },
    });
    await settle();
    const get = id => fixture.elements.get(id);

    assert.equal(fixture.document.title, 'TITLE');
    assert.equal(get('.bannerText').textContent, 'Acme Security');
    assert.equal(get('logo').alt, 'Acme Security');
    assert.equal(get('logo').src, 'https://cdn.acme.example/logo.png');
    assert.equal(get('bannerLink').getAttribute('href'), 'https://help.acme.example/support');
    assert.equal(get('statusIcon').src, '../../assets/misc/checkmark.avif');
    assert.equal(get('statusIcon').alt, 'STATUS_ICON_ALT_PROTECTED');
    assert.equal(get('statusHeading').textContent, 'STATUS_HEADING_ON');
    assert.equal(get('providerCount').textContent, 'providersEnabledCount(3,20)');
    assert.equal(get('settingsButton').textContent, 'OPEN_SETTINGS');

    get('settingsButton').onclick();
    await settle();
    assert.equal(fixture.openedOptions(), 1);
    // Firefox leaves the popup open over the new settings tab unless the popup closes itself.
    assert.equal(fixture.closed(), 1);
    assert.deepEqual(fixture.logs.error, []);

    // Without window.close the settings page still opens and nothing throws.
    const noClose = loadPopup({close: null, state: {}});
    await settle();
    noClose.elements.get('settingsButton').onclick();
    await settle();
    assert.equal(noClose.openedOptions(), 1);
    assert.deepEqual(noClose.logs.error, []);

    // A second initialization (for example a late fallback) does not redraw the popup.
    fixture.context.PopupSingleton.initialize({app: {brandName: 'Other'}});
    assert.equal(get('.bannerText').textContent, 'Acme Security');
});

test('popup warns when no providers are enabled and ignores unsafe branding values', async () => {
    const fixture = loadPopup({
        enabled: 0,
        openOptions: () => Promise.reject(new Error('no options page')),
        state: {app: {brandName: 42, brandLogoUrl: 'data:image/png;base64,AAAA', supportUrl: 'javascript:alert(1)'}},
    });
    await settle();
    const get = id => fixture.elements.get(id);

    assert.equal(get('statusIcon').src, '../../assets/misc/warning.avif');
    assert.equal(get('statusIcon').alt, 'STATUS_HEADING_OFF');
    assert.equal(get('statusHeading').textContent, 'STATUS_HEADING_OFF');
    assert.equal(get('providerCount').textContent, 'providersEnabledCount(0,20)');
    assert.equal(get('.bannerText').textContent, 'TITLE');
    assert.equal(get('logo').alt, 'logo-alt');
    assert.equal(get('logo').src, 'data:image/png;base64,AAAA');
    assert.equal(get('bannerLink').hasAttribute('href'), false);

    get('settingsButton').onclick();
    await settle();
    assert.equal(fixture.logs.error[0][0], 'PopupSingleton failed to open the settings page');
    // The popup stays open when no settings page opened.
    assert.equal(fixture.closed(), 0);
});

test('popup rejects logo and support URLs that are not http(s) or do not parse', async () => {
    for (const [brandLogoUrl, supportUrl] of [
        ['ftp://cdn.example/logo.png', 'http://['],
        [7, ''],
        ['', 12],
        ['  ', 'https://['],
    ]) {
        const fixture = loadPopup({state: {app: {brandName: '   ', brandLogoUrl, supportUrl}}});
        await settle();
        assert.equal(fixture.elements.get('logo').src, '', String(brandLogoUrl));
        assert.equal(fixture.elements.get('bannerLink').hasAttribute('href'), false, String(supportUrl));
        assert.equal(fixture.elements.get('.bannerText').textContent, 'TITLE');
    }

    // State without an app section renders the defaults.
    const noApp = loadPopup({state: {}});
    await settle();
    assert.equal(noApp.elements.get('.bannerText').textContent, 'TITLE');
});

test('popup closes instead of rendering when provider controls are hidden by policy', async () => {
    const fixture = loadPopup({state: {app: {hideProviderControls: true}}});
    await settle();
    assert.equal(fixture.closed(), 1);
    assert.equal(fixture.document.title, '');

    const noClose = loadPopup({close: null, state: {app: {hideProviderControls: true}}});
    await settle();
    assert.equal(noClose.document.title, '');
    assert.equal(noClose.counted.length, 0);
});

test('popup falls back to defaults when settings cannot be loaded', async () => {
    const fixture = loadPopup({getState: async () => {
        throw new Error('storage unavailable');
    }});
    await settle();
    assert.equal(fixture.logs.warn.length, 1);
    assert.match(fixture.logs.warn[0][0], /fallback boot path/);
    assert.deepEqual(fixture.counted, [null]);
    assert.equal(fixture.elements.get('statusHeading').textContent, 'STATUS_HEADING_ON');

    // A null state from storage also renders the default popup.
    const nullState = loadPopup({state: null});
    await settle();
    assert.deepEqual(nullState.counted, [null]);
    assert.equal(nullState.document.title, 'TITLE');
});

test('popup waits for the DOM and tolerates missing elements', async () => {
    const fixture = loadPopup({readyState: 'loading', noElements: true, state: {app: {brandName: 'Acme'}}});
    await settle();
    assert.equal(fixture.document.title, '');
    assert.equal(fixture.documentListeners[0].name, 'DOMContentLoaded');
    assert.equal(fixture.documentListeners[0].opts.once, true);

    fixture.documentListeners[0].fn();
    await settle();
    assert.equal(fixture.document.title, 'TITLE');
    assert.equal(fixture.counted.length, 1);
});

// ---------------------------------------------------------------------------------------------
// Warning page
// ---------------------------------------------------------------------------------------------

const MESSAGES = {
    BLOCKED_COUNTER_PING: 'blocked-counter-ping',
    BLOCKED_COUNTER_PONG: 'blocked-counter-pong',
    RECHECK_BLOCKED_URL: 'recheck-blocked-url',
    CONTINUE_TO_WEBSITE: 'continue-to-website',
    CONTINUE_TO_SAFETY: 'continue-to-safety',
    REPORT_WEBSITE: 'report-website',
    ALLOW_WEBSITE: 'allow-website',
};

const PROVIDERS = {
    provider: {displayName: 'Provider', website: 'https://provider.example/home', report: {type: 'url'}, icon: 'provider.png'},
    other: {displayName: 'Other Provider', website: 'https://other.example/', report: {type: 'none'}},
    plain: {displayName: 'Plain', website: 12345678},
};

const warningUrl = ({blockedUrl = 'https://bad.example/path/', origin = 'provider', result = 'malicious'} = {}) => {
    const params = new URLSearchParams();

    if (blockedUrl !== null) {
        params.set('url', blockedUrl);
    }

    if (origin !== null) {
        params.set('or', origin);
    }

    if (result !== null) {
        params.set('rs', result);
    }
    return `chrome-extension://osprey/pages/warning/warning-page.html?${params}`;
};

const loadWarning = (options = {}) => {
    const elements = new Map();
    const missing = new Set(options.missing || []);
    const documentListeners = [];
    const windowListeners = [];
    const timeouts = [];
    const intervals = [];
    const cleared = [];
    const sent = [];
    const ports = [];
    const logs = {warn: [], error: []};
    let lookups = 0;

    const element = id => {
        lookups++;

        if (missing.has(id)) {
            return null;
        }

        if (!elements.has(id)) {
            elements.set(id, makeElement());
        }
        return elements.get(id);
    };

    // Models header layout: a hidden title has no width, and its text needs 10px per character.
    if (options.bannerAvailableWidth !== undefined) {
        const title = makeElement();
        title.availableWidth = options.bannerAvailableWidth;
        const textWidth = () => title.hidden ? 0 : String(title.textContent).length * 10;
        Object.defineProperty(title, 'clientWidth', {get: () => Math.min(title.availableWidth, textWidth())});
        Object.defineProperty(title, 'scrollWidth', {get: textWidth});
        elements.set('.bannerText', title);
    }

    // Models a wrapped heading under the page's 1.25 zoom: its box is 300 CSS px wide, and each
    // line's [left, right] extent is in viewport px.
    if (options.warningTitleLines !== undefined) {
        const heading = makeElement('h1');
        heading.style = {width: ''};
        heading.lines = options.warningTitleLines;
        heading.clientWidth = 300;
        heading.getBoundingClientRect = () => ({width: heading.clientWidth * 1.25});
        elements.set('warningTitle', heading);
    }

    const document = {
        URL: options.url ?? warningUrl(options),
        title: options.title ?? '',
        readyState: options.readyState ?? 'complete',
        visibilityState: options.visibilityState ?? 'visible',
        documentElement: {style: {}},
        getElementById: element,
        querySelector: element,
        createElement: tag => makeElement(tag),
        createTextNode: text => ({textContent: text}),
        addEventListener: (name, fn, opts) => documentListeners.push({name, fn, opts}),
    };

    if (options.warningTitleLines !== undefined) {
        document.createRange = () => {
            let node = null;
            return {
                selectNodeContents: target => {
                    node = target;
                },
                getClientRects: () => node.lines.map(([left, right]) => ({left, right})),
            };
        };
    }

    const createPort = () => {
        const port = {
            posted: [],
            disconnected: false,
            messageListeners: [],
            disconnectListeners: [],
            onMessage: {addListener: fn => port.messageListeners.push(fn)},
            onDisconnect: {addListener: fn => port.disconnectListeners.push(fn)},
            postMessage: message => {
                if (options.postThrows) {
                    throw new Error('Attempting to use a disconnected port object');
                }
                port.posted.push(plain(message));
            },
            disconnect: () => {
                port.disconnected = true;

                if (options.disconnectThrows) {
                    throw new Error('already disconnected');
                }
            },
            receive: message => port.messageListeners.forEach(fn => fn(message)),
            drop: () => port.disconnectListeners.forEach(fn => fn()),
        };
        ports.push(port);
        return port;
    };

    const globals = {
        URL,
        URLSearchParams,
        document,
        LangUtil: makeLang(options.lang),
        console: {warn: (...args) => logs.warn.push(args), error: (...args) => logs.error.push(args)},
        setTimeout: fn => {
            timeouts.push(fn);
            return timeouts.length;
        },
        setInterval: fn => {
            intervals.push(fn);
            return 100 + intervals.length;
        },
        clearInterval: id => {
            cleared.push(id);
        },
        addEventListener: (name, fn) => windowListeners.push({name, fn}),
        OspreyBrowserAPI: {
            api: Object.hasOwn(options, 'api') ? options.api : {runtime: {connect: () => createPort()}},
            runtimeSendMessage: async message => {
                sent.push(plain(message));
                return options.reply ? options.reply(message) : {ok: true, navigated: true};
            },
        },
        OspreyMessageBus: {Messages: MESSAGES, Ports: {BLOCKED_COUNTER: 'blocked-counter'}},
        OspreyProviderCatalog: {
            getDefinition: id => PROVIDERS[id] ?? null,
            resolveIconUrl: (definition, scale) => definition.icon ? `${definition.icon}@${scale}x` : '',
        },
        OspreyProviderStateStore: {getState: options.getState ?? (async () => ({providers: {}}))},
        OspreyPolicyService: {
            ensureCustomProviders: options.ensureCustomProviders ?? (async () => {
            }),
            applyToAppState: async () => ({effectiveApp: Object.hasOwn(options, 'app') ? options.app : {}}),
        },
        OspreyReportLinkBuilder: {
            build: options.buildReport ?? ((report, {blockedUrl, resultLabelEnglish}) =>
                `https://report.example/submit?u=${encodeURIComponent(blockedUrl)}&r=${resultLabelEnglish}`),
        },
        ...options.globals,
    };

    const context = vm.createContext(globals);
    load(context, 'platform/protection-result.js');
    load(context, 'platform/url-service.js');
    load(context, 'pages/warning/warning-page.js');

    const get = id => elements.get(id);
    return {
        context, document, elements, get, documentListeners, windowListeners, timeouts, intervals, cleared, sent, ports, logs,
        lookups: () => lookups,
        isShown: id => get(id).hidden === false && get(id).getAttribute('aria-hidden') === 'false' &&
            !get(id).classList.contains('hidden'),
        pong: (fields, port = ports.at(-1)) => port.receive({messageType: MESSAGES.BLOCKED_COUNTER_PONG, ...fields}),
        fireWindow: name => windowListeners.filter(entry => entry.name === name).forEach(entry => entry.fn()),
        fireDocument: name => documentListeners.filter(entry => entry.name === name).forEach(entry => entry.fn()),
        click: (id, event = {preventDefault() {}}) => get(id).fire('click', event),
    };
};

test('warning page renders a provider block with its report link, provider identity, and actions', async () => {
    const fixture = loadWarning();
    await settle();
    const {get} = fixture;

    assert.equal(fixture.document.title, 'WARNING_PROSE');
    assert.equal(get('.bannerText').textContent, 'TITLE');
    assert.equal(get('warningTitle').textContent, 'WARNING_TITLE');
    assert.equal(get('urlLabel').textContent, 'URL_LABEL');
    assert.equal(get('recommendation').textContent, 'Default recommendation');
    assert.equal(get('logo').alt, 'logo-alt');
    assert.equal(get('reason').textContent, 'MALICIOUS');
    assert.equal(get('url').textContent, 'https://bad.example/path');

    const link = get('reportedByLink');
    assert.equal(link.textContent, 'Provider');
    assert.equal(link.getAttribute('href'), 'https://provider.example/home');
    assert.equal(link.getAttribute('title'), 'OPEN_PROVIDER_WEBSITE');
    assert.equal(link.classList.contains('is-plain'), false);

    const logo = get('reportedByLogo');
    assert.equal(logo.getAttribute('src'), 'provider.png@2x');
    assert.equal(logo.alt, 'providerLogoAlt(Provider)');
    assert.equal(fixture.isShown('reportedByLogo'), true);

    for (const id of ['reportWebsite', 'allowWebsite', 'continueButton', 'backButton', 'reportBreakpoint']) {
        assert.equal(fixture.isShown(id), true, id);
    }
    assert.equal(get('continueButton').disabled, false);
    assert.equal(get('continueButton').textContent, 'Continue');
    assert.equal(get('supportContact').hidden, true);
    assert.equal(fixture.document.documentElement.style.visibility, 'visible');
    // One port, pinged when the context is known and again once the settings are wired.
    assert.equal(fixture.ports.length, 1);
    assert.deepEqual(fixture.ports[0].posted, [{messageType: 'blocked-counter-ping'}, {messageType: 'blocked-counter-ping'}]);

    let prevented = 0;
    const event = {
        preventDefault: () => {
            prevented++;
        },
    };
    await fixture.click('reportWebsite', event);
    await fixture.click('allowWebsite');
    await fixture.click('allowConfirmButton', event);
    await fixture.click('backButton', event);
    assert.equal(prevented, 3);
    const action = {blockedUrl: 'https://bad.example/path', origin: 'provider'};
    assert.deepEqual(fixture.sent, [
        {messageType: 'report-website', ...action,
            reportUrl: 'https://report.example/submit?u=https%3A%2F%2Fbad.example%2Fpath&r=malicious'},
        {messageType: 'allow-website', ...action},
        {messageType: 'continue-to-safety', ...action},
    ]);

    // The reveal timer does nothing once the page has already been revealed.
    fixture.document.documentElement.style.visibility = 'hidden';
    fixture.timeouts[0]();
    assert.equal(fixture.document.documentElement.style.visibility, 'hidden');

    // A failed provider logo is hidden.
    await logo.fire('error');
    assert.equal(logo.hidden, true);
});

test('warning page asks before always allowing a website, naming the site and where to undo it', async () => {
    const fixture = loadWarning({blockedUrl: 'https://www.Bad.example./path/'});
    await settle();
    const {get} = fixture;

    // The first click only asks: nothing is allowed yet.
    await fixture.click('allowWebsite');
    assert.deepEqual(fixture.sent, []);
    assert.equal(fixture.isShown('allowConfirm'), true);
    assert.equal(get('allowWebsite').getAttribute('aria-expanded'), 'true');
    // The host is the one the allowlist entry covers: lowercase, no www., no trailing dot.
    assert.equal(get('allowConfirmText').textContent, 'allowWebsiteConfirm(bad.example,NAV_EXCLUSIONS)');
    assert.equal(get('allowConfirmButton').textContent, 'ALLOW_WEBSITE_CONFIRM_BUTTON');
    assert.equal(get('allowCancelButton').textContent, 'CANCEL_BUTTON');
    // Focus moves to the question, not to a button, so a repeated Enter allows nothing.
    assert.equal(get('allowConfirm').focusCount, 1);

    // Cancel closes the question and returns focus to the action.
    await fixture.click('allowCancelButton');
    assert.deepEqual(fixture.sent, []);
    assert.equal(get('allowConfirm').hidden, true);
    assert.equal(get('allowWebsite').getAttribute('aria-expanded'), 'false');
    assert.equal(get('allowWebsite').focusCount, 1);

    // Confirming sends the allow action.
    await fixture.click('allowWebsite');
    await fixture.click('allowConfirmButton');
    assert.deepEqual(fixture.sent, [{messageType: 'allow-website', blockedUrl: 'https://www.bad.example./path', origin: 'provider'}]);

    // When allowing stops being possible (a managed block arrives), the open question closes with it.
    await fixture.click('allowWebsite');
    fixture.pong({known: true, count: 1, systems: ['managed-blocklist']});
    assert.equal(get('allowWebsite').hidden, true);
    assert.equal(get('allowConfirm').hidden, true);
    assert.equal(get('allowConfirmButton').disabled, true);
});

test('warning page lists the other providers that blocked the URL and counts the remaining blocks', async () => {
    const fixture = loadWarning();
    await settle();
    const suffix = fixture.get('reportedBySuffix');

    fixture.pong({known: true, count: 4, systems: ['other', 'osprey', 'mystery', 'unknown', ''], remaining: 2, total: 3});
    assert.equal(suffix.textContent, ' and 4 others');
    assert.equal(suffix.title, 'Also reported by: Other Provider, t:extensionShortName, mystery, UNKNOWN_ORIGIN');
    assert.equal(fixture.get('continueButton').textContent, 'Continue (2/3)');

    // Messages that are not counter replies are ignored.
    fixture.ports[0].receive({messageType: 'something-else', count: 0, systems: []});
    fixture.ports[0].receive(undefined);
    assert.equal(suffix.textContent, ' and 4 others');

    // The same reply again changes nothing.
    fixture.pong({known: true, count: 4, systems: ['other', 'osprey', 'mystery', 'unknown', ''], remaining: 2, total: 3});
    assert.equal(suffix.title, 'Also reported by: Other Provider, t:extensionShortName, mystery, UNKNOWN_ORIGIN');

    // No other providers: the suffix is cleared, and a missing remaining count means one block is left.
    fixture.pong({known: true, count: 0, systems: []});
    assert.equal(suffix.textContent, '');
    assert.equal(suffix.title, '');
    assert.equal(fixture.get('continueButton').textContent, 'Continue (3/3)');

    fixture.pong({known: true, count: 'two', systems: 'other'});
    assert.equal(suffix.textContent, '');

    // A remaining count larger than the known total raises the total.
    fixture.pong({known: true, remaining: 5});
    assert.equal(fixture.get('continueButton').textContent, 'Continue (1/5)');
});

test('warning page hides proceed actions once the managed blocklist is among the blocking providers', async () => {
    const fixture = loadWarning();
    await settle();

    fixture.pong({known: true, count: 1, systems: ['managed-blocklist']});
    assert.equal(fixture.get('warningTitle').textContent, 'POLICY_WARNING_TITLE');
    assert.equal(fixture.get('continueButton').hidden, true);
    assert.equal(fixture.get('allowWebsite').hidden, true);
    assert.equal(fixture.isShown('backButton'), true);
    assert.equal(fixture.isShown('reportWebsite'), true);
    assert.equal(fixture.get('reportedBySuffix').title, 'Also reported by: MANAGED_BLOCKLIST_NAME');
});

test('precautionary blocks get a milder title and a lead that says why, unlike confirmed threats', async () => {
    const leads = {
        suspicious: 'SUSPICIOUS_RECOMMENDATION',
        newly_registered: 'NEWLY_REGISTERED_RECOMMENDATION',
        dynamic_dns: 'DYNAMIC_DNS_RECOMMENDATION',
    };

    for (const [result, lead] of Object.entries(leads)) {
        const fixture = loadWarning({result});
        await settle();
        assert.equal(fixture.get('warningTitle').textContent, 'PRECAUTION_WARNING_TITLE', result);
        assert.equal(fixture.get('recommendation').textContent, lead, result);
        // The tab title says the same, since it is what shows when the tab is in the background.
        assert.equal(fixture.document.title, 'PRECAUTION_WARNING_TITLE', result);
    }

    for (const result of ['phishing', 'malicious', 'lookalike']) {
        const fixture = loadWarning({result});
        await settle();
        assert.equal(fixture.document.title, 'WARNING_PROSE', result);
        assert.equal(fixture.get('warningTitle').textContent, 'WARNING_TITLE', result);
        assert.equal(fixture.get('recommendation').textContent, 'Default recommendation', result);
    }

    // The wording follows the primary result when the background reports another provider's.
    const switched = loadWarning({result: 'newly_registered'});
    await settle();
    switched.pong({known: true, primaryOrigin: 'other', primaryResult: 'phishing'});
    assert.equal(switched.document.title, 'WARNING_PROSE');
    assert.equal(switched.get('warningTitle').textContent, 'WARNING_TITLE');
    assert.equal(switched.get('recommendation').textContent, 'Default recommendation');

    // A managed block keeps the policy title and the default lead, since it cannot be continued past.
    const managed = loadWarning({result: 'dynamic_dns'});
    await settle();
    managed.pong({known: true, count: 1, systems: ['managed-blocklist']});
    assert.equal(managed.get('warningTitle').textContent, 'POLICY_WARNING_TITLE');
    assert.equal(managed.get('recommendation').textContent, 'Default recommendation');

    // An organization's custom warning message still replaces the lead.
    const custom = loadWarning({result: 'suspicious', app: {customWarningMessage: 'Call the help desk.'}});
    await settle();
    assert.equal(custom.get('warningTitle').textContent, 'PRECAUTION_WARNING_TITLE');
    assert.equal(custom.get('recommendation').textContent, 'Call the help desk.');
});

test('warning page disables Continue while the background does not know the blocked context', async () => {
    const fixture = loadWarning();
    await settle();

    fixture.pong({known: false});
    assert.equal(fixture.get('continueButton').hidden, true);
    assert.equal(fixture.get('continueButton').disabled, true);
    assert.equal(fixture.isShown('allowWebsite'), true);

    fixture.pong({known: true, count: 0, systems: []});
    assert.equal(fixture.isShown('continueButton'), true);
    assert.equal(fixture.get('continueButton').disabled, false);
});

test('warning page adopts the authoritative blocked URL from the background', async () => {
    const fixture = loadWarning();
    await settle();

    fixture.pong({known: true, blockedUrl: 'javascript:alert(1)'});
    fixture.pong({known: true, blockedUrl: 'https://bad.example/path'});
    fixture.pong({known: true, blockedUrl: ''});
    assert.equal(fixture.get('url').textContent, 'https://bad.example/path');

    fixture.pong({known: true, blockedUrl: 'https://bad.example/real/?next=/#fragment'});
    assert.equal(fixture.get('url').textContent, 'https://bad.example/real?next=/');

    await fixture.click('backButton');
    assert.equal(fixture.sent[0].blockedUrl, 'https://bad.example/real?next=/');
});

test('warning page sets the blocked hostname apart from the rest of the address', async () => {
    const parts = element => element.children.map(node => [node.tagName ?? '#text', node.textContent]);

    const fixture = loadWarning({blockedUrl: 'https://secure-login.paypa1-account-verify.com/signin'});
    await settle();
    const url = fixture.get('url');
    assert.equal(url.textContent, 'https://secure-login.paypa1-account-verify.com/signin');
    assert.deepEqual(parts(url), [
        ['#text', 'https://'],
        ['strong', 'secure-login.paypa1-account-verify.com'],
        ['#text', '/signin'],
    ]);
    // A narrow screen wraps the hostname only after a dot, never inside a label people read to judge it.
    assert.deepEqual(parts(url.children[1]), [
        ['#text', 'secure-login.'], ['wbr', ''], ['#text', 'paypa1-account-verify.'], ['wbr', ''], ['#text', 'com'],
    ]);

    // A look-alike in the user name part is not the host; the port stays plain.
    fixture.pong({known: true, blockedUrl: 'https://bank.example@evil.example:8443/x?y=1'});
    assert.deepEqual(parts(url), [
        ['#text', 'https://bank.example@'],
        ['strong', 'evil.example'],
        ['#text', ':8443/x?y=1'],
    ]);

    fixture.pong({known: true, blockedUrl: 'http://[2001:db8::1]/'});
    assert.deepEqual(parts(url), [['#text', 'http://'], ['strong', '[2001:db8::1]'], ['#text', '/']]);
    assert.deepEqual(parts(url.children[1]), [['#text', '[2001:db8::1]']]);

    const unavailable = loadWarning({blockedUrl: null});
    await settle();
    assert.equal(unavailable.get('url').textContent, 'URL_UNAVAILABLE');
    assert.deepEqual(unavailable.get('url').children, []);
});

test('warning page switches its primary provider when the background reports a different one', async () => {
    const fixture = loadWarning();
    await settle();
    const {get} = fixture;

    // Missing or same-origin primaries do not switch.
    fixture.pong({known: true, primaryOrigin: 'provider', primaryResult: 'phishing'});
    fixture.pong({known: true, primaryOrigin: 'other', primaryResult: 7});
    fixture.pong({known: true, primaryOrigin: 7, primaryResult: 'phishing'});
    assert.equal(get('reason').textContent, 'MALICIOUS');
    // An unrecognized result from a new provider is ignored, not shown as a failed check.
    fixture.pong({known: true, primaryOrigin: 'other', primaryResult: 'mystery'});
    assert.equal(get('reason').textContent, 'MALICIOUS');
    assert.equal(get('reportedByLink').textContent, 'Provider');

    fixture.pong({known: true, primaryOrigin: 'other', primaryResult: 'phishing'});
    assert.equal(get('reason').textContent, 'PHISHING');
    assert.equal(get('reportedByLink').textContent, 'Other Provider');
    assert.equal(get('reportedByLink').getAttribute('href'), 'https://other.example/');
    assert.equal(get('reportedByLogo').hasAttribute('src'), false);
    assert.equal(get('reportedByLogo').alt, '');
    assert.equal(get('reportedByLogo').hidden, true);
    // The other provider has no report form.
    assert.equal(get('reportWebsite').hidden, true);
    assert.equal(get('reportBreakpoint').hidden, true);

    // A provider whose website is not a URL is shown as plain text.
    fixture.pong({known: true, primaryOrigin: 'plain', primaryResult: 'malicious'});
    assert.equal(get('reportedByLink').textContent, 'Plain');
    assert.equal(get('reportedByLink').hasAttribute('href'), false);
    assert.equal(get('reportedByLink').hasAttribute('title'), false);
    assert.equal(get('reportedByLink').classList.contains('is-plain'), true);

    fixture.pong({known: true, primaryOrigin: 'other', primaryResult: 'malicious'});
    assert.equal(get('reportedByLink').classList.contains('is-plain'), false);
});

test('warning page Continue applies the next blocked context the background returns', async () => {
    let reply = {ok: true, navigated: false, context: {
        primaryOrigin: 'other', primaryResult: 'phishing', origins: ['other', 'provider', 'osprey'], remaining: 2, total: 3,
    }};
    const fixture = loadWarning({reply: () => reply});
    await settle();
    const {get} = fixture;

    await fixture.click('continueButton');
    assert.deepEqual(fixture.sent.at(-1), {messageType: 'continue-to-website', blockedUrl: 'https://bad.example/path', origin: 'provider'});
    assert.equal(get('reason').textContent, 'PHISHING');
    assert.equal(get('reportedByLink').textContent, 'Other Provider');
    assert.equal(get('reportedBySuffix').textContent, ' and 2 others');
    assert.equal(get('reportedBySuffix').title, 'Also reported by: Provider, t:extensionShortName');
    assert.equal(get('continueButton').textContent, 'Continue (2/3)');

    // Without origins or a remaining count, the next context has no other providers and one block left.
    reply = {ok: true, context: {primaryOrigin: 'provider', primaryResult: 'malicious'}};
    await fixture.click('continueButton');
    assert.equal(fixture.sent.at(-1).origin, 'other');
    assert.equal(get('reason').textContent, 'MALICIOUS');
    assert.equal(get('reportedBySuffix').textContent, '');
    assert.equal(get('continueButton').textContent, 'Continue (3/3)');

    // A context without a primary origin, or with an unrecognized result, is ignored.
    reply = {ok: true, context: {primaryResult: 'phishing', origins: []}};
    await fixture.click('continueButton');
    assert.equal(get('reason').textContent, 'MALICIOUS');
    reply = {ok: true, context: {primaryOrigin: 'other', primaryResult: 'mystery', origins: ['other']}};
    await fixture.click('continueButton');
    assert.equal(get('reason').textContent, 'MALICIOUS');
    assert.equal(get('reportedByLink').textContent, 'Provider');

    reply = {ok: true};
    await fixture.click('continueButton');
    assert.equal(fixture.isShown('continueButton'), true);

    reply = {ok: false, known: false};
    await fixture.click('continueButton');
    assert.equal(get('continueButton').hidden, true);
});

test('warning page actions ignore repeat clicks and handle message failures', async () => {
    const pending = deferred();
    let reply = () => pending.promise;
    const fixture = loadWarning({reply: message => reply(message)});
    await settle();

    const first = fixture.click('backButton', undefined);
    const second = fixture.click('allowConfirmButton');
    pending.resolve({ok: true, navigated: true});
    await Promise.all([first, second]);
    assert.deepEqual(fixture.sent.map(message => message.messageType), ['continue-to-safety']);

    // A navigation that closes the message port counts as success.
    reply = () => Promise.reject('The message port closed before a response was received.');
    await fixture.click('backButton');
    reply = () => Promise.reject(new Error('A listener indicated an asynchronous response by returning true'));
    await fixture.click('reportWebsite');
    assert.deepEqual(fixture.logs.error, []);

    for (const failure of [new Error('boom'), {message: 42}, undefined]) {
        reply = () => Promise.reject(failure);
        await fixture.click('backButton');
    }
    assert.equal(fixture.logs.error.length, 3);
    assert.equal(fixture.logs.error[0][0], 'WarningPage action failed');
    assert.equal(fixture.logs.error[0][1].message, 'boom');

    // Actions run again after a failure.
    reply = () => ({ok: true});
    const before = fixture.sent.length;
    await fixture.click('allowConfirmButton');
    assert.equal(fixture.sent.length, before + 1);
});

test('warning page applies organization policy to the warning actions', async () => {
    const restricted = loadWarning({app: {hideWarningProceedButton: true}});
    await settle();
    for (const id of ['continueButton', 'allowWebsite', 'reportBreakpoint']) {
        assert.equal(restricted.get(id).hidden, true, id);
    }
    // HideWarningReportButton alone decides the Report button (policies.json).
    assert.equal(restricted.isShown('reportWebsite'), true);
    assert.equal(restricted.isShown('backButton'), true);

    for (const app of [{disableUserAllowlist: true}, {lockUserAllowlist: true}]) {
        const fixture = loadWarning({app});
        await settle();
        assert.equal(fixture.get('allowWebsite').hidden, true);
        assert.equal(fixture.isShown('continueButton'), true);
        // The line break only separates Report from Allow, so it goes with Allow.
        assert.equal(fixture.isShown('reportWebsite'), true);
        assert.equal(fixture.get('reportBreakpoint').hidden, true);
    }

    const noReport = loadWarning({app: {hideWarningReportButton: true}});
    await settle();
    assert.equal(noReport.get('reportWebsite').hidden, true);
    assert.equal(noReport.get('reportBreakpoint').hidden, true);
    assert.equal(noReport.isShown('continueButton'), true);

    const neither = loadWarning({app: {hideWarningProceedButton: true, hideWarningReportButton: true}});
    await settle();
    assert.equal(neither.get('reportWebsite').hidden, true);

    // A missing effective app section leaves every action available.
    const noApp = loadWarning({app: undefined});
    await settle();
    for (const id of ['continueButton', 'allowWebsite', 'reportWebsite']) {
        assert.equal(noApp.isShown(id), true, id);
    }
});

test('warning page applies fallback restrictions when settings cannot be resolved', async () => {
    const fixture = loadWarning({ensureCustomProviders: async () => {
        throw new Error('policy unavailable');
    }});
    await settle();
    assert.match(fixture.logs.warn[0][0], /fallback restrictions/);
    assert.equal(fixture.get('reason').textContent, 'MALICIOUS');
    assert.equal(fixture.get('continueButton').hidden, true);
    assert.equal(fixture.get('allowWebsite').hidden, true);
    assert.equal(fixture.get('reportWebsite').hidden, true);
    assert.equal(fixture.isShown('backButton'), true);
    assert.equal(fixture.document.documentElement.style.visibility, 'visible');

    // A failure after the listeners were registered does not register them twice.
    const late = loadWarning({getState: async () => {
        throw new Error('storage unavailable');
    }});
    await settle();
    assert.equal(late.windowListeners.filter(entry => entry.name === 'pageshow').length, 1);
    assert.equal(late.documentListeners.filter(entry => entry.name === 'visibilitychange').length, 1);
    assert.equal(late.get('continueButton').hidden, true);
});

test('warning page holds action visibility until settings load', async () => {
    const state = deferred();
    const fixture = loadWarning({getState: () => state.promise});
    await settle();

    fixture.pong({known: true, count: 1, systems: ['managed-blocklist']});
    assert.equal(fixture.get('warningTitle').textContent, 'POLICY_WARNING_TITLE');
    assert.equal(fixture.get('continueButton').hidden, false);
    assert.equal(fixture.get('continueButton').getAttribute('aria-hidden'), null);

    state.resolve({providers: {}});
    await settle();
    assert.equal(fixture.get('continueButton').hidden, true);
});

test('warning page shows a failed check for an unrecognized result in its URL', async () => {
    const fixture = loadWarning({result: 'mystery'});
    await settle();
    assert.equal(fixture.get('reason').textContent, 'FAILED');
});

test('warning page without a usable blocked URL offers only Back', async () => {
    for (const blockedUrl of [null, 'http:/', 'ftp://bad.example/', 'http://[', 'notaurl']) {
        const fixture = loadWarning({blockedUrl, origin: null, result: null});
        await settle();
        assert.equal(fixture.get('url').textContent, 'URL_UNAVAILABLE', String(blockedUrl));
        assert.equal(fixture.get('reason').textContent, 'FAILED');
        assert.equal(fixture.get('reportedByLink').textContent, 'UNKNOWN_ORIGIN');
        assert.equal(fixture.get('reportedByLink').classList.contains('is-plain'), true);
        assert.equal(fixture.get('reportedByLogo').hidden, true);
        for (const id of ['continueButton', 'allowWebsite', 'reportWebsite']) {
            assert.equal(fixture.get(id).hidden, true, id);
        }
        assert.equal(fixture.isShown('backButton'), true);
    }

    // A page URL that does not parse falls back to the same empty context.
    const broken = loadWarning({url: 'not a url'});
    await settle();
    assert.equal(broken.get('url').textContent, 'URL_UNAVAILABLE');
    assert.equal(broken.get('reportedByLink').textContent, 'UNKNOWN_ORIGIN');
});

test('warning page normalizes the blocked URL path and validates the origin parameter', async () => {
    const root = loadWarning({blockedUrl: 'https://bad.example//'});
    await settle();
    assert.equal(root.get('url').textContent, 'https://bad.example/');

    const bare = loadWarning({blockedUrl: 'https://bad.example'});
    await settle();
    assert.equal(bare.get('url').textContent, 'https://bad.example/');

    const badOrigin = loadWarning({origin: 'bad origin!'});
    await settle();
    assert.equal(badOrigin.get('reportedByLink').textContent, 'UNKNOWN_ORIGIN');
    assert.equal(badOrigin.get('reportWebsite').hidden, true);

    // Providers without a catalog definition still name themselves but have no report form.
    const unknownProvider = loadWarning({origin: 'mystery'});
    await settle();
    assert.equal(unknownProvider.get('reportedByLink').textContent, 'mystery');
    assert.equal(unknownProvider.get('reportWebsite').hidden, true);

    const domainIntel = loadWarning({origin: 'osprey'});
    await settle();
    assert.equal(domainIntel.get('reportedByLink').textContent, 't:extensionShortName');

    const managed = loadWarning({origin: 'managed-blocklist'});
    await settle();
    assert.equal(managed.get('reportedByLink').textContent, 'MANAGED_BLOCKLIST_NAME');
    assert.equal(managed.get('warningTitle').textContent, 'POLICY_WARNING_TITLE');
    assert.equal(managed.get('continueButton').hidden, true);
});

test('warning page reads the query from location when it is the current page', async () => {
    const url = warningUrl({origin: 'other', result: 'phishing'});
    const location = {href: url, search: new URL(url).search};
    const fixture = loadWarning({url, globals: {window: {}, location}});
    await settle();
    assert.equal(fixture.get('reason').textContent, 'PHISHING');
    assert.equal(fixture.get('reportedByLink').textContent, 'Other Provider');

    // A different location (or none) means the document URL is parsed instead.
    for (const globals of [{window: {}}, {window: {}, location: {href: 'chrome-extension://osprey/other.html', search: ''}}]) {
        const other = loadWarning({url, globals});
        await settle();
        assert.equal(other.get('reason').textContent, 'PHISHING');
    }
});

test('warning page hides the report action when no report URL can be built', async () => {
    const fixture = loadWarning({buildReport: () => ''});
    await settle();
    assert.equal(fixture.get('reportWebsite').hidden, true);
    assert.equal(fixture.get('reportBreakpoint').hidden, true);

    // Even if the hidden button is activated, nothing is sent.
    await fixture.click('reportWebsite');
    assert.deepEqual(fixture.sent, []);
    assert.equal(fixture.logs.warn[0][0], 'WarningPage could not resolve a report URL for the current warning context');
});

test('warning page uses the generic failure label when a result has no translation', async () => {
    const fixture = loadWarning({result: 'phishing', lang: {PHISHING: '', FAILED: 'Check failed'}});
    await settle();
    assert.equal(fixture.get('reason').textContent, 'Check failed');
});

test('warning page applies organization branding and a custom warning message', async () => {
    const fixture = loadWarning({
        title: 'WARNING_PROSE',
        app: {brandName: '  Acme  ', brandLogoUrl: 'data:image/png;base64,AAAA', customWarningMessage: '  Call the help desk.  '},
    });
    await settle();
    assert.equal(fixture.document.title, 'WARNING_PROSE');
    assert.equal(fixture.get('.bannerText').textContent, 'Acme');
    assert.equal(fixture.get('logo').alt, 'Acme');
    assert.equal(fixture.get('logo').src, 'data:image/png;base64,AAAA');
    assert.equal(fixture.get('recommendation').textContent, 'Call the help desk.');

    const remote = loadWarning({app: {brandName: 5, brandLogoUrl: 'https://cdn.acme.example/logo.png', customWarningMessage: 9}});
    await settle();
    assert.equal(remote.get('.bannerText').textContent, 'TITLE');
    assert.equal(remote.get('logo').src, 'https://cdn.acme.example/logo.png');
    assert.equal(remote.get('recommendation').textContent, 'Default recommendation');

    for (const brandLogoUrl of ['', 'ftp://cdn.example/logo.png', 3]) {
        const rejected = loadWarning({app: {brandLogoUrl}});
        await settle();
        assert.equal(rejected.get('logo').src, '', String(brandLogoUrl));
    }
});

test('warning page shows the organization support contact', async () => {
    const both = loadWarning({app: {supportUrl: 'https://help.acme.example/unblock', supportEmail: ' help@acme.example '}});
    await settle();
    const container = both.get('supportContact');
    assert.equal(both.isShown('supportContact'), true);
    assert.deepEqual(container.children.map(child => child.textContent),
        ['SUPPORT_CONTACT_LABEL', ' ', 'SUPPORT_CONTACT_LINK', ' · ', 'help@acme.example']);
    const [, , webLink, , mailLink] = container.children;
    assert.equal(webLink.getAttribute('href'), 'https://help.acme.example/unblock');
    assert.equal(webLink.getAttribute('target'), '_blank');
    assert.equal(webLink.getAttribute('rel'), 'noopener noreferrer');
    assert.equal(webLink.getAttribute('referrerpolicy'), 'no-referrer');
    assert.equal(webLink.className, 'inline-action');
    assert.equal(mailLink.getAttribute('href'), 'mailto:help@acme.example');

    const emailOnly = loadWarning({app: {supportUrl: 42, supportEmail: 'help@acme.example'}});
    await settle();
    assert.deepEqual(emailOnly.get('supportContact').children.map(child => child.textContent),
        ['SUPPORT_CONTACT_LABEL', ' ', 'help@acme.example']);

    for (const supportEmail of ['not an email', 'a@b', 7, '   ']) {
        const invalid = loadWarning({app: {supportEmail}});
        await settle();
        assert.equal(invalid.get('supportContact').hidden, true, String(supportEmail));
        assert.deepEqual(invalid.get('supportContact').children, []);
    }
});

test('warning page support link watches for administrator approval and resumes the blocked URL', async () => {
    let recheck = {ok: true, allowed: false};
    let navigation = {ok: true, navigated: false};
    const fixture = loadWarning({
        app: {supportUrl: 'https://help.acme.example/unblock'},
        reply: message => {
            if (message.messageType === 'recheck-blocked-url') {
                if (recheck instanceof Error) {
                    throw recheck;
                }
                return recheck;
            }
            return typeof navigation === 'function' ? navigation() : navigation;
        },
    });
    await settle();
    const link = fixture.get('supportContact').children.find(child => child.listeners?.has('click'));

    await link.fire('click');
    await link.fire('click');
    assert.equal(fixture.intervals.length, 1);
    const watch = fixture.intervals[0];

    // Not approved yet: no navigation.
    await watch();
    assert.deepEqual(fixture.sent.map(message => message.messageType), ['recheck-blocked-url']);
    assert.equal(fixture.sent[0].blockedUrl, 'https://bad.example/path');

    // Approved but the background could not navigate: keep watching.
    recheck = {ok: true, allowed: true};
    await watch();
    assert.equal(fixture.sent.at(-1).messageType, 'continue-to-website');
    assert.equal(fixture.logs.warn.at(-1)[0], 'WarningPage approval watch could not resume the blocked URL');
    assert.deepEqual(fixture.cleared, []);

    recheck = new Error('background asleep');
    await watch();
    assert.equal(fixture.logs.warn.at(-1)[0], 'WarningPage approval watch check failed');

    // A navigation that closes the port means the tab moved on.
    recheck = {ok: true, allowed: true};
    navigation = () => Promise.reject(new Error('The message port closed before a response was received.'));
    await watch();
    assert.deepEqual(fixture.cleared, [101]);

    // A new watch stops by itself after an hour of checks.
    recheck = {ok: true, allowed: false};
    await link.fire('click');
    assert.equal(fixture.intervals.length, 2);
    const sentBefore = fixture.sent.length;
    for (let i = 0; i < 61; i++) {
        await fixture.intervals[1]();
    }
    assert.equal(fixture.sent.length, sentBefore + 60);
    assert.deepEqual(fixture.cleared, [101, 102]);
});

test('warning page approval watch pauses while the tab is hidden and checks again once it is shown', async () => {
    let recheck = {ok: true, allowed: false};
    const fixture = loadWarning({
        app: {supportUrl: 'https://help.acme.example/unblock'},
        reply: message => {
            if (message.messageType !== 'recheck-blocked-url') {
                return {ok: true, navigated: true};
            }
            return typeof recheck === 'function' ? recheck() : recheck;
        },
    });
    await settle();
    const link = fixture.get('supportContact').children.find(child => child.listeners?.has('click'));
    await link.fire('click');
    const watch = fixture.intervals[0];
    const rechecks = () => fixture.sent.filter(message => message.messageType === 'recheck-blocked-url').length;

    fixture.document.visibilityState = 'hidden';
    fixture.fireDocument('visibilitychange');
    await watch();
    await watch();
    assert.equal(rechecks(), 0, 'a hidden tab sends no rechecks');

    // Shown while a check is still running: no second check starts.
    let release;
    recheck = () => new Promise(resolve => {
        release = resolve;
    });
    fixture.document.visibilityState = 'visible';
    const running = watch();
    fixture.fireDocument('visibilitychange');
    await settle();
    assert.equal(rechecks(), 1);
    release({ok: true, allowed: false});
    await running;

    // Approved while hidden: showing the tab checks right away and resumes the blocked URL.
    fixture.document.visibilityState = 'hidden';
    fixture.fireDocument('visibilitychange');
    recheck = {ok: true, allowed: true};
    fixture.document.visibilityState = 'visible';
    fixture.fireDocument('visibilitychange');
    await settle();
    assert.equal(rechecks(), 2);
    assert.equal(fixture.sent.at(-1).messageType, 'continue-to-website');
    assert.deepEqual(fixture.cleared, [101]);

    // With the watch stopped, showing the tab again sends nothing.
    fixture.fireDocument('visibilitychange');
    await settle();
    assert.equal(rechecks(), 2);
});

test('warning page approval watch needs a blocked URL', async () => {
    const fixture = loadWarning({blockedUrl: null, app: {supportUrl: 'https://help.acme.example/'}});
    await settle();
    const link = fixture.get('supportContact').children.find(child => child.listeners?.has('click'));
    await link.fire('click');
    assert.equal(fixture.intervals.length, 0);
});

test('warning page refreshes the blocked counter with page visibility', async () => {
    const fixture = loadWarning({visibilityState: 'hidden'});
    await settle();
    assert.equal(fixture.ports.length, 0);

    fixture.document.visibilityState = 'visible';
    fixture.fireDocument('visibilitychange');
    assert.equal(fixture.ports.length, 1);
    assert.deepEqual(fixture.ports[0].posted, [{messageType: 'blocked-counter-ping'}]);

    // The port is reused while it is open.
    fixture.fireWindow('pageshow');
    assert.equal(fixture.ports.length, 1);
    assert.equal(fixture.ports[0].posted.length, 2);
    assert.equal(fixture.get('reportedByLink').getAttribute('href'), 'https://provider.example/home');

    fixture.document.visibilityState = 'hidden';
    fixture.fireDocument('visibilitychange');
    assert.equal(fixture.ports[0].disconnected, true);
    fixture.fireDocument('visibilitychange');

    fixture.document.visibilityState = 'visible';
    fixture.fireWindow('pageshow');
    assert.equal(fixture.ports.length, 2);

    // A port the background closes is replaced on the next refresh.
    fixture.ports[1].drop();
    fixture.fireWindow('pageshow');
    assert.equal(fixture.ports.length, 3);
});

test('warning page tolerates counter ports that fail or are unavailable', async () => {
    const failing = loadWarning({postThrows: true});
    await settle();
    const suffix = failing.get('reportedBySuffix');
    assert.equal(failing.logs.warn.at(-1)[0], 'WarningPage failed to refresh blocked-counter state');
    assert.equal(suffix.textContent, '');
    failing.fireWindow('pageshow');
    assert.equal(failing.ports.length > 1, true);

    const sticky = loadWarning({disconnectThrows: true});
    await settle();
    sticky.document.visibilityState = 'hidden';
    sticky.fireDocument('visibilitychange');
    sticky.document.visibilityState = 'visible';
    sticky.fireDocument('visibilitychange');
    assert.equal(sticky.ports.length, 2);

    for (const api of [undefined, {runtime: {connect: () => undefined}}]) {
        const noPort = loadWarning({api});
        await settle();
        assert.equal(noPort.get('reportedBySuffix').textContent, '');
        assert.equal(noPort.isShown('continueButton'), true);
    }
});

test('warning page hides the header title while it does not fit on one line', async () => {
    // A narrow phone: the default title fits, but the organization's longer name does not.
    const fixture = loadWarning({bannerAvailableWidth: 120, app: {brandName: 'Acme Security Operations'}});
    const title = fixture.get('.bannerText');
    await settle();
    assert.equal(title.textContent, 'Acme Security Operations');
    assert.equal(title.hidden, true);

    // The window widens enough for the title.
    title.availableWidth = 300;
    fixture.fireWindow('resize');
    assert.equal(title.hidden, false);

    // And narrows again.
    title.availableWidth = 200;
    fixture.fireWindow('resize');
    assert.equal(title.hidden, true);
    // One resize listener for the header title (set twice) and one for the warning heading.
    assert.equal(fixture.windowListeners.filter(entry => entry.name === 'resize').length, 2);

    // The default title is short enough to show at the same width.
    const unbranded = loadWarning({bannerAvailableWidth: 120});
    await settle();
    assert.equal(unbranded.get('.bannerText').textContent, 'TITLE');
    assert.equal(unbranded.get('.bannerText').hidden, false);
});

test('warning page narrows a wrapped heading to its longest line so the icon beside it stays centered', async () => {
    // Two lines: the longest runs 150 viewport px, which is 120 CSS px under the zoom, plus 1px
    // so rounding cannot wrap it again.
    const fixture = loadWarning({warningTitleLines: [[10, 160], [10, 100]]});
    const heading = fixture.get('warningTitle');
    await settle();
    assert.equal(heading.textContent, 'WARNING_TITLE');
    assert.equal(heading.style.width, '121px');

    // The window widens and the heading fits on one line: its box keeps its natural width.
    heading.lines = [[10, 200]];
    fixture.fireWindow('resize');
    assert.equal(heading.style.width, '');

    // And narrows again.
    heading.lines = [[10, 135], [10, 60]];
    fixture.fireWindow('resize');
    assert.equal(heading.style.width, '101px');

    // A heading that is not laid out (no width) is left alone.
    heading.clientWidth = 0;
    fixture.fireWindow('resize');
    assert.equal(heading.style.width, '');
});

test('warning page works when optional elements are missing', async () => {
    const fixture = loadWarning({
        missing: ['reportedByLink', 'reportedByLogo', 'reportedBy', 'continueButton', 'supportContact', '.bannerText', 'logo',
            'reportedBySuffix'],
        app: {brandName: 'Acme', brandLogoUrl: 'https://cdn.acme.example/logo.png'},
    });
    await settle();
    assert.equal(fixture.get('reason').textContent, 'MALICIOUS');
    assert.equal(fixture.isShown('allowWebsite'), true);

    // Without the reportedBy row the counter still updates the state behind Continue.
    fixture.pong({known: true, count: 2, systems: ['managed-blocklist', 'other'], primaryOrigin: 'other', primaryResult: 'phishing'});
    assert.equal(fixture.get('reason').textContent, 'MALICIOUS');
    assert.equal(fixture.get('allowWebsite').hidden, false);

    const withRow = loadWarning({missing: ['reportedBySuffix', 'reportedByLogo', 'reportBreakpoint']});
    await settle();
    assert.equal(withRow.isShown('reportWebsite'), true);
    withRow.pong({known: true, count: 1, systems: ['other']});
    withRow.pong({known: true, count: 0, systems: []});
    assert.equal(withRow.get('reportedByLink').textContent, 'Provider');

    // Without the question, Always allow allows nothing rather than skipping the confirmation.
    const noConfirm = loadWarning({missing: ['allowConfirm', 'allowConfirmButton', 'allowCancelButton']});
    await settle();
    await noConfirm.click('allowWebsite');
    assert.deepEqual(noConfirm.sent, []);

    // Without the Always allow button, a policy that hides it still closes the question.
    const noAllow = loadWarning({missing: ['allowWebsite'], app: {hideWarningProceedButton: true}});
    await settle();
    assert.equal(noAllow.get('allowConfirm').hidden, true);
});

test('warning page initializes once, after the DOM loads', async () => {
    const fixture = loadWarning({readyState: 'loading'});
    assert.equal(fixture.lookups(), 0);
    const ready = fixture.documentListeners.find(entry => entry.name === 'DOMContentLoaded');
    assert.equal(ready.opts.once, true);

    ready.fn();
    await settle();
    assert.equal(fixture.get('reason').textContent, 'MALICIOUS');
    const lookups = fixture.lookups();

    fixture.context.WarningSingleton.initialize();
    assert.equal(fixture.lookups(), lookups);

    // An existing singleton is kept, and one without initialize is not called.
    const existing = {};
    const preset = loadWarning({globals: {WarningSingleton: existing}});
    await settle();
    assert.equal(preset.context.WarningSingleton, existing);
    assert.equal(preset.lookups(), 0);

    const presetLoading = loadWarning({readyState: 'loading', globals: {WarningSingleton: existing}});
    presetLoading.documentListeners[0].fn();
    assert.equal(presetLoading.lookups(), 0);
});
