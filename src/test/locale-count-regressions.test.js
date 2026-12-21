/*
 * Copyright (C) 2024-2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
'use strict';

const assert = require('node:assert/strict');
const {readFileSync, readdirSync} = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const main = path.join(__dirname, '..', 'main');
const load = (context, file) => vm.runInContext(
    readFileSync(path.join(main, file), 'utf8'), context, {filename: file},
);
const readMessages = locale => JSON.parse(readFileSync(path.join(main, '_locales', locale, 'messages.json'), 'utf8'));
const locales = readdirSync(path.join(main, '_locales'));

// Stand-in for chrome.i18n.getMessage: named $placeholders$ expand to their content, whose
// $1..$9 take the substitutions in order (developer.chrome.com/docs/extensions/reference/api/i18n).
const createGetMessage = messages => (key, substitutions) => {
    const entry = messages[key];

    if (!entry) {
        return '';
    }

    const values = substitutions === undefined ? [] : [].concat(substitutions).map(String);
    const placeholders = Object.fromEntries(Object.entries(entry.placeholders || {})
        .map(([name, value]) => [name.toLowerCase(), value.content]));
    return entry.message.replace(/\$([a-z0-9_@]+)\$/gi, (match, name) => {
        const content = placeholders[name.toLowerCase()];
        return content === undefined ? match : content.replace(/\$([1-9])/g, (_m, n) => values[n - 1] ?? '');
    });
};

const renderPopupCount = async (locale, enabled, total) => {
    const elements = new Map();
    const element = () => ({textContent: '', src: '', alt: '', setAttribute() {
    }});
    const document = {
        readyState: 'complete',
        title: '',
        getElementById: id => {
            if (!elements.has(id)) {
                elements.set(id, element());
            }
            return elements.get(id);
        },
        querySelector: () => null,
        addEventListener() {
        },
    };
    const context = vm.createContext({
        URL, document, console,
        OspreyBrowserAPI: {api: {i18n: {getMessage: createGetMessage(readMessages(locale))}}},
        OspreyProviderStateStore: {
            getState: async () => ({app: {}}),
            countEnabledProviders: () => enabled,
            countTotalProviders: () => total,
        },
        OspreyPolicyService: {applyToState: async state => ({effectiveState: state})},
    });
    load(context, 'shared/lang-util.js');
    load(context, 'pages/popup/popup-page.js');
    await new Promise(resolve => setImmediate(resolve));
    return elements.get('providerCount').textContent;
};

test('popup provider count puts the enabled and total numbers where each locale reads them', async () => {
    assert.equal(await renderPopupCount('en', 3, 20), '3 of 20 providers enabled');
    assert.equal(await renderPopupCount('fr', 3, 20), '3 fournisseurs activés sur 20');
    // Turkish and Korean name the total first ("of 20 providers, 3 are enabled").
    assert.equal(await renderPopupCount('tr', 3, 20), '20 sağlayıcıdan 3 tanesi etkin');
    assert.equal(await renderPopupCount('ko', 3, 20), '20개 중 3개 공급자 활성화됨');
});

// Loads lang-util with a locale's real messages on a page whose <html> starts as lang="en".
const pageLanguage = locale => {
    const documentElement = {lang: 'en', dir: ''};
    const context = vm.createContext({
        console, document: {documentElement},
        OspreyBrowserAPI: {api: {i18n: {getMessage: createGetMessage(readMessages(locale))}}},
    });
    load(context, 'shared/lang-util.js');
    return {lang: documentElement.lang, dir: documentElement.dir};
};

test('pages take their language and text direction from the translation in use', () => {
    assert.deepEqual(pageLanguage('ar'), {lang: 'ar', dir: 'rtl'});
    assert.deepEqual(pageLanguage('fa'), {lang: 'fa', dir: 'rtl'});
    assert.deepEqual(pageLanguage('en'), {lang: 'en', dir: 'ltr'});
    assert.deepEqual(pageLanguage('zh_TW'), {lang: 'zh-TW', dir: 'ltr'});
});

test('every locale names its own language tag', () => {
    for (const locale of locales) {
        assert.equal(pageLanguage(locale).lang, locale.replace('_', '-'), locale);
    }
});

test('every locale translates every English message', () => {
    const english = Object.keys(readMessages('en'));

    for (const locale of locales) {
        const messages = readMessages(locale);
        assert.deepEqual(english.filter(key => !messages[key]?.message), [], locale);
    }
});

test('English warning reasons use sentence case', () => {
    const english = readMessages('en');
    // The reasons the warning page shows (lang-util.js result keys), keeping the DNS acronym.
    const reasons = ['phishing', 'malicious', 'suspicious', 'newlyRegistered', 'dynamicDns', 'lookalike', 'knownSafe', 'allowed', 'failed', 'waiting'];

    for (const key of reasons) {
        const words = english[key].message.replace('DNS', 'dns').split(' ');
        assert.ok(words.slice(1).every(word => word === word.toLowerCase()), `${key}: ${english[key].message}`);
    }
});

test('the welcome page button names what it does, not how to press it', () => {
    assert.equal(readMessages('en').welcomeDoneButton.message, 'Close this page');
});

test('every locale fills both provider-count numbers exactly once', async () => {
    for (const locale of locales) {
        const text = await renderPopupCount(locale, 3, 20);
        assert.equal(text.split('3').length - 1, 1, `${locale}: ${text}`);
        assert.equal(text.split('20').length - 1, 1, `${locale}: ${text}`);
        assert.doesNotMatch(text, /___|\$/, `${locale}: ${text}`);
    }
});
