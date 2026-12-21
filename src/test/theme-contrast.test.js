/*
 * Copyright (C) 2024-2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
'use strict';

const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const theme = readFileSync(path.join(__dirname, '..', 'main', 'pages', 'theme.css'), 'utf8');

// The custom properties declared directly in one theme block (:root is dark; light overrides it).
const tokens = selector => {
    const start = theme.indexOf(`${selector} {`);
    assert.notEqual(start, -1, selector);
    const block = theme.slice(start, theme.indexOf('\n}', start));
    return Object.fromEntries([...block.matchAll(/(--[\w-]+):\s*(#[0-9a-fA-F]{6})\s*;/g)].map(match => [match[1], match[2]]));
};

// WCAG 2.2 relative luminance and contrast ratio (https://www.w3.org/TR/WCAG22/#dfn-contrast-ratio).
const luminance = hex => {
    const [r, g, b] = hex.slice(1).match(/../g).map(part => parseInt(part, 16) / 255)
        .map(channel => (channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
const contrast = (a, b) => {
    const [light, dark] = [luminance(a), luminance(b)].sort((x, y) => y - x);
    return (light + 0.05) / (dark + 0.05);
};

const dark = tokens(':root');
const themes = {dark, light: {...dark, ...tokens('html[data-theme="light"]')}};
const surfaces = ['--bg', '--surface', '--surface-hover', '--surface-raised'];

test('every text color in both themes reaches 4.5:1 on every page surface', () => {
    for (const [name, colors] of Object.entries(themes)) {
        const textTokens = Object.keys(colors).filter(token => /^--text(-|$)/.test(token));
        assert.ok(textTokens.includes('--text-faint'), name);

        const failures = textTokens.flatMap(token => surfaces
            .map(surface => [token, surface, contrast(colors[token], colors[surface])])
            .filter(([, , ratio]) => ratio < 4.5)
            .map(([text, surface, ratio]) => `${text} on ${surface}: ${ratio.toFixed(2)}`));
        assert.deepEqual(failures, [], name);
    }
});
