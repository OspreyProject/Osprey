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

globalThis.OspreyTheme = globalThis.OspreyTheme || (() => {
    const storageKey = 'darkMode';
    const mirrorKey = 'osprey_dark_mode';
    const api = globalThis.chrome ?? globalThis.browser;
    const root = document.documentElement;

    // Until the user picks a theme, pages follow the system color scheme. Without matchMedia
    // (or if it throws) they stay dark, as before.
    let systemScheme = null;

    try {
        systemScheme = globalThis.matchMedia?.('(prefers-color-scheme: dark)') ?? null;
    } catch {
        // ignored
    }

    const systemDarkMode = () => systemScheme ? Boolean(systemScheme.matches) : true;

    // True once a choice is known to be saved; only a saved choice is mirrored or overrides the system.
    let hasChoice = false;
    let currentDarkMode = systemDarkMode();

    const readMirror = () => {
        try {
            const stored = globalThis.localStorage?.getItem(mirrorKey);

            if (stored === '0') {
                return false;
            }

            if (stored === '1') {
                return true;
            }
        } catch {
            // ignored
        }
        return systemDarkMode();
    };

    const writeMirror = darkMode => {
        try {
            globalThis.localStorage?.setItem(mirrorKey, darkMode ? '1' : '0');
        } catch {
            // ignored
        }
    };

    // Earlier versions mirrored the default as well, which would pin it against the system scheme.
    const clearMirror = () => {
        try {
            globalThis.localStorage?.removeItem(mirrorKey);
        } catch {
            // ignored
        }
    };

    const applyAttribute = darkMode => {
        root.dataset.theme = darkMode ? 'dark' : 'light';
    };

    const apply = (darkMode, {persistMirror = true} = {}) => {
        currentDarkMode = Boolean(darkMode);
        applyAttribute(currentDarkMode);

        if (persistMirror) {
            writeMirror(currentDarkMode);
        }
    };

    apply(readMirror(), {persistMirror: false});

    const readStored = () => new Promise(resolve => {
        try {
            const result = api?.storage?.local?.get?.(storageKey);

            if (result && typeof result.then === 'function') {
                result.then(
                    data => resolve(data),
                    () => resolve(null),
                );
                return;
            }

            api?.storage?.local?.get?.(storageKey, data => resolve(data));
        } catch {
            resolve(null);
        }
    });

    const writeStored = darkMode => {
        try {
            const result = api?.storage?.local?.set?.({[storageKey]: darkMode});

            if (result && typeof result.catch === 'function') {
                result.catch(error => console.error('OspreyTheme failed to persist darkMode', error));
            }
        } catch (error) {
            console.error('OspreyTheme failed to persist darkMode', error);
        }
    };

    // A saved boolean is the user's choice; anything else (nothing saved, removed, malformed) means
    // follow the system scheme and keep no mirror.
    const applySaved = value => {
        if (typeof value === 'boolean') {
            hasChoice = true;
            apply(value);
            return;
        }

        hasChoice = false;
        apply(systemDarkMode(), {persistMirror: false});
        clearMirror();
    };

    // A failed read (null) says nothing about the choice, so the page keeps what the mirror showed.
    readStored().then(data => {
        if (data) {
            applySaved(data[storageKey]);
        }
    });

    const setDarkMode = darkMode => {
        hasChoice = true;
        apply(darkMode);
        writeStored(currentDarkMode);
    };

    try {
        systemScheme?.addEventListener?.('change', () => {
            if (!hasChoice) {
                apply(systemDarkMode(), {persistMirror: false});
            }
        });
    } catch {
        // ignored
    }

    const toggle = () => setDarkMode(!currentDarkMode);

    document.addEventListener('click', event => {
        const target = event.target;

        if (target && typeof target.closest === 'function' && target.closest('.theme-toggle')) {
            toggle();
        }
    });

    try {
        api?.storage?.onChanged?.addListener?.((changes, area) => {
            if (area === 'local' && changes && Object.hasOwn(changes, storageKey)) {
                applySaved(changes[storageKey].newValue);
            }
        });
    } catch {
        // ignored
    }

    return Object.freeze({
        isDarkMode: () => currentDarkMode,
        setDarkMode,
        toggle,
    });
})();
