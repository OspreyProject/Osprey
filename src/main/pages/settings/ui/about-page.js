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

globalThis.OspreyAboutPage = (() => {
    const browserAPI = globalThis.OspreyBrowserAPI;
    const formHelpers = globalThis.OspreyFormHelpers;

    const links = Object.freeze([
        {
            labelKey: 'aboutChangelog',
            url: 'https://github.com/OspreyProject/Osprey/releases',
        },
        {
            labelKey: 'aboutGithub',
            url: 'https://github.com/OspreyProject/Osprey',
        },
        {
            labelKey: 'aboutWebsite',
            url: 'https://osprey.ac',
        },
        {
            labelKey: 'aboutPrivacy',
            url: 'https://osprey.ac/privacy',
        },
        {
            labelKey: 'aboutTerms',
            url: 'https://osprey.ac/terms',
        },
    ]);

    let cachedContainer = null;

    const resolveContainer = () => {
        if (!cachedContainer?.isConnected) {
            cachedContainer = document.getElementById('aboutList');
        }
        return cachedContainer;
    };

    const getVersion = () => {
        try {
            return browserAPI.api?.runtime.getManifest().version || '';
        } catch (error) {
            console.error('AboutPage failed to read the extension version', error);
            return '';
        }
    };

    const buildInfo = () => formHelpers.createElement('div', {
            className: 'about-info',
        },

        formHelpers.createElement('p', {
            className: 'about-app-name',
            textContent: LangUtil.TITLE,
        }),

        formHelpers.createElement('p', {
            className: 'about-meta',
            textContent: LangUtil.format('aboutVersion', [getVersion()]),
        }),

        formHelpers.createElement('p', {
            className: 'about-meta about-meta-spaced',
            textContent: LangUtil.ABOUT_LICENSE_NOTICE,
        }),

        formHelpers.createElement('p', {
            className: 'about-meta',
            textContent: LangUtil.ABOUT_COPYRIGHT_NOTICE,
        }),
    );

    const buildLinks = () => {
        const wrap = formHelpers.createElement('div', {
            className: 'about-links'
        });

        for (let i = 0, len = links.length; i < len; i++) {
            const link = links[i];

            wrap.appendChild(formHelpers.createElement('a', {
                className: 'about-link',
                href: link.url,
                target: '_blank',
                rel: 'noopener noreferrer',
                textContent: LangUtil.format(link.labelKey),
            }));
        }
        return wrap;
    };

    // Export, Import, and Reset All act on every setting, so they live here rather than after the
    // provider list. HideProviderControls hides them, as it hid them with the Protection page, and
    // they wait for the runtime so Import and Reset All never show unlocked before the policy is read.
    const buildBackupSection = runtime => {
        const importExportPage = globalThis.OspreyImportExportPage;

        if (!runtime || !importExportPage || runtime.effectiveState?.app?.hideProviderControls) {
            return null;
        }

        return formHelpers.createElement('div', {
                className: 'settings-section',
            },

            formHelpers.createElement('h2', {
                className: 'section-label',
                textContent: LangUtil.BACKUP_AND_RESET_LABEL,
            }),

            formHelpers.createElement('div', {
                    className: 'settings-card backup',
                },

                importExportPage.buildControls(runtime)));
    };

    // An import or reset renders the page again; keep a keyboard user on the control they used.
    const focusedControlId = container => {
        const active = document.activeElement;
        return active?.id && container.querySelector(`#${active.id}`) === active ? active.id : null;
    };

    const restoreFocus = (container, id) => {
        const target = id ? container.querySelector(`#${id}`) : null;

        if (target && !target.disabled) {
            target.focus();
        }
    };

    const render = (runtime = null) => {
        const container = resolveContainer();

        if (!container) {
            console.warn("'aboutList' not found in SettingsPage DOM.");
            return;
        }

        const label = formHelpers.createElement('h2', {
            className: 'section-label',
            textContent: LangUtil.ABOUT_LABEL,
        });

        const divider = formHelpers.createElement('div', {
            className: 'settings-card-divider',
        });

        const card = formHelpers.createElement('div', {
                className: 'settings-card about',
            },

            buildInfo(),
            divider,
            buildLinks());

        const section = formHelpers.createElement('div', {
                className: 'settings-section',
            },

            label,
            card);

        const focusedId = focusedControlId(container);
        const backupSection = buildBackupSection(runtime);

        if (backupSection) {
            container.replaceChildren(section, backupSection);
        } else {
            container.replaceChildren(section);
        }

        restoreFocus(container, focusedId);
    };

    return Object.freeze({
        render,
    });
})();
