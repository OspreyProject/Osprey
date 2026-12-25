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

globalThis.PopupSingleton = globalThis.PopupSingleton || (() => {
    const browserAPI = globalThis.OspreyBrowserAPI;
    const providerStateStore = globalThis.OspreyProviderStateStore;

    let isInitialized = false;

    const setText = (element, value) => {
        if (element !== null) {
            element.textContent = value;
        }
    };

    const parseHttpsUrl = value => {
        if (typeof value !== 'string' || value.length === 0) {
            return null;
        }

        const trimmed = value.trim();

        if (!trimmed.startsWith('http:') && !trimmed.startsWith('https:')) {
            return null;
        }

        try {
            const parsed = new URL(trimmed);
            /* c8 ignore next -- http(s) URLs with an empty host fail to parse, so a parsed one always has a hostname */
            return parsed.hostname ? parsed.toString() : null;
        } catch {
            return null;
        }
    };

    const isValidLogoSrc = value => typeof value === 'string' &&
        (value.startsWith('data:image/') || parseHttpsUrl(value) !== null);

    const applyBranding = (logo, bannerText, state) => {
        const app = state && typeof state === 'object' ? state.app : null;

        if (!app) {
            return;
        }

        const productName = typeof app.brandName === 'string' ? app.brandName.trim() : '';

        if (productName) {
            setText(bannerText, productName);

            if (logo !== null) {
                logo.alt = productName;
            }
        }

        if (isValidLogoSrc(app.brandLogoUrl) && logo !== null) {
            logo.src = app.brandLogoUrl;
        }

        const bannerLink = document.getElementById('bannerLink');
        const supportUrl = parseHttpsUrl(app.supportUrl);

        if (bannerLink !== null && supportUrl !== null) {
            bannerLink.setAttribute('href', supportUrl);
        }
    };

    const initialize = state => {
        if (isInitialized) {
            return;
        }

        isInitialized = true;

        const logo = document.getElementById('logo');
        const bannerText = document.querySelector('.bannerText');
        const statusIcon = document.getElementById('statusIcon');
        const statusHeading = document.getElementById('statusHeading');
        const providerCount = document.getElementById('providerCount');
        const settingsButton = document.getElementById('settingsButton');

        document.title = LangUtil.TITLE;
        setText(bannerText, LangUtil.TITLE);

        LangUtil.applyLogoAlt(logo);
        applyBranding(logo, bannerText, state);

        if (settingsButton !== null) {
            settingsButton.textContent = LangUtil.OPEN_SETTINGS;
            settingsButton.onclick = onSettingsButtonClick;
        }

        const noProvidersText = LangUtil.STATUS_HEADING_NO_PROVIDERS;
        const enabledCount = providerStateStore.countEnabledProviders(state);
        const total = providerStateStore.countTotalProviders();
        const noProviders = enabledCount === 0;

        if (statusIcon !== null) {
            statusIcon.src = noProviders ? '../../assets/misc/warning.avif' : '../../assets/misc/checkmark.avif';
            statusIcon.alt = noProviders ? noProvidersText : LangUtil.STATUS_ICON_ALT_PROTECTED;
        }

        setText(statusHeading, noProviders ? noProvidersText : LangUtil.STATUS_HEADING_ON);

        // Named placeholders let each locale put the enabled and total counts in its own order.
        setText(providerCount, LangUtil.format('providersEnabledCount', [String(enabledCount), String(total)]));

        // With no provider on, the heading already says nothing is checked.
        if (!noProviders) {
            showSiteStatus(document.getElementById('siteStatus'));
        }
    };

    // A site Osprey checks as usual ('checked') gets no line, since the heading already says
    // protection is on; only the exceptions are worth a line.
    const siteStatusText = Object.freeze({
        'excluded': () => LangUtil.SITE_STATUS_EXCLUDED,
        'admin-allowed': () => LangUtil.SITE_STATUS_ADMIN_ALLOWED,
        'internal': () => LangUtil.SITE_STATUS_INTERNAL,
        'unsupported': () => LangUtil.SITE_STATUS_UNSUPPORTED,
        'blocked': () => LangUtil.SITE_STATUS_BLOCKED,
    });

    // Says how Osprey treats the site in the current tab. The line stays hidden and empty until
    // the background answers, and when it cannot tell, rather than guessing.
    const showSiteStatus = line => {
        if (line === null) {
            return;
        }

        line.hidden = true;
        line.textContent = '';

        browserAPI.tabsQuery({active: true, currentWindow: true})
            .then(tabs => {
                const url = tabs?.[0]?.url;

                if (typeof url !== 'string' || url.length === 0) {
                    return null;
                }
                return browserAPI.runtimeSendMessage({messageType: globalThis.OspreyMessageBus.Messages.GET_SITE_STATUS, url});
            })
            .then(response => {
                const text = response?.ok === true && Object.hasOwn(siteStatusText, response.status) ?
                    siteStatusText[response.status]() : '';

                if (text) {
                    line.textContent = text;
                    line.hidden = false;
                }
            })
            .catch(error => {
                console.warn('PopupSingleton could not read the current site status', error);
            });
    };

    // Chrome and Edge close the popup when the settings tab takes focus, but Firefox leaves it
    // open over the new tab, so close it once the page has opened. On failure it stays open.
    const onSettingsButtonClick = () => {
        browserAPI.runtimeOpenOptionsPage().then(closePopup, onSettingsError);
    };

    const closePopup = () => {
        if (typeof globalThis.close === 'function') {
            globalThis.close();
        }
    };

    const onSettingsError = error => {
        console.error('PopupSingleton failed to open the settings page', error);
    };

    return Object.freeze({
        initialize,
    });
})();

(() => {
    const providerStateStore = globalThis.OspreyProviderStateStore;
    const policyService = globalThis.OspreyPolicyService;
    const popupSingleton = globalThis.PopupSingleton;

    const boot = () => {
        providerStateStore.getState()
            .then(state => policyService.applyToState(state))
            .then(result => processStateAndBoot(result.effectiveState))
            .catch(handleBootFallback);
    };

    const processStateAndBoot = state => {
        if (state !== null && typeof state === 'object' && state.app?.hideProviderControls) {
            if (typeof globalThis.close === 'function') {
                globalThis.close();
            }
        } else if (popupSingleton) {
            popupSingleton.initialize(state);
        }
    };

    const handleBootFallback = error => {
        console.warn('PopupPage failed to load settings before initialization; continuing with fallback boot path', error);

        if (popupSingleton) {
            popupSingleton.initialize(null);
        }
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', boot, {once: true});
    } else {
        boot();
    }
})();
