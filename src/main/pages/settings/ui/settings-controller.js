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

globalThis.SettingsSingleton = globalThis.SettingsSingleton || (() => {
    const browserAPI = globalThis.OspreyBrowserAPI;
    const formHelpers = globalThis.OspreyFormHelpers;
    const providerList = globalThis.OspreyProviderList;
    const exclusionsPage = globalThis.OspreyExclusionsPage;
    const aboutPage = globalThis.OspreyAboutPage;
    const providerRuntimeFactory = globalThis.OspreyProviderRuntimeFactory;

    const defaultPage = 'providers';
    const welcomePagePath = 'pages/welcome/welcome-page.html';

    let cachedExtensionVersion = null;
    let boundWelcomeButton = null;
    let boundBannerHeading = null;
    let isInitialized = false;
    let activePage = defaultPage;
    let currentRuntime = null;

    const navButtons = new Map();

    function setTextById(id, text) {
        const element = document.getElementById(id);

        if (element !== null) {
            element.textContent = text;
        }
    }

    function setTextBySelector(selector, text) {
        const element = document.querySelector(selector);

        if (element !== null) {
            element.textContent = text;
        }
    }

    // The header title is one line centered between the logo and the header buttons. When it
    // does not fit (a narrow phone, a long translation), hide it rather than let it run under
    // them. Show it first so it can be measured, since a hidden heading has no width.
    function fitBannerTitle(heading) {
        heading.hidden = false;
        heading.hidden = heading.scrollWidth > heading.clientWidth;
    }

    function bindBannerTitleFit() {
        const heading = document.querySelector('.banner-heading');

        if (heading === null) {
            return;
        }

        fitBannerTitle(heading);

        // initFooter runs again after a dispose and re-initialize; keep one resize listener.
        if (heading !== boundBannerHeading) {
            boundBannerHeading = heading;
            globalThis.addEventListener('resize', () => fitBannerTitle(heading), {passive: true});
        }
    }

    function initFooter() {
        if (cachedExtensionVersion === null) {
            cachedExtensionVersion = browserAPI.api?.runtime.getManifest().version || '';
        }

        document.title = LangUtil.SETTINGS_TITLE;
        setTextById('version', cachedExtensionVersion);
        setTextBySelector('.bannerText', LangUtil.TITLE);
        bindBannerTitleFit();

        const themeToggle = document.getElementById('themeToggle');

        if (themeToggle !== null) {
            themeToggle.setAttribute('aria-label', LangUtil.THEME_TOGGLE_LABEL);
            themeToggle.setAttribute('title', LangUtil.THEME_TOGGLE_LABEL);
        }

        const welcomeButton = document.getElementById('welcomeButton');

        if (welcomeButton !== null) {
            welcomeButton.setAttribute('aria-label', LangUtil.WELCOME_BUTTON_LABEL);
            welcomeButton.setAttribute('title', LangUtil.WELCOME_BUTTON_LABEL);

            // initFooter runs again after a dispose and re-initialize; one click must still open one tab.
            if (welcomeButton !== boundWelcomeButton) {
                welcomeButton.addEventListener('click', openWelcomePage);
                boundWelcomeButton = welcomeButton;
            }
        }
    }

    // Opened the way the background opens it on install, so its Done button can close the tab.
    function openWelcomePage() {
        const url = browserAPI.safeRuntimeURL(welcomePagePath);

        browserAPI.tabsCreate({url, active: true}).catch(error => {
            console.error('Failed to open the welcome page', error);
            globalThis.open(url, '_blank', 'noopener');
        });
    }

    const navItems = () => [
        {
            page: 'providers',
            label: LangUtil.NAV_PROVIDERS
        },
        {
            page: 'exclusions',
            label: LangUtil.NAV_EXCLUSIONS
        },
        {
            page: 'about',
            label: LangUtil.NAV_ABOUT
        },
    ];

    function buildNav() {
        const nav = document.getElementById('settingsNav');

        if (!nav || navButtons.size > 0) {
            return;
        }

        const items = navItems();

        for (let i = 0, len = items.length; i < len; i++) {
            const item = items[i];

            const button = formHelpers.createElement('button', {
                type: 'button',
                className: 'nav-item',
                textContent: item.label,
                dataset: {page: item.page},
            });

            button.addEventListener('click', () => setActivePage(item.page));
            navButtons.set(item.page, button);
            nav.appendChild(button);
        }
    }

    // The open tab is kept in the address (#exclusions), so a reload or a link comes back to it.
    // Protection, the default, is the plain URL. replaceState adds no history entry per tab switch.
    function pageFromHash() {
        const page = globalThis.location?.hash.slice(1);
        return navItems().some(item => item.page === page) ? page : defaultPage;
    }

    function syncHash() {
        const location = globalThis.location;
        const hash = activePage === defaultPage ? '' : `#${activePage}`;

        if (location && location.hash !== hash) {
            globalThis.history.replaceState(globalThis.history.state, '', hash || location.pathname + location.search);
        }
    }

    const onHashChange = () => setActivePage(pageFromHash());

    function syncNavState() {
        for (const [page, button] of navButtons.entries()) {
            const isActive = page === activePage;
            button.classList.toggle('active', isActive);
            // The open tab is the current page of this navigation, not a pressed toggle that a second
            // press would release. "false" is not exposed to assistive technology.
            button.setAttribute('aria-current', isActive ? 'page' : 'false');
        }
        syncHash();
    }

    function syncPageVisibility() {
        const pages = document.querySelectorAll('.settings-page');

        for (let i = 0, len = pages.length; i < len; i++) {
            const pageElement = pages[i];
            pageElement.hidden = pageElement.dataset.page !== activePage;
        }
    }

    // HideProviderControls hides the Providers page (provider toggles, keys, resets) and the Backup and
    // reset section on About (import, export, reset all), matching the popup, which closes itself
    // under the same policy.
    const providerControlsHidden = () => Boolean(currentRuntime?.effectiveState?.app?.hideProviderControls);

    function syncProviderControlsPolicy() {
        const hidden = providerControlsHidden();
        const button = navButtons.get('providers');

        if (button && button.hidden !== hidden) {
            button.hidden = hidden;
        }

        if (hidden && activePage === 'providers') {
            activePage = 'exclusions';
            syncNavState();
            syncPageVisibility();
        }
    }

    function renderActivePage() {
        // About renders at once; its Backup and reset section appears once the runtime is known.
        if (activePage === 'about') {
            aboutPage?.render(currentRuntime);
            return;
        }

        if (!currentRuntime) {
            return;
        }

        if (activePage === 'exclusions') {
            exclusionsPage?.render(currentRuntime).then(() => {
                // ignored
            });
        } else if (!providerControlsHidden()) {
            providerList.render(currentRuntime.effectiveState, currentRuntime);
        }
    }

    function setActivePage(page) {
        // A refused page (one policy hides) leaves the open page, and the address back on it.
        if (!navButtons.has(page) || (page === 'providers' && providerControlsHidden())) {
            syncHash();
            return;
        }

        activePage = page;
        syncNavState();
        syncPageVisibility();
        renderActivePage();
    }

    const onRefreshError = error => {
        console.error('SettingsPage: failed to refresh state', error);
    };

    const onInitError = error => {
        console.error('SettingsPage: initialization failed', error);
    };

    let refreshSequence = 0;

    const refresh = async () => {
        const sequence = ++refreshSequence;

        try {
            // A change event can arrive before storage.onChanged invalidates the cached runtime,
            // and nothing re-renders later, so always build from the saved state.
            const runtime = await providerRuntimeFactory.createRuntime({fresh: true});

            // A newer refresh has started, so this result may already be stale.
            if (sequence !== refreshSequence) {
                return;
            }

            currentRuntime = runtime;
            syncProviderControlsPolicy();
            renderActivePage();
        } catch (error) {
            onRefreshError(error);
        }
    };

    function initialize() {
        if (isInitialized) {
            return;
        }

        isInitialized = true;
        activePage = pageFromHash();
        buildNav();
        syncNavState();
        syncPageVisibility();
        document.addEventListener('osprey:settings-changed', refresh);
        globalThis.addEventListener?.('hashchange', onHashChange);

        refresh().then(initFooter).catch(onInitError);
    }

    function dispose() {
        if (!isInitialized) {
            return;
        }

        document.removeEventListener('osprey:settings-changed', refresh);
        globalThis.removeEventListener?.('hashchange', onHashChange);
        isInitialized = false;
    }

    return Object.freeze({
        initialize,
        dispose,
    });
})();
