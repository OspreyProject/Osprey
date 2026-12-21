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

globalThis.OspreyProviderList = (() => {
    const formHelpers = globalThis.OspreyFormHelpers;
    const providerCard = globalThis.OspreyProviderCard;
    const providerCatalog = globalThis.OspreyProviderCatalog;
    const providerStateStore = globalThis.OspreyProviderStateStore;
    const toast = globalThis.OspreyToast;

    const defaultProviderState = Object.freeze({
        enabled: false,
        apiKey: '',
    });

    let cachedContainer = null;
    let isEventDelegationBound = false;

    const emitSettingsChanged = () => document.dispatchEvent(new CustomEvent('osprey:settings-changed'));

    function runStoreAction(promise, successMessage, errorMessage, successIsError = false) {
        return promise.then(() => {
            toast.show(successMessage, successIsError);
            emitSettingsChanged();
        }).catch(error => {
            console.error(errorMessage, error);
            toast.show(LangUtil.TOAST_FAILED_TO_SAVE, true);
        });
    }

    function handleDelegatedAction(event) {
        const target = event.target;

        if (target.disabled || !target.classList.contains('reset-btn')) {
            return;
        }

        if (target.id === 'resetDefaultProvidersBtn') {
            runStoreAction(
                providerStateStore.resetDefaultProviders(),
                LangUtil.TOAST_DEFAULT_PROVIDERS_RESTORED,
                'ProviderList failed to reset default providers',
            );
        }
    }

    function createMasterDisableRow(state, runtime) {
        const isDisabledAll = Boolean(state?.app?.disableAllProviders);
        const locked = Boolean(runtime?.effectiveState?.app?.lockProviderSettings);

        const row = formHelpers.createElement('div', {
            className: 'master-disable-row',
        });

        const label = formHelpers.createElement('span', {
            className: 'master-disable-label',
            textContent: LangUtil.MASTER_DISABLE_ALL,
        });

        const toggle = formHelpers.createElement('span', {
            className: isDisabledAll ? 'toggle-switch on' : 'toggle-switch off',
            role: 'switch',
            ariaChecked: isDisabledAll,
            tabIndex: locked ? -1 : 0,
            ariaLabel: LangUtil.MASTER_DISABLE_ALL,
        });

        if (locked) {
            toggle.classList.add('disabled');
            toggle.setAttribute('aria-disabled', 'true');
        }

        const activate = () => {
            if (locked) {
                return;
            }

            const next = !toggle.classList.contains('on');

            runStoreAction(
                providerStateStore.setDisableAllProviders(next),
                next ? LangUtil.TOAST_ALL_PROVIDERS_DISABLED : LangUtil.TOAST_ALL_PROVIDERS_ENABLED,
                'ProviderList failed to update disable-all state',
                next,
            );
        };

        toggle.addEventListener('click', activate);

        toggle.addEventListener('keydown', event => {
            if (event.key === 'Enter' || event.key === ' ') {
                event.preventDefault();
                activate();
            }
        });

        row.append(label, toggle);
        return row;
    }

    function createSection(title, description, items, extraHeaderControl = null, legend = null) {
        const section = formHelpers.createElement('div', {
            className: 'provider-section',
        });

        section.appendChild(extraHeaderControl || formHelpers.createElement('h2', {
            className: 'section-label providers-label',
            textContent: title,
        }));

        section.appendChild(formHelpers.createElement('p', {
            className: 'section-description',
            textContent: description,
        }));

        if (legend) {
            section.appendChild(legend);
        }

        const inner = formHelpers.createElement('div', {
            className: 'provider-list-inner',
        });

        for (let i = 0, len = items.length; i < len; i++) {
            inner.appendChild(items[i]);
        }

        section.appendChild(inner);

        return {
            section,
            inner,
        };
    }

    // Says what the shield and star badges mean without hovering or focusing one (touch has neither),
    // in the same words as their tooltips (provider-card.js buildIndicators). Only badges a card shows.
    const legendBadges = [
        {tag: 'proxy', className: 'proxy-badge', text: () => LangUtil.INDICATOR_IP_HIDDEN},
        {tag: 'partner', className: 'partner-badge', text: () => LangUtil.INDICATOR_PARTNER},
    ];

    function createBadgeLegend(definitions) {
        const items = [];

        for (const badge of legendBadges) {
            if (definitions.some(def => Array.isArray(def.tags) && def.tags.includes(badge.tag))) {
                items.push(formHelpers.createElement('p', {className: 'badge-legend-item'},
                    formHelpers.createElement('span', {
                        className: `legend-icon ${badge.className}`,
                        attributes: {'aria-hidden': 'true'},
                    }),
                    formHelpers.createElement('span', {textContent: badge.text()})));
            }
        }
        return items.length > 0 ? formHelpers.createElement('div', {className: 'badge-legend'}, items) : null;
    }

    // The disable-all switch and the reset that belongs to this tab. Turning off every provider is
    // rare and costly, so it comes after the list rather than as the first control on the page.
    // Export, Import, and Reset All act on every setting, so they live on the About tab (about-page.js).
    function createResetFooter(state, runtime = null) {
        const footer = formHelpers.createElement('div', {
            className: 'reset-footer',
        });

        footer.appendChild(createMasterDisableRow(state, runtime));

        const appState = runtime?.effectiveState?.app;
        const resetProvidersDisabled = Boolean(appState?.disableSettingsReset || appState?.lockProviderSettings);

        const resetRow = formHelpers.createElement('div', {
            className: 'reset-footer-row',
        });

        const resetProvidersButton = formHelpers.createElement('button', {
            id: 'resetDefaultProvidersBtn',
            type: 'button',
            className: 'reset-btn reset-providers-btn',
            textContent: LangUtil.RESET_DEFAULT_PROVIDERS,
            disabled: resetProvidersDisabled,
        });

        resetRow.append(resetProvidersButton);
        footer.append(resetRow);
        return footer;
    }

    // Every settings action renders the list again from the saved state, since a reset, import, or
    // disable-all can change any card. The cards the user opened and the control they were using are
    // carried over: cards by provider id, the control by its position in its card or in the list.
    const childIndex = element => Array.prototype.indexOf.call(element.parentNode.children, element);

    const firstClass = element => String(element.className).split(' ')[0];

    function findCard(container, id) {
        for (const item of container.querySelectorAll('.provider-item')) {
            if (item.dataset.id === id) {
                return item;
            }
        }
        return null;
    }

    function captureViewState(container) {
        const expandedIds = new Set();

        for (const item of container.querySelectorAll('.provider-item')) {
            if (item.classList.contains('expanded')) {
                expandedIds.add(item.dataset.id);
            }
        }

        const active = document.activeElement;
        let focus = null;

        if (active && active !== container && container.contains(active)) {
            const item = active.closest('.provider-item');
            const scope = item || container;
            const path = [];

            for (let node = active; node !== scope; node = node.parentNode) {
                path.unshift(childIndex(node));
            }

            focus = {id: item ? item.dataset.id : null, path, tagName: active.tagName, className: firstClass(active)};
        }
        return {expandedIds, focus};
    }

    function restoreFocus(container, focus) {
        const scope = focus.id === null ? container : findCard(container, focus.id);

        if (!scope) {
            return;
        }

        let target = scope;

        for (const index of focus.path) {
            target = target?.children[index];
        }

        if (target && target.tagName === focus.tagName && firstClass(target) === focus.className) {
            target.focus();
        }

        // A control that cannot take focus now (Apply, disabled once saved) leaves it on its card.
        if (document.activeElement !== target && focus.id !== null) {
            const expandButton = scope.querySelector('.expand-arrow');

            if (expandButton && !expandButton.disabled) {
                expandButton.focus();
            }
        }
    }

    function restoreViewState(container, {expandedIds, focus}) {
        for (const item of container.querySelectorAll('.provider-item')) {
            const expandButton = item.querySelector('.expand-arrow');

            // A card the new state no longer lets expand (disable-all, commercial disable) stays closed.
            if (expandedIds.has(item.dataset.id) && expandButton && !expandButton.disabled) {
                item.classList.add('expanded');
                expandButton.setAttribute('aria-expanded', 'true');
            }
        }

        if (focus) {
            restoreFocus(container, focus);
        }
    }

    function render(state, runtime = null) {
        let container = cachedContainer;

        if (!container?.isConnected) {
            container = document.getElementById('providerList');
            cachedContainer = container;
            isEventDelegationBound = false;
        }

        if (!container) {
            console.warn("'providerList' not found in SettingsPage DOM.");
            return;
        }

        if (!isEventDelegationBound) {
            container.addEventListener('click', handleDelegatedAction);
            isEventDelegationBound = true;
        }

        const definitions = providerCatalog.getAllDefinitions();
        const providersState = state.providers;

        const builtIns = [];

        for (let i = 0, len = definitions.length; i < len; i++) {
            const def = definitions[i];

            if (def.kind === 'proxy_builtin' || def.kind === 'direct_static') {
                builtIns.push(def);
            }
        }

        const fragment = document.createDocumentFragment();
        const masterDisabled = Boolean(state.app?.disableAllProviders);

        const builtInLength = builtIns.length;
        const builtInItems = Array.from({length: builtInLength});

        for (let i = 0; i < builtInLength; i++) {
            const def = builtIns[i];
            const pState = providersState?.[def.id] || defaultProviderState;
            builtInItems[i] = providerCard.buildProviderCard(def, pState, runtime);
        }

        const builtInSection = createSection(
            LangUtil.PROVIDERS_SECTION,
            // blocking-service.js getBlockingThreshold: two flags, or one when fewer than four enabled providers check that threat.
            LangUtil.PROVIDERS_THRESHOLD_NOTE,
            builtInItems,
            null,
            createBadgeLegend(builtIns),
        );

        if (masterDisabled) {
            builtInSection.inner.classList.add('providers-locked');
        }

        fragment.appendChild(builtInSection.section);

        fragment.appendChild(createResetFooter(state, runtime));

        const viewState = captureViewState(container);
        container.replaceChildren(fragment);
        restoreViewState(container, viewState);
    }

    return Object.freeze({
        render,
    });
})();
