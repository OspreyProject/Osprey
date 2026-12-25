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

globalThis.OspreyProviderCard = (() => {
    const formHelpers = globalThis.OspreyFormHelpers;
    const providerCatalog = globalThis.OspreyProviderCatalog;
    const providerStateStore = globalThis.OspreyProviderStateStore;
    const browserAPI = globalThis.OspreyBrowserAPI;
    const toast = globalThis.OspreyToast;

    const clickString = 'click';
    const keydownString = 'keydown';
    const enterString = 'Enter';
    const spaceString = ' ';
    const onString = 'on';
    const offString = 'off';

    const maxLogoCacheSize = 100;
    const logoUrlCache = new Map();
    const headerContextMap = new WeakMap();

    const passiveListenerOptions = {passive: true};
    const captureListenerOptions = {capture: false};

    const sanitizeExternalUrl = rawUrl => {
        const raw = String(rawUrl ?? '').trim();

        if (!raw) {
            return '';
        }

        try {
            const parsed = new URL(raw, document.baseURI);

            if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
                return parsed.toString();
            }
        } catch {
            // ignored
        }
        return '';
    };

    const openExternalUrl = (url, providerId) => {
        if (browserAPI?.tabsCreate) {
            browserAPI.tabsCreate({url}).catch(error => {
                console.error(`ProviderCard failed to open external URL via browserAPI for provider '${providerId || 'unknown'}'`, error);
                globalThis.open(url, '_blank', 'noopener');
            });
        } else {
            globalThis.open(url, '_blank', 'noopener');
        }
    };

    const createExternalLinkText = (rawUrl, label, className, providerId, accessibleName, titleText) => {
        const safeUrl = sanitizeExternalUrl(rawUrl);

        if (!safeUrl) {
            return null;
        }

        const linkProps = {
            className,
            textContent: label,
            role: 'link',
            tabIndex: 0,
        };

        if (accessibleName) {
            linkProps.ariaLabel = accessibleName;
        }

        if (titleText) {
            linkProps.title = titleText;
        }

        const link = formHelpers.createElement('div', linkProps);

        const open = () => openExternalUrl(safeUrl, providerId);

        link.addEventListener(clickString, event => {
            event.preventDefault();
            event.stopPropagation();
            open();
        }, captureListenerOptions);

        link.addEventListener(keydownString, event => {
            if (event.key === enterString || event.key === spaceString) {
                event.preventDefault();
                event.stopPropagation();
                open();
            }
        }, captureListenerOptions);
        return link;
    };

    function isItemEnabled(header) {
        const toggle = header.querySelector('.toggle-switch');
        return toggle ? toggle.classList.contains(onString) : true;
    }

    function isExpandGatedOnEnabled(item) {
        return item.dataset.expandGate === 'enabled';
    }

    function setItemExpandable(item, isEnabled) {
        const expandable = isExpandGatedOnEnabled(item) ? isEnabled : true;
        const expandButton = item.querySelector('.expand-arrow');

        if (!expandable) {
            item.classList.remove('expanded');
        }

        // The arrow stays in place when the card cannot expand, so the row does not shift.
        if (expandButton) {
            expandButton.disabled = !expandable;

            if (!expandable) {
                expandButton.setAttribute('aria-expanded', 'false');
            }
        }
    }

    function onHeaderClick(event) {
        if (event.target.closest('.provider-toggle-wrap')) {
            return;
        }

        const header = event.currentTarget;
        const currentItem = headerContextMap.get(header);

        /* c8 ignore next 3 -- the listener is only added to headers just stored in headerContextMap, which never removes them */
        if (!currentItem) {
            return;
        }

        if (isExpandGatedOnEnabled(currentItem) && !isItemEnabled(header)) {
            setItemExpandable(currentItem, false);
            return;
        }

        const expanded = currentItem.classList.toggle('expanded');
        const expandButton = header.querySelector('.expand-arrow');

        if (expandButton) {
            expandButton.setAttribute('aria-expanded', String(expanded));
        }
    }

    const createDiv = (className, ...children) => formHelpers.createElement('div', {className}, ...children);

    const createFallbackLogo = () => formHelpers.createElement('span', {
        className: 'provider-logo-fallback',
        attributes: {
            'aria-hidden': 'true',
        },
    });

    function setActionButtonState(button, isActive, activeClassName) {
        button.disabled = !isActive;
        button.classList.toggle(activeClassName, isActive);
    }

    function cacheLogoUrl(source, urlString) {
        logoUrlCache.set(source, urlString);

        if (logoUrlCache.size > maxLogoCacheSize) {
            logoUrlCache.delete(logoUrlCache.keys().next().value);
        }
    }

    function createProviderLogo(name, logoUrl) {
        const safeName = formHelpers.normalizeProviderName(name) || LangUtil.PROVIDER_NAME_FALLBACK;
        /* c8 ignore next -- logoUrl comes from providerCatalog.resolveIconUrl, which always returns a string */
        const source = String(logoUrl ?? '').trim();

        if (!source) {
            return createFallbackLogo();
        }

        if (logoUrlCache.has(source)) {
            const cachedResult = logoUrlCache.get(source);

            logoUrlCache.delete(source);
            logoUrlCache.set(source, cachedResult);

            if (cachedResult === null) {
                return createFallbackLogo();
            }

            return formHelpers.createElement('img', {
                className: 'provider-logo',
                src: cachedResult,
                alt: LangUtil.format('providerLogoAlt', safeName),
                attributes: {
                    loading: 'lazy',
                    decoding: 'async',
                    referrerpolicy: 'no-referrer',
                },
            });
        }

        try {
            const parsed = new URL(source, document.baseURI);
            const protocol = parsed.protocol;
            const ok = protocol === 'https:' || protocol === 'chrome-extension:' || protocol === 'moz-extension:' || protocol === 'data:';

            if (!ok) {
                throw new Error('Unsupported logo protocol');
            }

            const urlString = parsed.toString();
            cacheLogoUrl(source, urlString);

            return formHelpers.createElement('img', {
                className: 'provider-logo',
                src: urlString,
                alt: LangUtil.format('providerLogoAlt', safeName),
                attributes: {
                    loading: 'lazy',
                    decoding: 'async',
                    referrerpolicy: 'no-referrer',
                },
            });
        } catch {
            cacheLogoUrl(source, null);
            return createFallbackLogo();
        }
    }

    function createIndicator(className, label, tooltip) {
        return formHelpers.createElement('span', {
            className,
            role: 'img',
            tabIndex: 0,
            ariaLabel: label,
            attributes: {
                'data-tooltip': tooltip,
            },
        });
    }

    function buildIndicators(definition) {
        const indicators = [];
        const tags = definition.tags;

        if (Array.isArray(tags)) {
            if (tags.includes('proxy')) {
                indicators.push(createIndicator('proxy-badge',
                    LangUtil.INDICATOR_IP_HIDDEN, LangUtil.INDICATOR_IP_HIDDEN));
            }

            if (tags.includes('partner')) {
                indicators.push(createIndicator('provider-badge partner-badge',
                    LangUtil.INDICATOR_PARTNER, LangUtil.INDICATOR_PARTNER));
            }
        }
        return indicators;
    }

    function createHeaderToggle(isEnabled, providerName) {
        return formHelpers.createElement('span', {
            className: isEnabled ? 'toggle-switch on' : 'toggle-switch off',
            role: 'switch',
            ariaChecked: isEnabled,
            tabIndex: 0,
            ariaLabel: providerName,
        });
    }

    function createProviderHeader(definition, iconUrl, isEnabled, indicators = []) {
        const header = createDiv('provider-header');
        const providerName = formHelpers.normalizeProviderName(definition.displayName) || 'Unnamed Provider';
        const toggleSwitch = createHeaderToggle(isEnabled, providerName);

        const expandButton = formHelpers.createElement('button', {
            type: 'button',
            className: 'expand-arrow',
            // Not the provider name alone: the switch beside it already has that name.
            ariaLabel: LangUtil.format('providerOptionsLabel', [providerName]),
            attributes: {
                'aria-expanded': 'false',
            },
        }, formHelpers.createElement('span', {
            className: 'expand-arrow-glyph',
            textContent: '▼',
            attributes: {
                'aria-hidden': 'true',
            },
        }));

        header.append(
            createProviderLogo(definition.displayName, iconUrl),

            formHelpers.createElement('span', {
                className: 'provider-name',
                textContent: providerName,
            }),

            ...indicators,
            createDiv('provider-toggle-wrap', toggleSwitch),

            expandButton,
        );
        return {header, toggleSwitch};
    }

    function setToggleVisualState(toggleSwitch, isOn) {
        toggleSwitch.classList.toggle(onString, isOn);
        toggleSwitch.classList.toggle(offString, !isOn);
        toggleSwitch.setAttribute('aria-checked', isOn ? 'true' : 'false');
    }

    function wireProviderInteractions(item, header, toggleSwitch, providerId, options = {}) {
        const requiresApiKey = options.requiresApiKey === true;
        const getApiKey = options.getApiKey || null;
        const onStateChanged = options.onStateChanged || null;
        const disabled = options.disabled === true;

        headerContextMap.set(header, item);
        header.addEventListener(clickString, onHeaderClick, captureListenerOptions);

        const handleToggleClick = () => {
            if (disabled) {
                return;
            }

            const wasEnabled = toggleSwitch.classList.contains(onString);
            const nextState = !wasEnabled;

            if (nextState && requiresApiKey && getApiKey) {
                const key = getApiKey();

                if (!key?.trim()) {
                    toast.show(LangUtil.TOAST_SAVE_API_KEY_FIRST, true);
                    setToggleVisualState(toggleSwitch, false);
                    setItemExpandable(item, false);
                    return;
                }
            }

            setToggleVisualState(toggleSwitch, nextState);
            setItemExpandable(item, nextState);

            providerStateStore.setProviderEnabled(providerId, nextState)
                .then(() => {
                    /* c8 ignore next 3 -- no caller passes onStateChanged (createBuiltInCard and createDirectProviderCard omit it) */
                    if (onStateChanged) {
                        onStateChanged();
                    }
                })
                .catch(error => {
                    console.error(`ProviderCard failed to persist enabled state for provider '${providerId}'`, error);
                    setToggleVisualState(toggleSwitch, wasEnabled);
                    setItemExpandable(item, wasEnabled);
                    toast.show(LangUtil.TOAST_FAILED_TO_UPDATE_STATE, true);
                });
        };

        if (disabled) {
            toggleSwitch.tabIndex = -1;
            toggleSwitch.setAttribute('aria-disabled', 'true');
            toggleSwitch.classList.add('disabled');
        }

        toggleSwitch.addEventListener(clickString, event => {
            event.stopPropagation();
            handleToggleClick();
        }, captureListenerOptions);

        toggleSwitch.addEventListener(keydownString, event => {
            if (event.key === enterString || event.key === spaceString) {
                event.preventDefault();
                event.stopPropagation();
                handleToggleClick();
            }
        }, captureListenerOptions);
    }

    // Option help, as in the Osprey console's field help (ConsoleLayout.astro): a "?" button beside the
    // option's label opens its explanation in a tooltip under the row. The tooltip opens once the
    // pointer rests on the button, or at once when the button is focused or clicked; stays open while
    // the pointer moves onto it; and closes on Escape, on the pointer leaving the button and tooltip,
    // or when the button loses focus.
    const HELP_HOVER_OPEN_MS = 300;
    const openHelp = new Map();
    let helpEscapeInstalled = false;

    function showHelp(help, tip, open) {
        tip.hidden = !open;

        // The tooltip's arrow points at the button's center, measured from inside the open
        // tooltip's left border, which is where the arrow's left offset starts.
        if (open) {
            const helpBox = help.getBoundingClientRect();
            const inner = tip.getBoundingClientRect().left + (Number.parseFloat(getComputedStyle(tip).borderLeftWidth) || 0);
            tip.style.setProperty('--tip-arrow-x', `${helpBox.left + helpBox.width / 2 - inner}px`);
            openHelp.set(help, tip);
        } else {
            openHelp.delete(help);
        }
        help.setAttribute('aria-expanded', String(open));
    }

    // One listener for every card: Escape closes whichever tooltips are open.
    function installHelpEscape() {
        if (helpEscapeInstalled) {
            return;
        }

        helpEscapeInstalled = true;
        document.addEventListener(keydownString, event => {
            if (event.key === 'Escape') {
                for (const [help, tip] of [...openHelp]) {
                    showHelp(help, tip, false);
                }
            }
        });
    }

    function createOptionHelp(labelText, tip) {
        const help = formHelpers.createElement('button', {
            type: 'button',
            className: 'field-help',
            ariaLabel: LangUtil.format('optionHelpLabel', [labelText.textContent]),
            attributes: {'aria-controls': tip.id, 'aria-expanded': 'false'},
        });

        // A pointer has to rest on the button before its tooltip opens, so one that only passes
        // over it on the way somewhere else never flashes the tooltip open.
        let hoverTimer = 0;

        const cancelHover = () => {
            clearTimeout(hoverTimer);
            hoverTimer = 0;
        };

        const open = () => {
            cancelHover();
            showHelp(help, tip, true);
        };

        // Only the button and its open tooltip keep it open: moving onto the label beside the
        // button closes it, unless the button has focus.
        const leave = event => {
            const to = event.relatedTarget;

            if (to && (help.contains(to) || tip.contains(to))) {
                return;
            }

            cancelHover();

            if (document.activeElement !== help) {
                showHelp(help, tip, false);
            }
        };

        help.addEventListener('mouseenter', () => {
            if (help.getAttribute('aria-expanded') !== 'true') {
                cancelHover();
                hoverTimer = setTimeout(open, HELP_HOVER_OPEN_MS);
            }
        });
        help.addEventListener('mouseleave', leave);
        tip.addEventListener('mouseleave', leave);
        help.addEventListener(clickString, open);
        help.addEventListener('focus', open);
        help.addEventListener('blur', () => showHelp(help, tip, false));
        installHelpEscape();
        return help;
    }

    // Each option's explanation is a tooltip behind a help button after its label. The checkbox
    // names the tooltip as its description, so a screen reader reads it with the option. A locked
    // option keeps its help button, so its explanation stays reachable.
    function createOptionRow(checkbox, labelText, hintText, disabled) {
        const tip = formHelpers.createElement('div', {
            id: `${checkbox.id}-help`,
            className: 'field-tip',
            role: 'tooltip',
            hidden: true,
            textContent: hintText,
        });

        checkbox.setAttribute('aria-describedby', tip.id);

        const row = formHelpers.createElement('label', {
            className: 'provider-bypass-row',
            attributes: {for: checkbox.id},
        }, checkbox, labelText);

        if (disabled) {
            row.classList.add('disabled');
        }
        return formHelpers.createElement('div', {className: 'provider-option'},
            row, createOptionHelp(labelText, tip), tip);
    }

    function createBypassThresholdControl(definition, providerState, disabled) {
        const defaultValue = Boolean(definition.bypassBlockingThreshold);

        const currentValue = typeof providerState?.bypassBlockingThreshold === 'boolean' ?
            providerState.bypassBlockingThreshold :
            defaultValue;

        const checkboxId = `bypass-threshold-${definition.id}`;

        const checkbox = formHelpers.createElement('input', {
            type: 'checkbox',
            id: checkboxId,
            className: 'provider-bypass-checkbox',
            disabled,
        });

        checkbox.checked = currentValue;

        const labelText = formHelpers.createElement('span', {
            className: 'provider-bypass-label-text',
            textContent: LangUtil.BYPASS_BLOCKING_THRESHOLD,
        });

        const row = createOptionRow(checkbox, labelText, LangUtil.BYPASS_BLOCKING_THRESHOLD_TOOLTIP, disabled);

        if (disabled) {
            return row;
        }

        checkbox.addEventListener('change', () => {
            const nextValue = checkbox.checked;

            providerStateStore.setBypassBlockingThreshold(definition.id, nextValue)
                .catch(error => {
                    console.error(`ProviderCard failed to persist bypass threshold for provider '${definition.id}'`, error);
                    checkbox.checked = !nextValue;
                    toast.show(LangUtil.TOAST_FAILED_TO_SAVE, true);
                });
        }, passiveListenerOptions);
        return row;
    }

    function createBlockCategoryRow(definition, category, providerState, disabled) {
        const stored = providerState?.blockCategories;

        const currentValue = stored && typeof stored[category.key] === 'boolean' ?
            stored[category.key] :
            Boolean(category.defaultEnabled);

        const checkboxId = `block-category-${definition.id}-${category.key}`;

        const checkbox = formHelpers.createElement('input', {
            type: 'checkbox',
            id: checkboxId,
            className: 'provider-bypass-checkbox',
            disabled,
        });

        checkbox.checked = currentValue;

        const labelText = formHelpers.createElement('span', {
            className: 'provider-bypass-label-text',
            textContent: LangUtil.translate(category.label),
        });

        const row = createOptionRow(checkbox, labelText, LangUtil.translate(category.tooltip), disabled);

        if (disabled) {
            return row;
        }

        checkbox.addEventListener('change', () => {
            const nextValue = checkbox.checked;

            providerStateStore.setBlockCategory(definition.id, category.key, nextValue)
                .catch(error => {
                    console.error(`ProviderCard failed to persist block category '${category.key}' for provider '${definition.id}'`, error);
                    checkbox.checked = !nextValue;
                    toast.show(LangUtil.TOAST_FAILED_TO_SAVE, true);
                });
        }, passiveListenerOptions);
        return row;
    }

    function createBlockCategoriesControl(definition, providerState, isCategoryLocked) {
        const declaredCategories = Array.isArray(definition.blockCategories) ? definition.blockCategories : null;
        const categories = declaredCategories ? declaredCategories.filter(entry => !entry.managedOnly) : null;

        if (!categories || categories.length === 0) {
            return null;
        }

        const container = createDiv('provider-block-categories');

        for (const category of categories) {
            container.append(createBlockCategoryRow(definition, category, providerState, isCategoryLocked(category.key)));
        }
        return container;
    }

    const noManagedFields = Object.freeze({
        enabled: false,
        bypassBlockingThreshold: false,
        blockCategories: Object.freeze({has: () => false}),
    });

    const allManagedFields = Object.freeze({
        enabled: true,
        bypassBlockingThreshold: true,
        blockCategories: Object.freeze({has: () => true}),
    });

    // Which controls a policy sets for this provider. A runtime that names the provider as managed
    // without saying which fields locks them all, as before per-field tracking.
    function getManagedFields(runtime, providerId) {
        const fields = runtime?.providerManagedFields?.get(providerId);

        if (fields) {
            return fields;
        }
        return runtime?.providerManagedIds?.has(providerId) ? allManagedFields : noManagedFields;
    }

    function applyCommercialDisabledState(item, toggleSwitch) {
        item.classList.add('commercial-disabled');
        item.title = LangUtil.COMMERCIAL_DISABLED_TOOLTIP;
        item.dataset.expandGate = 'enabled';

        setToggleVisualState(toggleSwitch, false);
        setItemExpandable(item, false);
    }

    function createCardShell(className, id, definition, iconUrl, isEnabled, indicators = []) {
        const item = formHelpers.createElement('div', {
            className: `provider-item ${className}`,
            dataset: {id},
        });

        const {header, toggleSwitch} = createProviderHeader(definition, iconUrl, isEnabled, indicators);
        const body = createDiv('provider-body');
        return {item, header, toggleSwitch, body};
    }

    function createBuiltInCard(definition, providerState, iconUrl, runtime = null) {
        const {item, header, toggleSwitch, body} = createCardShell(
            'built-in',
            definition.id,
            definition,
            iconUrl,
            Boolean(providerState?.enabled),
            buildIndicators(definition),
        );

        const builtInProviderName = formHelpers.normalizeProviderName(definition.displayName) || definition.id;

        const websiteLink = createExternalLinkText(definition.website,
            LangUtil.WEBSITE_LINK + ' ↗',
            'provider-website-link', definition.id,
            `${builtInProviderName}, ${LangUtil.WEBSITE_LINK}`,
            LangUtil.OPEN_PROVIDER_WEBSITE
        );

        const commercialDisabled = Boolean(runtime?.commercialDisabledIds?.has(definition.id));
        const managed = getManagedFields(runtime, definition.id);

        const isDisabled = Boolean(
            commercialDisabled ||
            runtime?.effectiveState?.app?.lockProviderSettings ||
            runtime?.effectiveState?.app?.disableAllProviders
        );

        const bypassControl = createBypassThresholdControl(definition, providerState, isDisabled || managed.bypassBlockingThreshold);
        const categoriesControl = createBlockCategoriesControl(definition, providerState,
            key => isDisabled || managed.blockCategories.has(key));

        body.append(...[
            websiteLink,
            bypassControl,
            categoriesControl,
        ].filter(node => node !== null));

        wireProviderInteractions(item, header, toggleSwitch, definition.id, {
            disabled: isDisabled || managed.enabled,
        });

        item.append(header, body);

        const masterDisabled = Boolean(runtime?.effectiveState?.app?.disableAllProviders);

        if (masterDisabled) {
            item.dataset.expandGate = 'enabled';
        }

        setItemExpandable(item, !masterDisabled);

        if (commercialDisabled) {
            applyCommercialDisabledState(item, toggleSwitch);
        }
        return item;
    }

    function createDirectProviderCard(definition, providerState, iconUrl, runtime = null) {
        const isEnabled = Boolean(providerState?.enabled);
        const savedApiKey = String(providerState?.apiKey || '');

        const {item, header, toggleSwitch, body} = createCardShell(
            'direct-provider',
            definition.id,
            definition,
            iconUrl,
            isEnabled,
        );

        const masterDisabled = Boolean(runtime?.effectiveState?.app?.disableAllProviders);
        const commercialDisabled = Boolean(runtime?.commercialDisabledIds?.has(definition.id));

        const fieldsLocked = Boolean(
            commercialDisabled ||
            runtime?.effectiveState?.app?.lockProviderSettings ||
            masterDisabled
        );

        const managed = getManagedFields(runtime, definition.id);
        const controlsLocked = Boolean(
            commercialDisabled ||
            runtime?.effectiveState?.app?.lockProviderSettings ||
            masterDisabled
        );
        const toggleLocked = controlsLocked || managed.enabled;

        const providerName = formHelpers.normalizeProviderName(definition.displayName) || definition.id;

        // The key as the field shows it; apply compares against this, not the raw stored value.
        const displayedApiKey = formHelpers.sanitizeMultiline(savedApiKey, formHelpers.maxAPIKeyLength);

        const passwordField = formHelpers.createPasswordField({
            value: displayedApiKey,
            dataset: {field: 'apiKey'},
        });

        const applyButton = formHelpers.createElement('button', {
            type: 'button',
            className: 'action-btn apply-btn direct-provider-apply-btn',
            textContent: LangUtil.APPLY_BUTTON,
            disabled: true,
        });

        const apiKeyLink = createExternalLinkText(definition.apiKeyUrl, LangUtil.GET_API_KEY + ' ↗',
            'api-key-link-text', definition.id, `${providerName}, ${LangUtil.GET_API_KEY}`);

        passwordField.input.disabled = fieldsLocked;

        const syncApplyState = () => {
            const currentInputValue = formHelpers.sanitizeMultiline(passwordField.input.value, formHelpers.maxAPIKeyLength);
            setActionButtonState(applyButton, !fieldsLocked && currentInputValue !== displayedApiKey, 'is-changed');
        };

        passwordField.input.addEventListener('input', syncApplyState, passiveListenerOptions);

        applyButton.addEventListener(clickString, () => {
            if (applyButton.disabled || fieldsLocked) {
                return;
            }

            const apiKey = formHelpers.normalizeApiKey(passwordField.input.value);

            (async () => {
                try {
                    await providerStateStore.setProviderApiKey(definition.id, apiKey);

                    if (apiKey.length === 0) {
                        await providerStateStore.setProviderEnabled(definition.id, false);

                        setToggleVisualState(toggleSwitch, false);
                    }

                    toast.show(LangUtil.TOAST_SAVED);
                    document.dispatchEvent(new CustomEvent('osprey:settings-changed'));
                } catch (error) {
                    console.error(`ProviderCard failed to save API key settings for provider '${definition.id}'`, error);
                    toast.show(LangUtil.TOAST_FAILED_TO_SAVE, true);
                }
            })();
        }, captureListenerOptions);

        const apiKeyFieldGroup = formHelpers.createFieldGroup(
            LangUtil.FIELD_LABEL_API_KEY,
            passwordField.wrapper,
            null,
            apiKeyLink,
        );

        const websiteLink = createExternalLinkText(definition.website, LangUtil.WEBSITE_LINK + ' ↗',
            'provider-website-link', definition.id, `${providerName}, ${LangUtil.WEBSITE_LINK}`,
            LangUtil.OPEN_PROVIDER_WEBSITE);

        const bypassControl = createBypassThresholdControl(definition, providerState, controlsLocked || managed.bypassBlockingThreshold);

        body.append(...[
            websiteLink,
            bypassControl,
            apiKeyFieldGroup,
            createDiv('provider-actions', applyButton),
        ].filter(node => node !== null));

        const getSavedKeyField = () => String(providerState?.apiKey || '');

        wireProviderInteractions(item, header, toggleSwitch, definition.id, {
            requiresApiKey: providerCatalog.requiresApiKey(definition),
            getApiKey: getSavedKeyField,
            disabled: toggleLocked,
        });

        item.append(header, body);

        if (masterDisabled) {
            item.dataset.expandGate = 'enabled';
        }

        setItemExpandable(item, !masterDisabled);

        if (commercialDisabled) {
            applyCommercialDisabledState(item, toggleSwitch);
        }

        syncApplyState();
        return item;
    }

    function buildProviderCard(definition, providerState, runtime = null) {
        if (!definition) {
            return null;
        }

        const iconUrl = providerCatalog.resolveIconUrl(definition, 2);
        const kind = definition.kind;

        if (kind === 'proxy_builtin') {
            return createBuiltInCard(definition, providerState, iconUrl, runtime);
        } else if (kind === 'direct_static') {
            return createDirectProviderCard(definition, providerState, iconUrl, runtime);
        }
        return null;
    }

    return Object.freeze({
        buildProviderCard,
    });
})();
