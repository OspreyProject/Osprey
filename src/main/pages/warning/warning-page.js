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

globalThis.WarningSingleton = globalThis.WarningSingleton || (() => {
    const browserAPI = globalThis.OspreyBrowserAPI;
    const messages = globalThis.OspreyMessageBus.Messages;
    const ports = globalThis.OspreyMessageBus.Ports;
    const protectionResult = globalThis.OspreyProtectionResult;
    const providerCatalog = globalThis.OspreyProviderCatalog;
    const providerStateStore = globalThis.OspreyProviderStateStore;
    const policyService = globalThis.OspreyPolicyService;
    const reportLinkBuilder = globalThis.OspreyReportLinkBuilder;

    const safeTitleRegex = /[^\p{L}\p{N}\p{Z}\p{P}]/gu;

    // Synthetic origins with no catalog definition: the ManagedBlocklist policy
    // (provider-runtime-factory.js) and local domain intelligence (blocking-service.js).
    const managedBlocklistOrigin = 'managed-blocklist';
    const domainIntelOrigin = 'osprey';

    let currentOrigin = protectionResult.Origin.UNKNOWN;
    let managedBlockSeen = false;
    let currentContext = null;
    let currentState = null;
    const domElements = {};

    let pageshowListenerRegistered = false;
    let counterPort = null;

    let totalBlocks = 0;
    let contextKnown = true;
    let actionInFlight = false;
    let isInitialized = false;
    let revealed = false;
    let boundBannerTitle = null;
    let warningTitleFitBound = false;

    const revealPage = () => {
        if (revealed) {
            return;
        }

        revealed = true;
        document.documentElement.style.visibility = 'visible';
    };

    const domElementIDs = [
        'reason', 'url', 'reportedBy', 'reportWebsite', 'allowWebsite',
        'backButton', 'continueButton', 'warningTitle', 'recommendation',
        'urlLabel', 'reportedByLabel', 'reasonLabel', 'logo', 'reportBreakpoint',
        'reportedByLogo', 'reportedByLink', 'reportedBySuffix', 'supportContact',
        'allowConfirm', 'allowConfirmText', 'allowConfirmButton', 'allowCancelButton',
    ];

    const warningContextFallback = {
        blockedUrl: '',
        origin: 'unknown',
        result: 'failed',
    };

    const pageTextByID = {
        warningTitle: LangUtil.WARNING_TITLE,
        urlLabel: LangUtil.URL_LABEL,
        reportedByLabel: LangUtil.REPORTED_BY_LABEL,
        reasonLabel: LangUtil.REASON_LABEL,
        reportWebsite: LangUtil.REPORT_WEBSITE,
        allowWebsite: LangUtil.ALLOW_WEBSITE,
        allowConfirmButton: LangUtil.ALLOW_WEBSITE_CONFIRM_BUTTON,
        allowCancelButton: LangUtil.CANCEL_BUTTON,
        backButton: LangUtil.BACK_BUTTON,
        continueButton: LangUtil.CONTINUE_BUTTON,
    };

    const fallbackState = {
        app: {
            hideWarningProceedButton: true,
            hideWarningReportButton: true,
        },
        providers: {},
    };

    const isExpectedPortClosureError = error => {
        if (!error) {
            return false;
        }

        const message = error.message || error;

        if (typeof message !== 'string') {
            return false;
        }

        return message.includes('The message port closed before a response was received') ||
            message.includes('A listener indicated an asynchronous response by returning true');
    };

    const sendNavigationMessage = async message => {
        try {
            return await browserAPI.runtimeSendMessage(message);
        } catch (error) {
            if (isExpectedPortClosureError(error)) {
                return {ok: true, navigated: true, disconnected: true};
            }
            throw error;
        }
    };

    /* c8 ignore next 2 -- normalize always returns a non-empty messageKeys entry, so the FAILED and 'failed' fallbacks never apply */
    const resultName = result => LangUtil[String(protectionResult.normalize(result) || protectionResult.resultTypes.FAILED).toUpperCase()] || LangUtil.FAILED;
    const resultNameEnglish = result => protectionResult.messageKeys[protectionResult.normalize(result)] || 'failed';
    const isKnownResult = result => protectionResult.isKnown(result);

    // These results flag a pattern common to scams, not a confirmed threat, so they get a milder
    // title and a lead that says why. Phishing, malicious, and lookalike keep the strong wording.
    const precautionLeads = {
        [protectionResult.resultTypes.SUSPICIOUS]: LangUtil.SUSPICIOUS_RECOMMENDATION,
        [protectionResult.resultTypes.NEWLY_REGISTERED]: LangUtil.NEWLY_REGISTERED_RECOMMENDATION,
        [protectionResult.resultTypes.DYNAMIC_DNS]: LangUtil.DYNAMIC_DNS_RECOMMENDATION,
    };

    // A managed block can't be continued past, so it keeps the policy title and the default lead.
    const precautionLead = () => (currentContext && !isManagedBlock() && Object.hasOwn(precautionLeads, currentContext.result) ?
        precautionLeads[currentContext.result] : '');
    const parseOriginParam = raw => typeof raw === 'string' && /^[A-Za-z0-9_-]+$/.test(raw) ? raw : protectionResult.Origin.UNKNOWN;

    function setTextContent(element, value) {
        if (element && element.textContent !== value) {
            element.textContent = value;
        }
    }

    const clearReportedBySuffix = () => {
        setTextContent(domElements.reportedBySuffix, '');

        const suffix = domElements.reportedBySuffix;

        if (suffix && suffix.title !== '') {
            suffix.title = '';
        }
    };

    const resetReportedBy = () => {
        clearReportedBySuffix();
    };

    const syncPrimaryContext = (origin, result) => {
        currentContext = buildContext({...currentContext, origin, result});
        currentOrigin = currentContext.origin;
        showContext(currentContext);
        applyOriginVisuals(currentOrigin);
        syncActionVisibility();
    };

    function parseSafeHttpUrl(value) {
        if (!value) {
            return null;
        }

        const rawValue = typeof value === 'string' ? value.trim() : String(value).trim();
        const httpLength = 7;

        if (rawValue.length < httpLength) {
            return null;
        }

        if (!rawValue.startsWith('http:') && !rawValue.startsWith('https:')) {
            return null;
        }

        try {
            const parsed = new URL(rawValue);

            /* c8 ignore next 3 -- http(s) URLs with an empty host fail to parse, so a parsed one always has a hostname */
            if (!parsed.hostname) {
                return null;
            }

            parsed.hash = '';
            return parsed;
        } catch {
            return null;
        }
    }

    // Trims trailing slashes from the path only. The query is part of the blocked URL, and a
    // query ending in "/" (for example ?next=/) must survive intact or the URL stops matching the
    // blocked context the background recorded.
    function stripTrailingSlash(parsed) {
        const copy = new URL(parsed.href);

        if (copy.pathname.length > 1) {
            copy.pathname = copy.pathname.replace(/\/+$/, '') || '/';
        }
        return copy.toString();
    }

    function buildContext(fields) {
        const result = protectionResult.normalize(fields.result);
        const origin = parseOriginParam(fields.origin);
        const blockedUrl = typeof fields.blockedUrl === 'string' && fields.blockedUrl.length > 0 ? fields.blockedUrl : null;
        /* c8 ignore next -- every caller passes actionable (parsePageContext, the authoritative URL update, or a spread of a built context) */
        const actionable = fields.actionable ?? Boolean(blockedUrl);
        const reportable = origin !== protectionResult.Origin.UNKNOWN;
        const resultTextEN = resultNameEnglish(result);

        let cachedReportUrl = null;

        if (blockedUrl && reportable) {
            const definition = providerCatalog.getDefinition(origin);

            if (definition?.report && definition.report.type !== 'none') {
                const rUrl = reportLinkBuilder.build(definition.report, {
                    blockedUrl,
                    resultLabelEnglish: resultTextEN,
                });

                cachedReportUrl = rUrl ? new URL(rUrl).toString() : null;
            }
        }

        return {
            result,
            resultText: resultName(result),
            resultTextEN,
            blockedUrl,
            origin,
            actionable,
            reportable,
            cachedReportUrl,
        };
    }

    function resolveProviderName(id) {
        if (typeof id !== 'string' || id === protectionResult.Origin.UNKNOWN) {
            return LangUtil.UNKNOWN_ORIGIN;
        }

        if (id === managedBlocklistOrigin) {
            return LangUtil.MANAGED_BLOCKLIST_NAME;
        }

        const displayName = providerCatalog.getDefinition(id)?.displayName;

        if (displayName) {
            return displayName;
        }
        return id === domainIntelOrigin ? LangUtil.translate('extensionShortName') : id;
    }

    // The background refuses Continue and Allow for a URL on the managed blocklist, whichever origin is primary.
    const isManagedBlock = () => currentContext?.origin === managedBlocklistOrigin || managedBlockSeen;

    function updateProviderLink(definition, name) {
        const link = domElements.reportedByLink;

        if (!link) {
            return;
        }

        setTextContent(link, name);

        const parsedWebsite = parseSafeHttpUrl(definition?.website);

        if (parsedWebsite) {
            const href = parsedWebsite.toString();

            if (link.getAttribute('href') !== href) {
                link.setAttribute('href', href);
            }

            link.setAttribute('title', LangUtil.OPEN_PROVIDER_WEBSITE);
            link.classList.remove('is-plain');
        } else {
            if (link.hasAttribute('href')) {
                link.removeAttribute('href');
            }

            if (link.hasAttribute('title')) {
                link.removeAttribute('title');
            }

            link.classList.add('is-plain');
        }
    }

    function updateProviderLogo(definition, name) {
        const logo = domElements.reportedByLogo;

        if (!logo) {
            return;
        }

        const iconUrl = definition ? providerCatalog.resolveIconUrl(definition, 2) : '';

        if (iconUrl) {
            const altText = LangUtil.format('providerLogoAlt', name);

            if (logo.getAttribute('src') !== iconUrl) {
                logo.setAttribute('src', iconUrl);
            }

            if (logo.alt !== altText) {
                logo.alt = altText;
            }

            setElementVisibility(logo, true);
        } else {
            if (logo.hasAttribute('src')) {
                logo.removeAttribute('src');
            }

            if (logo.alt !== '') {
                logo.alt = '';
            }

            setElementVisibility(logo, false);
        }
    }

    function applyOriginVisuals(origin) {
        /* c8 ignore next 2 -- origin is currentOrigin, which parseOriginParam always makes a string */
        const definition = typeof origin === 'string' ? providerCatalog.getDefinition(origin) : null;
        const systemName = typeof origin === 'string' ? resolveProviderName(origin) : LangUtil.UNKNOWN_ORIGIN;

        updateProviderLink(definition, systemName);
        updateProviderLogo(definition, systemName);
        clearReportedBySuffix();
    }

    function updateContinueLabel(remainingBlocks, reportedTotal) {
        const button = domElements.continueButton;

        if (!button) {
            return;
        }

        const remaining = Math.max(1, Number(remainingBlocks) || 1);
        const total = Number(reportedTotal);

        if (Number.isFinite(total) && total > totalBlocks) {
            totalBlocks = total;
        }

        if (remaining > totalBlocks) {
            totalBlocks = remaining;
        }

        const baseLabel = LangUtil.CONTINUE_BUTTON;

        if (totalBlocks <= 1) {
            setTextContent(button, baseLabel);
            return;
        }

        const current = totalBlocks - remaining + 1;
        setTextContent(button, `${baseLabel} (${current}/${totalBlocks})`);
    }

    function updateBlockedCounter(response) {
        const reportedBy = domElements.reportedBy;

        if (response?.known === false) {
            contextKnown = false;
            syncActionVisibility();
            return;
        }

        contextKnown = true;
        syncActionVisibility();

        if (typeof response?.blockedUrl === 'string' && response.blockedUrl.length > 0 && currentContext) {
            const parsedAuthoritative = parseSafeHttpUrl(response.blockedUrl);
            const authoritative = parsedAuthoritative ? stripTrailingSlash(parsedAuthoritative) : null;

            if (authoritative && authoritative !== currentContext.blockedUrl) {
                currentContext = buildContext({...currentContext, blockedUrl: authoritative, actionable: true});
                currentOrigin = currentContext.origin;
                showContext(currentContext);
            }
        }

        const blockingCount = typeof response?.count === 'number' ? Math.max(0, response.count) : 0;
        const remaining = typeof response?.remaining === 'number' ? response.remaining : blockingCount + 1;

        updateContinueLabel(remaining, response?.total);

        if (!reportedBy) {
            return;
        }

        const nextPrimaryOrigin = typeof response?.primaryOrigin === 'string' ? response.primaryOrigin : null;
        // Checked before normalizing, which would turn an unrecognized result into 'failed'.
        const nextPrimaryResult = isKnownResult(response?.primaryResult) ? protectionResult.normalize(response.primaryResult) : null;

        if (nextPrimaryOrigin && nextPrimaryResult && currentContext && nextPrimaryOrigin !== currentContext.origin) {
            syncPrimaryContext(nextPrimaryOrigin, nextPrimaryResult);
        }

        const count = response?.count;
        const systemsArr = response?.systems;

        if (Array.isArray(systemsArr) && systemsArr.includes(managedBlocklistOrigin) && !managedBlockSeen) {
            managedBlockSeen = true;
            syncActionVisibility();
        }

        if (typeof count !== 'number' || !Array.isArray(systemsArr) || count <= 0) {
            resetReportedBy();
            return;
        }

        const othersText = LangUtil.REPORTED_BY_OTHERS.replace('___', count.toString());
        let systemsStr = '';

        for (let i = 0, len = systemsArr.length; i < len; i++) {
            const name = resolveProviderName(String(systemsArr[i]));

            if (name) {
                if (systemsStr.length > 0) {
                    systemsStr += ', ';
                }

                systemsStr += name;
            }
        }

        setTextContent(domElements.reportedBySuffix, ` ${othersText}`);

        const suffix = domElements.reportedBySuffix;
        const newTitle = `${LangUtil.REPORTED_BY_ALSO}${systemsStr}`.replace(safeTitleRegex, '');

        if (suffix && suffix.title !== newTitle) {
            suffix.title = newTitle;
        }
    }

    function handleCounterMessage(message) {
        if (message?.messageType !== messages.BLOCKED_COUNTER_PONG) {
            return;
        }

        updateBlockedCounter(message);
    }

    function ensureCounterPort() {
        if (counterPort) {
            return counterPort;
        }

        const port = browserAPI.api?.runtime?.connect?.({name: ports.BLOCKED_COUNTER});

        if (!port) {
            return null;
        }

        counterPort = port;
        port.onMessage.addListener(handleCounterMessage);

        port.onDisconnect.addListener(() => {
            counterPort = null;
        });
        return port;
    }

    function refreshBlockedCounter() {
        const port = ensureCounterPort();

        if (!port) {
            resetReportedBy();
            return;
        }

        try {
            port.postMessage({messageType: messages.BLOCKED_COUNTER_PING});
        } catch (error) {
            counterPort = null;
            console.warn('WarningPage failed to refresh blocked-counter state', error);
            resetReportedBy();
        }
    }

    function disconnectCounterPort() {
        if (counterPort) {
            try {
                counterPort.disconnect();
            } catch {
                // ignored
            }

            counterPort = null;
        }
    }

    function syncCounterForVisibility() {
        if (document.visibilityState === 'visible') {
            refreshBlockedCounter();
        } else {
            disconnectCounterPort();
        }
    }

    // The header title is one line centered beside the logo. When it does not fit (a narrow
    // phone, a long translation or organization name), hide it rather than let it run under
    // the logo. Show it first so it can be measured, since a hidden title has no width.
    function fitBannerTitle(title) {
        title.hidden = false;
        title.hidden = title.scrollWidth > title.clientWidth;
    }

    function setBannerTitle(text) {
        const title = document.querySelector('.bannerText');

        if (!title) {
            return;
        }

        setTextContent(title, text);
        fitBannerTitle(title);

        if (title !== boundBannerTitle) {
            boundBannerTitle = title;
            globalThis.addEventListener('resize', () => fitBannerTitle(title), {passive: true});
        }
    }

    // On narrow screens the heading wraps beside a small icon, and the pair is centered. A
    // wrapped heading's box stays as wide as the space it was given, which leaves empty room
    // after its lines and pushes the pair off center, so narrow the box to its longest line.
    // The lines are measured in viewport px, and the ratio of the box's viewport width to its
    // own width turns them back into CSS px under the page's zoom. One extra px keeps rounding
    // under the zoom from wrapping the longest line again.
    function fitWarningTitle() {
        const title = domElements.warningTitle;

        if (!title?.style || typeof document.createRange !== 'function') {
            return;
        }

        title.style.width = '';

        if (!title.clientWidth) {
            return;
        }

        const range = document.createRange();
        range.selectNodeContents(title);
        const lines = Array.from(range.getClientRects());

        if (lines.length < 2) {
            return;
        }

        const left = Math.min(...lines.map(line => line.left));
        const right = Math.max(...lines.map(line => line.right));
        const scale = title.getBoundingClientRect().width / title.clientWidth;
        title.style.width = `${Math.ceil((right - left) / scale) + 1}px`;
    }

    function setWarningTitle(text) {
        setTextContent(domElements.warningTitle, text);
        fitWarningTitle();

        if (!warningTitleFitBound) {
            warningTitleFitBound = true;
            globalThis.addEventListener('resize', fitWarningTitle, {passive: true});
        }
    }

    function localizePage() {
        if (document.title !== LangUtil.WARNING_PROSE) {
            document.title = LangUtil.WARNING_PROSE;
        }

        setBannerTitle(LangUtil.TITLE);

        for (let i = 0, len = domElementIDs.length; i < len; i++) {
            const id = domElementIDs[i];
            const value = pageTextByID[id];

            if (value) {
                setTextContent(domElements[id], value);
            }
        }

        setTextContent(domElements.recommendation, LangUtil.getWarningMessage(precautionLead()));

        LangUtil.applyLogoAlt(domElements.logo);
    }

    function parsePageContext(pageUrl) {
        const warningContext = extractWarningContext(pageUrl);
        const result = isKnownResult(warningContext.result) ? warningContext.result : protectionResult.resultTypes.FAILED;
        const blockedUrlParsed = parseSafeHttpUrl(warningContext.blockedUrl);

        return buildContext({
            blockedUrl: blockedUrlParsed ? stripTrailingSlash(blockedUrlParsed) : null,
            origin: warningContext.origin,
            result,
            actionable: blockedUrlParsed !== null,
        });
    }

    const extractWarningContext = pageUrl => {
        try {
            let params;

            if (globalThis.window !== undefined && globalThis.location && globalThis.location.href === pageUrl) {
                params = new URLSearchParams(globalThis.location.search);
            } else {
                params = new URL(pageUrl).searchParams;
            }

            return {
                blockedUrl: params.get('url') || '',
                origin: params.get('or') || 'unknown',
                result: params.get('rs') || 'failed',
            };
        } catch {
            return warningContextFallback;
        }
    };

    function setElementVisibility(element, isVisible) {
        if (!element) {
            return;
        }

        const hidden = !isVisible;

        if (element.hidden !== hidden) {
            element.hidden = hidden;
        }

        if (element.classList.contains('hidden') !== hidden) {
            element.classList.toggle('hidden', hidden);
        }

        const ariaHidden = String(hidden);

        if (element.getAttribute('aria-hidden') !== ariaHidden) {
            element.setAttribute('aria-hidden', ariaHidden);
        }
    }

    function setButtonState(button, isVisible, isEnabled) {
        if (button) {
            setElementVisibility(button, isVisible);
            const disabled = !isEnabled;

            if (button.disabled !== disabled) {
                button.disabled = disabled;
            }
        }
    }

    function createActionHandler(handler) {
        return async event => {
            if (event?.preventDefault) {
                event.preventDefault();
            }

            if (actionInFlight) {
                return;
            }

            actionInFlight = true;

            try {
                await handler();
            } catch (error) {
                if (!isExpectedPortClosureError(error)) {
                    console.error('WarningPage action failed', error);
                }
            } finally {
                actionInFlight = false;
            }
        };
    }

    function registerVisibilityListeners() {
        if (pageshowListenerRegistered) {
            return;
        }

        pageshowListenerRegistered = true;

        globalThis.addEventListener('pageshow', () => {
            applyOriginVisuals(currentOrigin);
            syncCounterForVisibility();
        });

        document.addEventListener('visibilitychange', syncCounterForVisibility);
    }

    function showContext(context) {
        setTextContent(domElements.reason, context.resultText);
        showBlockedUrl(context.blockedUrl);
    }

    /**
     * Shows the blocked address with its hostname in bold, so a look-alike such as
     * "paypa1-account-verify.com" stands out from the path and any user name before an "@".
     * The whole hostname is bolded rather than a guessed registrable domain: without a public
     * suffix list, "evil.github.io" would wrongly highlight "github.io".
     *
     * @param {string} blockedUrl The normalized http(s) address, or an empty string.
     */
    function showBlockedUrl(blockedUrl) {
        const element = domElements.url;

        if (!element || element.textContent === (blockedUrl || LangUtil.URL_UNAVAILABLE)) {
            return;
        }

        if (!blockedUrl) {
            element.textContent = LangUtil.URL_UNAVAILABLE;
            return;
        }

        // blockedUrl is URL.toString() output, so the hostname follows "scheme://" and the last
        // "@" of the authority (an "@" inside the user name part is percent-encoded).
        const {protocol, hostname} = new URL(blockedUrl);
        const authorityStart = protocol.length + 2;
        const authority = blockedUrl.slice(authorityStart).split(/[/?#]/, 1)[0];
        const hostStart = authorityStart + authority.lastIndexOf('@') + 1;
        const hostEnd = hostStart + hostname.length;

        /* c8 ignore next 4 -- URL.toString() always writes the hostname at that position */
        if (blockedUrl.slice(hostStart, hostEnd) !== hostname) {
            element.textContent = blockedUrl;
            return;
        }

        // A <wbr> after each dot lets a narrow screen wrap the hostname between labels, not inside one.
        const host = document.createElement('strong');
        const labels = hostname.split(/(?<=\.)/);
        host.replaceChildren(...labels.flatMap((label, index) => (index === 0
            ? [document.createTextNode(label)]
            : [document.createElement('wbr'), document.createTextNode(label)])));
        element.replaceChildren(
            document.createTextNode(blockedUrl.slice(0, hostStart)),
            host,
            document.createTextNode(blockedUrl.slice(hostEnd)),
        );
    }

    function syncActionVisibility() {
        /* c8 ignore next 3 -- every caller runs after initialize sets currentContext, which is never cleared */
        if (!currentContext) {
            return;
        }

        const managedBlock = isManagedBlock();
        const lead = precautionLead();
        setWarningTitle(managedBlock ? LangUtil.POLICY_WARNING_TITLE : lead ? LangUtil.PRECAUTION_WARNING_TITLE : LangUtil.WARNING_TITLE);
        setTextContent(domElements.recommendation, LangUtil.getWarningMessage(lead));

        // The tab title is what shows while the tab is in the background, so it matches the heading.
        const documentTitle = lead ? LangUtil.PRECAUTION_WARNING_TITLE : LangUtil.WARNING_PROSE;

        if (document.title !== documentTitle) {
            document.title = documentTitle;
        }

        if (!currentState) {
            return;
        }

        const appState = currentState.app;
        const canAct = currentContext.actionable === true && !appState?.hideWarningProceedButton;
        const canProceed = canAct && !managedBlock;
        const canContinue = canProceed && contextKnown === true;

        // HideWarningReportButton alone decides Report; HideWarningProceedButton covers the proceed actions.
        const canReport = currentContext.actionable === true && currentContext.reportable === true &&
            !appState?.hideWarningReportButton && currentContext.cachedReportUrl !== null;

        setButtonState(domElements.reportWebsite, canReport, canReport);
        const canAllow = canProceed && !appState?.disableUserAllowlist && !appState?.lockUserAllowlist;
        setButtonState(domElements.allowWebsite, canAllow, canAllow);
        setButtonState(domElements.allowConfirmButton, true, canAllow);

        // A question left open when allowing stops being possible would offer what the page now refuses.
        if (!canAllow) {
            setAllowConfirmOpen(false);
        }
        setButtonState(domElements.continueButton, canContinue, canContinue);
        setButtonState(domElements.backButton, true, true);
        // The break only separates Report from Allow.
        setElementVisibility(domElements.reportBreakpoint, canReport && canAllow);
    }

    // Always allow saves a lasting exclusion for the site and its subdomains, unlike Continue, so
    // its first click only asks. The question names the host the exclusion covers (blocking-service.js
    // allowWebsite stores the canonical host) and where the exclusion can be removed.
    function setAllowConfirmOpen(open) {
        setElementVisibility(domElements.allowConfirm, open);

        if (domElements.allowWebsite) {
            domElements.allowWebsite.setAttribute('aria-expanded', String(open));
        }
    }

    function openAllowConfirm() {
        if (!domElements.allowConfirm) {
            return;
        }

        const host = globalThis.OspreyUrlService.canonicalizeHostname(new URL(currentContext.blockedUrl).hostname);
        setTextContent(domElements.allowConfirmText, LangUtil.format('allowWebsiteConfirm', [host, LangUtil.NAV_EXCLUSIONS]));
        setAllowConfirmOpen(true);
        // Focus goes to the question, not to a button, so a repeated Enter allows nothing.
        domElements.allowConfirm.focus();
    }

    function cancelAllowConfirm() {
        setAllowConfirmOpen(false);
        domElements.allowWebsite.focus();
    }

    function applyNextBlockedContext(nextContext) {
        if (!nextContext || typeof nextContext.primaryOrigin !== 'string' || !isKnownResult(nextContext.primaryResult)) {
            return;
        }

        const origins = Array.isArray(nextContext.origins) ? nextContext.origins : [];
        syncPrimaryContext(nextContext.primaryOrigin, nextContext.primaryResult);

        const systems = [];

        for (let i = 0, len = origins.length; i < len; i++) {
            if (origins[i] !== nextContext.primaryOrigin) {
                systems.push(origins[i]);
            }
        }

        updateBlockedCounter({
            known: true,
            count: Math.max(0, origins.length - 1),
            systems,
            primaryOrigin: nextContext.primaryOrigin,
            primaryResult: nextContext.primaryResult,
            remaining: typeof nextContext.remaining === 'number' ? nextContext.remaining : origins.length,
            total: nextContext.total,
        });
    }

    function buildActionMessage(messageType) {
        return {
            messageType,
            blockedUrl: currentContext.blockedUrl,
            origin: currentContext.origin,
        };
    }

    function isValidLogoSrc(value) {
        if (typeof value !== 'string' || value.length === 0) {
            return false;
        }

        if (value.startsWith('data:image/')) {
            return true;
        }

        return parseSafeHttpUrl(value) !== null;
    }

    function buildSupportLink(text, href) {
        const link = document.createElement('a');
        link.className = 'inline-action';
        link.textContent = text;
        link.setAttribute('href', href);
        link.setAttribute('target', '_blank');
        link.setAttribute('rel', 'noopener noreferrer');
        link.setAttribute('referrerpolicy', 'no-referrer');
        return link;
    }

    let approvalWatchTimer = null;
    let approvalWatchAttempts = 0;
    let approvalWatchUrl = '';
    let approvalVisibilityListenerAdded = false;
    let approvalCheckInFlight = false;

    const approvalWatchIntervalMS = 60000;
    const approvalWatchMaxAttempts = 60;

    function stopApprovalWatch() {
        if (approvalWatchTimer !== null) {
            clearInterval(approvalWatchTimer);
            approvalWatchTimer = null;
        }
    }

    // One check at a time, so a check on showing the tab and a timer tick cannot both resume the URL.
    async function checkApproval() {
        if (approvalCheckInFlight) {
            return;
        }

        approvalCheckInFlight = true;
        const blockedUrl = approvalWatchUrl;

        try {
            const response = await browserAPI.runtimeSendMessage({
                messageType: messages.RECHECK_BLOCKED_URL,
                blockedUrl,
            });

            if (response?.ok === true && response.allowed === true) {
                const navigation = await sendNavigationMessage(buildActionMessage(messages.CONTINUE_TO_WEBSITE));

                if (navigation?.ok === true && navigation.navigated === true) {
                    stopApprovalWatch();
                } else {
                    console.warn('WarningPage approval watch could not resume the blocked URL', navigation);
                }
            }
        } catch (error) {
            console.warn('WarningPage approval watch check failed', error);
        } finally {
            approvalCheckInFlight = false;
        }
    }

    // A hidden tab skips its checks; showing it checks at once rather than at the next tick.
    function checkApprovalWhenShown() {
        if (approvalWatchTimer !== null && document.visibilityState === 'visible') {
            checkApproval();
        }
    }

    function startApprovalWatch() {
        const blockedUrl = typeof currentContext?.blockedUrl === 'string' ? currentContext.blockedUrl : '';

        if (approvalWatchTimer !== null || !blockedUrl) {
            return;
        }

        approvalWatchAttempts = 0;
        approvalWatchUrl = blockedUrl;

        if (!approvalVisibilityListenerAdded) {
            approvalVisibilityListenerAdded = true;
            document.addEventListener('visibilitychange', checkApprovalWhenShown);
        }

        approvalWatchTimer = setInterval(async () => {
            approvalWatchAttempts++;

            if (approvalWatchAttempts > approvalWatchMaxAttempts) {
                stopApprovalWatch();
                return;
            }

            if (document.visibilityState === 'visible') {
                await checkApproval();
            }
        }, approvalWatchIntervalMS);
    }

    function applySupportContact(app) {
        const container = domElements.supportContact;

        if (!container) {
            return;
        }

        container.textContent = '';

        const supportUrlParsed = parseSafeHttpUrl(app?.supportUrl);
        const supportEmail = typeof app?.supportEmail === 'string' ? app.supportEmail.trim() : '';
        const hasEmail = supportEmail.length > 0 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(supportEmail);

        if (!supportUrlParsed && !hasEmail) {
            setElementVisibility(container, false);
            return;
        }

        const label = document.createElement('span');
        label.textContent = LangUtil.SUPPORT_CONTACT_LABEL;
        container.appendChild(label);
        container.appendChild(document.createTextNode(' '));

        if (supportUrlParsed) {
            const supportLink = buildSupportLink(LangUtil.SUPPORT_CONTACT_LINK, supportUrlParsed.toString());
            supportLink.addEventListener('click', startApprovalWatch);
            container.appendChild(supportLink);
        }

        if (hasEmail) {
            if (supportUrlParsed) {
                container.appendChild(document.createTextNode(' \u00b7 '));
            }

            container.appendChild(buildSupportLink(supportEmail, `mailto:${supportEmail}`));
        }

        setElementVisibility(container, true);
    }

    function applyBranding(app) {
        if (!app) {
            return;
        }

        const productName = typeof app.brandName === 'string' ? app.brandName.trim() : '';

        if (productName) {
            setBannerTitle(productName);

            if (domElements.logo) {
                domElements.logo.alt = productName;
            }
        }

        if (isValidLogoSrc(app.brandLogoUrl) && domElements.logo) {
            domElements.logo.src = app.brandLogoUrl;
        }

        const customWarningMessage = typeof app.customWarningMessage === 'string' ? app.customWarningMessage.trim() : '';
        LangUtil.setWarningMessageOverride(customWarningMessage);
        setTextContent(domElements.recommendation, LangUtil.getWarningMessage(precautionLead()));

        applySupportContact(app);
    }

    function wireActions(state) {
        currentState = state;
        applyBranding(state.app);

        applyOriginVisuals(currentOrigin);
        syncCounterForVisibility();
        syncActionVisibility();

        const actionBindings = [
            [domElements.reportWebsite, async () => {
                const reportUrl = currentContext.cachedReportUrl;

                if (!reportUrl) {
                    console.warn('WarningPage could not resolve a report URL for the current warning context');
                    return;
                }
                await browserAPI.runtimeSendMessage(Object.assign(buildActionMessage(messages.REPORT_WEBSITE), {reportUrl}));
            }],

            [domElements.allowConfirmButton, () => sendNavigationMessage(buildActionMessage(messages.ALLOW_WEBSITE))],

            [domElements.continueButton, async () => {
                const response = await sendNavigationMessage(buildActionMessage(messages.CONTINUE_TO_WEBSITE));

                if (response?.known === false) {
                    contextKnown = false;
                    syncActionVisibility();
                    return;
                }

                if (response?.context) {
                    applyNextBlockedContext(response.context);
                }
            }],

            [domElements.backButton, () => sendNavigationMessage(buildActionMessage(messages.CONTINUE_TO_SAFETY))],
        ];

        for (let i = 0, len = actionBindings.length; i < len; i++) {
            const button = actionBindings[i][0];
            const handler = actionBindings[i][1];

            if (button) {
                button.addEventListener('click', createActionHandler(handler));
            }
        }

        // Opening and closing the question send nothing, so they skip the in-flight guard.
        if (domElements.allowWebsite) {
            domElements.allowWebsite.addEventListener('click', openAllowConfirm);
        }

        if (domElements.allowCancelButton) {
            domElements.allowCancelButton.addEventListener('click', cancelAllowConfirm);
        }
    }

    function initialize() {
        if (isInitialized) {
            return;
        }

        isInitialized = true;

        setTimeout(revealPage, 1000);

        for (let i = 0, len = domElementIDs.length; i < len; i++) {
            const id = domElementIDs[i];
            domElements[id] = document.getElementById(id);
        }

        if (domElements.reportedByLogo) {
            domElements.reportedByLogo.addEventListener('error', () => {
                setElementVisibility(domElements.reportedByLogo, false);
            });
        }

        localizePage();

        policyService.ensureCustomProviders()
            .then(() => {
                currentContext = parsePageContext(document.URL);
                currentOrigin = currentContext.origin;
                showContext(currentContext);
                registerVisibilityListeners();
                syncCounterForVisibility();
                return providerStateStore.getState();
            })
            .then(state => policyService.applyToAppState(state))
            .then(result => wireActions({app: result.effectiveApp}))
            .catch(error => {
                console.warn('WarningPage failed to resolve effective settings; applying fallback restrictions', error);
                currentContext = parsePageContext(document.URL);
                currentOrigin = currentContext.origin;
                showContext(currentContext);
                registerVisibilityListeners();
                syncCounterForVisibility();
                wireActions(fallbackState);
            }).finally(revealPage);
    }

    return {
        initialize,
    };
})();

(() => {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', () => globalThis.WarningSingleton?.initialize?.(), {once: true});
    } else if (globalThis.WarningSingleton?.initialize) {
        globalThis.WarningSingleton.initialize();
    }
})();
