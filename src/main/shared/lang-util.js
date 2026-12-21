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

(() => {
    const browserAPI = globalThis.OspreyBrowserAPI;
    const i18n = browserAPI?.api?.i18n;

    const msg = (key, substitutions) => {
        if (!key || typeof key !== 'string') {
            return '';
        }

        try {
            if (substitutions !== undefined) {
                return i18n?.getMessage?.(key, substitutions) || key;
            }
            return i18n?.getMessage?.(key) || key;
        } catch (error) {
            console.error(`Error fetching translation for key "${key}":`, error);
            return key;
        }
    };

    // Pages ship with <html lang="en">. Label them with the language of the translation
    // actually shown (not the browser's own language, which may have no translation) so
    // screen readers pronounce it correctly and right-to-left languages lay out that way.
    // Leaves the page alone when there is no document (the background service worker) or
    // the translation names no valid tag.
    const RTL_LANGUAGES = new Set(['ar', 'fa', 'he', 'ur']);
    const root = globalThis.document?.documentElement;
    const languageCode = msg('languageCode');

    if (root && /^[a-z]{2,3}(?:-[A-Z]{2})?$/.test(languageCode)) {
        root.lang = languageCode;
        root.dir = RTL_LANGUAGES.has(languageCode.split('-')[0]) ? 'rtl' : 'ltr';
    }

    const staticKeys = {
        TITLE: 'extensionName',
        LOGO_ALT: 'logoAlt',
        URL_LABEL: 'urlLabel',
        REPORTED_BY_LABEL: 'reportedByLabel',
        REASON_LABEL: 'reasonLabel',
        CLEAR_ALLOWED_WEBSITES_MESSAGE: 'clearAllowedWebsitesMessage',
        CLEAR_ALLOWED_WEBSITES: 'clearAllowedWebsites',
        REPORT_WEBSITE_AS_MALICIOUS: 'reportWebsiteAsMalicious',
        WEBSITE_LINK: 'websiteLink',
        OPEN_PROVIDER_WEBSITE: 'openProviderWebsite',
        COMMERCIAL_DISABLED_TOOLTIP: 'commercialDisabledTooltip',
        VERSION: 'version',
        PRIVACY_POLICY: 'privacyPolicy',
        STATUS_HEADING_ON: 'statusHeadingOn',
        STATUS_HEADING_NO_PROVIDERS: 'statusHeadingNoProviders',
        STATUS_ICON_ALT_PROTECTED: 'statusIconAltProtected',
        SITE_STATUS_CHECKED: 'siteStatusChecked',
        SITE_STATUS_EXCLUDED: 'siteStatusExcluded',
        SITE_STATUS_ADMIN_ALLOWED: 'siteStatusAdminAllowed',
        SITE_STATUS_INTERNAL: 'siteStatusInternal',
        SITE_STATUS_UNSUPPORTED: 'siteStatusUnsupported',
        SITE_STATUS_BLOCKED: 'siteStatusBlocked',
        OPEN_SETTINGS: 'openSettings',
        THEME_TOGGLE_LABEL: 'themeToggleLabel',
        WELCOME_BUTTON_LABEL: 'welcomeButtonLabel',
        TERMS_LINK: 'termsLink',
        WARNING_TITLE: 'warningTitle',
        RECOMMENDATION: 'recommendation',
        SUPPORT_CONTACT_LABEL: 'supportContactLabel',
        SUPPORT_CONTACT_LINK: 'supportContactLink',
        REPORT_WEBSITE: 'reportWebsite',
        ALLOW_WEBSITE: 'allowWebsite',
        ALLOW_WEBSITE_CONFIRM_BUTTON: 'allowWebsiteConfirmButton',
        CANCEL_BUTTON: 'cancelButton',
        BACK_BUTTON: 'backButton',
        CONTINUE_BUTTON: 'continueButton',
        REPORTED_BY_OTHERS: 'reportedByOthers',
        REPORTED_BY_ALSO: 'reportedByAlso',
        UNKNOWN_ORIGIN: 'unknownOrigin',
        URL_UNAVAILABLE: 'urlUnavailable',
        KNOWN_SAFE: 'knownSafe',
        FAILED: 'failed',
        WAITING: 'waiting',
        ALLOWED: 'allowed',
        PHISHING: 'phishing',
        MALICIOUS: 'malicious',
        SUSPICIOUS: 'suspicious',
        NEWLY_REGISTERED: 'newlyRegistered',
        DYNAMIC_DNS: 'dynamicDns',
        LOOKALIKE: 'lookalike',
        POLICY_WARNING_TITLE: 'policyWarningTitle',
        PRECAUTION_WARNING_TITLE: 'precautionWarningTitle',
        SUSPICIOUS_RECOMMENDATION: 'suspiciousRecommendation',
        NEWLY_REGISTERED_RECOMMENDATION: 'newlyRegisteredRecommendation',
        DYNAMIC_DNS_RECOMMENDATION: 'dynamicDnsRecommendation',
        SETTINGS_TITLE: 'settingsTitle',
        PROVIDERS_SECTION: 'providersSection',
        PROVIDERS_THRESHOLD_NOTE: 'providersThresholdNote',
        MASTER_DISABLE_ALL: 'masterDisableAll',
        TOAST_ALL_PROVIDERS_DISABLED: 'toastAllProvidersDisabled',
        TOAST_ALL_PROVIDERS_ENABLED: 'toastAllProvidersEnabled',
        RESET_DEFAULT_PROVIDERS: 'resetDefaultProviders',
        RESET_ALL: 'resetAll',
        RESET_ALL_CONFIRM: 'resetAllConfirm',
        RESET_ALL_CONFIRM_BUTTON: 'resetAllConfirmButton',
        IMPORT_CONFIRM_BUTTON: 'importConfirmButton',
        CLEAR_ALL_CONFIRM: 'clearAllConfirm',
        CLEAR_ALL_CONFIRM_BUTTON: 'clearAllConfirmButton',
        FIELD_LABEL_API_KEY: 'fieldLabelApiKey',
        BYPASS_BLOCKING_THRESHOLD: 'bypassBlockingThreshold',
        BYPASS_BLOCKING_THRESHOLD_TOOLTIP: 'bypassBlockingThresholdTooltip',
        APPLY_BUTTON: 'applyButton',
        INDICATOR_IP_PROTECTED: 'indicatorIpProtected',
        OFFICIAL_PARTNER_TITLE: 'officialPartnerTitle',
        SHOW_API_KEY: 'showApiKey',
        HIDE_API_KEY: 'hideApiKey',
        GET_API_KEY: 'getApiKey',
        TOAST_SAVED: 'toastSaved',
        TOAST_FAILED_TO_SAVE: 'toastFailedToSave',
        TOAST_DISMISS_LABEL: 'toastDismissLabel',
        TOAST_DEFAULT_PROVIDERS_RESTORED: 'toastDefaultProvidersRestored',
        TOAST_ALL_SETTINGS_RESTORED: 'toastAllSettingsRestored',
        TOAST_SAVE_API_KEY_FIRST: 'toastSaveApiKeyFirst',
        TOAST_FAILED_TO_UPDATE_STATE: 'toastFailedToUpdateState',
        WARNING_PROSE: 'warningProse',
        PROVIDER_NAME_FALLBACK: 'providerNameFallback',
        NAV_PROVIDERS: 'navProviders',
        NAV_EXCLUSIONS: 'navExclusions',
        NAV_ABOUT: 'navAbout',
        IMPORT_SETTINGS: 'importSettings',
        EXPORT_SETTINGS: 'exportSettings',
        TOAST_SETTINGS_IMPORTED: 'toastSettingsImported',
        TOAST_SETTINGS_EXPORTED: 'toastSettingsExported',
        TOAST_IMPORT_INVALID: 'toastImportInvalid',
        ABOUT_LABEL: 'aboutLabel',
        BACKUP_AND_RESET_LABEL: 'backupAndResetLabel',
        ABOUT_LICENSE_NOTICE: 'aboutLicenseNotice',
        ABOUT_COPYRIGHT_NOTICE: 'aboutCopyrightNotice',
        ABOUT_CHANGELOG: 'aboutChangelog',
        ABOUT_GITHUB: 'aboutGithub',
        ABOUT_WEBSITE: 'aboutWebsite',
        ABOUT_PRIVACY: 'aboutPrivacy',
        ABOUT_TERMS: 'aboutTerms',
        TRUSTED_SITES_LABEL: 'trustedSitesLabel',
        TRUSTED_SITES_DESCRIPTION: 'trustedSitesDescription',
        BYPASSES_LABEL: 'bypassesLabel',
        ADD_SITE_BUTTON: 'addSiteButton',
        ADD_SITE_ARIA_LABEL: 'addSiteAriaLabel',
        REMOVE_EXCLUSION_LABEL: 'removeExclusionLabel',
        REMOVE_ALL_FOR_SITE: 'removeAllForSite',
        TEMPORARY_BADGE: 'temporaryBadge',
        TEMPORARY_BADGE_TOOLTIP: 'temporaryBadgeTooltip',
        NO_TRUSTED_SITES: 'noTrustedSites',
        NO_BYPASSES: 'noBypasses',
        EXCLUSIONS_LOCKED_NOTE: 'exclusionsLockedNote',
        EXCLUSIONS_DISABLED_NOTE: 'exclusionsDisabledNote',
        MANAGED_BLOCKLIST_NAME: 'managedBlocklistName',
        EXCLUSIONS_LOAD_ERROR: 'exclusionsLoadError',
        TOAST_EXCLUSION_REMOVED: 'toastExclusionRemoved',
        TOAST_EXCLUSION_INVALID: 'toastExclusionInvalid',
    };

    const resolvedKeys = {};
    const keys = Object.keys(staticKeys);

    for (const element of keys) {
        const prop = element;
        resolvedKeys[prop] = msg(staticKeys[prop]);
    }

    let warningMessageOverride = '';

    const langUtil = Object.freeze({
        translate: msg,
        format: msg,
        applyLogoAlt: element => {
            if (element) {
                element.alt = langUtil.LOGO_ALT;
            }
        },
        setWarningMessageOverride: value => {
            warningMessageOverride = typeof value === 'string' ? value.trim() : '';
        },
        // An organization's custom message replaces whichever lead the page would show.
        getWarningMessage: defaultMessage => warningMessageOverride || defaultMessage || resolvedKeys.RECOMMENDATION,
        ...resolvedKeys,
    });

    globalThis.LangUtil = langUtil;
})();
