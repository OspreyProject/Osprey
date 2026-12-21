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

globalThis.OspreyImportExportPage = (() => {
    const formHelpers = globalThis.OspreyFormHelpers;
    const providerStateStore = globalThis.OspreyProviderStateStore;
    const toast = globalThis.OspreyToast;

    const envelopeType = 'osprey-settings';
    const maxImportBytes = 1024 * 1024;

    let currentRuntime = null;
    let isBusy = false;

    const isLocked = () => {
        const app = currentRuntime?.effectiveState?.app;
        return Boolean(app?.lockProviderSettings || app?.disableSettingsReset);
    };

    const buildFileName = () => {
        const now = new Date();
        const pad = value => String(value).padStart(2, '0');
        const stamp = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
        return `osprey-settings-${stamp}.json`;
    };

    const triggerDownload = (text, fileName) => {
        const blob = new Blob([text], {type: 'application/json'});
        const url = URL.createObjectURL(blob);

        const anchor = formHelpers.createElement('a', {
            href: url,
        });

        anchor.download = fileName;
        anchor.rel = 'noopener';
        anchor.style.display = 'none';

        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();

        globalThis.setTimeout(() => URL.revokeObjectURL(url), 1000);
    };

    const handleExport = async () => {
        if (isBusy) {
            return;
        }

        isBusy = true;

        try {
            // Strict: a failed read must not be exported as if catalog defaults were the user's settings.
            const state = await providerStateStore.getState({strict: true});
            const app = {...state.app};
            delete app.lockProviderSettings;
            delete app.disableSettingsReset;
            delete app.lockUserAllowlist;
            const providers = Object.fromEntries(Object.entries(state.providers).map(([id, provider]) => {
                const settings = {...provider};
                delete settings.apiKey;
                return [id, settings];
            }));

            const envelope = {
                type: envelopeType,
                version: state.version,
                exportedAt: new Date().toISOString(),

                state: {
                    version: state.version,
                    app,
                    providers,
                },
            };

            triggerDownload(JSON.stringify(envelope, null, 2), buildFileName());
            toast.show(LangUtil.TOAST_SETTINGS_EXPORTED);
        } catch (error) {
            console.error('ImportExportPage failed to export settings', error);
            toast.show(LangUtil.TOAST_FAILED_TO_SAVE, true);
        } finally {
            isBusy = false;
        }
    };

    const isPlainObject = value => Boolean(value) && typeof value === 'object' && !Array.isArray(value);

    const hasStateShape = value => isPlainObject(value) && isPlainObject(value.app) && isPlainObject(value.providers);

    // Accepts an export envelope or a bare state, and rejects a file that names another type.
    const extractStatePayload = parsed => {
        if (!isPlainObject(parsed) || (parsed.type !== undefined && parsed.type !== envelopeType)) {
            return null;
        }

        const payload = parsed.state === undefined ? parsed : parsed.state;
        return hasStateShape(payload) ? payload : null;
    };

    // A valid file is not applied yet: Import overwrites every provider and option the file lists, so
    // the page first asks, naming the file. The parsed settings wait here until the user confirms.
    const handleImportFile = async (file, confirmation) => {
        if (isBusy || !file) {
            return;
        }

        if (isLocked()) {
            toast.show(LangUtil.TOAST_FAILED_TO_SAVE, true);
            return;
        }

        if (file.size > maxImportBytes) {
            toast.show(LangUtil.TOAST_IMPORT_INVALID, true);
            return;
        }

        isBusy = true;

        try {
            const text = await file.text();
            let parsed;

            try {
                parsed = JSON.parse(text);
            } catch {
                toast.show(LangUtil.TOAST_IMPORT_INVALID, true);
                return;
            }

            const payload = extractStatePayload(parsed);

            if (!payload) {
                toast.show(LangUtil.TOAST_IMPORT_INVALID, true);
                return;
            }

            confirmation.pending = payload;
            confirmation.open(LangUtil.format('importConfirm', [String(file.name ?? '')]));
        } catch (error) {
            // Reading can fail, for example when the file was moved or deleted after it was chosen.
            console.error('ImportExportPage failed to read the import file', error);
            toast.show(LangUtil.TOAST_FAILED_TO_SAVE, true);
        } finally {
            isBusy = false;
        }
    };

    const applyImport = async payload => {
        // A lock can arrive while the question is open; the store refuses too, but this says so plainly.
        if (isBusy || isLocked()) {
            toast.show(LangUtil.TOAST_FAILED_TO_SAVE, true);
            return;
        }

        isBusy = true;

        try {
            await providerStateStore.importState(payload);
            toast.show(LangUtil.TOAST_SETTINGS_IMPORTED);
            document.dispatchEvent(new CustomEvent('osprey:settings-changed'));
        } catch (error) {
            console.error('ImportExportPage failed to import settings', error);
            toast.show(LangUtil.TOAST_FAILED_TO_SAVE, true);
        } finally {
            isBusy = false;
        }
    };

    // Reset All changes every setting, like Import, so it sits beside Import and follows its lock.
    // It runs only from its confirmation (buildControls).
    const handleResetAll = async () => {
        if (isLocked()) {
            return;
        }

        try {
            await providerStateStore.resetAll();
            toast.show(LangUtil.TOAST_ALL_SETTINGS_RESTORED);
            document.dispatchEvent(new CustomEvent('osprey:settings-changed'));
        } catch (error) {
            console.error('ImportExportPage failed to reset all settings', error);
            toast.show(LangUtil.TOAST_FAILED_TO_SAVE, true);
        }
    };

    const buildControls = (runtime = null) => {
        currentRuntime = runtime;

        const wrap = formHelpers.createElement('div', {
            className: 'import-export-actions',
        });

        const exportButton = formHelpers.createElement('button', {
            id: 'exportSettingsBtn',
            type: 'button',
            className: 'reset-btn import-export-btn',
            textContent: LangUtil.EXPORT_SETTINGS,
        });

        exportButton.addEventListener('click', handleExport);

        const importButton = formHelpers.createElement('button', {
            id: 'importSettingsBtn',
            type: 'button',
            className: 'reset-btn import-export-btn',
            textContent: LangUtil.IMPORT_SETTINGS,
            disabled: isLocked(),
        });

        const fileInput = formHelpers.createElement('input', {
            id: 'importSettingsInput',
            type: 'file',
            className: 'import-export-file',
            hidden: true,
        });

        fileInput.accept = 'application/json,.json';

        importButton.addEventListener('click', () => fileInput.click());

        const importConfirmation = formHelpers.createConfirmPanel(importButton, LangUtil.IMPORT_CONFIRM_BUTTON, () => {
            const payload = importConfirmation.pending;
            importConfirmation.pending = null;

            applyImport(payload).then(() => {
                // ignored
            });
        });

        fileInput.addEventListener('change', () => {
            const file = fileInput.files?.[0];
            fileInput.value = '';

            handleImportFile(file, importConfirmation).then(() => {
                // ignored
            });
        });

        const resetAllButton = formHelpers.createElement('button', {
            id: 'resetAllBtn',
            type: 'button',
            className: 'reset-btn reset-all-btn',
            textContent: LangUtil.RESET_ALL,
            disabled: isLocked(),
        });

        const resetConfirmation = formHelpers.createConfirmPanel(resetAllButton, LangUtil.RESET_ALL_CONFIRM_BUTTON, () => {
            handleResetAll().then(() => {
                // ignored
            });
        });

        resetAllButton.addEventListener('click', () => {
            if (!isLocked()) {
                resetConfirmation.open(LangUtil.RESET_ALL_CONFIRM);
            }
        });

        // Reset All goes on its own line below a hairline, apart from the two file actions.
        const divider = formHelpers.createElement('div', {
            className: 'settings-card-divider import-export-divider',
        });

        wrap.append(exportButton, importButton, fileInput, importConfirmation.panel, divider, resetAllButton,
            resetConfirmation.panel);
        return wrap;
    };

    return Object.freeze({
        buildControls,
    });
})();
