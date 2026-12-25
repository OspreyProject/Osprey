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

globalThis.OspreyToast = (() => {
    const formHelpers = globalThis.OspreyFormHelpers;

    const maxToasts = 5;
    const durationMs = 5000;
    let container = null;

    const nodes = Array.from({length: maxToasts});
    const timers = new Int32Array(maxToasts);
    const sequenceIds = new Float64Array(maxToasts);
    const activeStates = new Uint8Array(maxToasts);
    const errorStates = new Uint8Array(maxToasts);
    let sequenceCounter = 0;

    function getContainer() {
        if (container) {
            return container;
        }

        container = formHelpers.createElement('div', {
            className: 'toast-container',
            role: 'status',
        });

        container.setAttribute('aria-live', 'polite');

        container.addEventListener('click', e => {
            const card = e.target.closest('.toast-notification');

            if (card?._poolIndex !== undefined) {
                const idx = card._poolIndex;

                if (activeStates[idx] === 1) {
                    dismiss(idx);
                }
            }
        });

        container.addEventListener('transitionend', e => {
            const card = e.target;

            if (card.classList?.contains('toast-notification') && !card.classList.contains('toast-visible')) {
                card.style.display = 'none';
            }
        });

        (document.body ?? document.documentElement).appendChild(container);
        return container;
    }

    function dismiss(index) {
        /* c8 ignore next 2 -- every caller (click handler, eviction, and the timer, which dismiss clears) only passes an active slot */
        if (activeStates[index] === 0) {
            return;
        }

        const card = nodes[index];
        card.classList.remove('toast-visible');

        if (timers[index] !== 0) {
            globalThis.clearTimeout(timers[index]);
            timers[index] = 0;
        }

        activeStates[index] = 0;
    }

    // isError colors the toast red. A failure also persists until dismissed; a red notice of a change
    // that worked (turning every provider off) passes persist = false so it fades like a success.
    function show(message, isError = false, persist = isError) {
        const toastContainer = getContainer();

        let targetIndex = -1;
        let oldestIndex = -1;
        let oldestSeq = Infinity;

        for (let i = 0; i < maxToasts; i++) {
            if (activeStates[i] === 0) {
                targetIndex = i;
                break;
            }

            if (sequenceIds[i] < oldestSeq) {
                oldestSeq = sequenceIds[i];
                oldestIndex = i;
            }
        }

        if (targetIndex === -1) {
            targetIndex = oldestIndex;
            dismiss(targetIndex);
        }

        let card = nodes[targetIndex];

        if (!card) {
            card = formHelpers.createElement('div', {
                className: 'toast-notification',
            });

            card._poolIndex = targetIndex;
            card.style.display = 'none';
            toastContainer.appendChild(card);
            nodes[targetIndex] = card;
        }

        sequenceIds[targetIndex] = ++sequenceCounter;
        activeStates[targetIndex] = 1;
        errorStates[targetIndex] = persist ? 1 : 0;

        // A failure stays until the person dismisses it, so it gets a close button a keyboard can
        // reach; clicking anywhere on a card still dismisses it too.
        const text = formHelpers.createElement('span', {className: 'toast-message', textContent: message});

        if (persist) {
            card.replaceChildren(text, formHelpers.createElement('button', {
                className: 'toast-close',
                ariaLabel: LangUtil.TOAST_DISMISS_LABEL,
                attributes: {type: 'button'},
                textContent: '\u00D7',
            }));
        } else {
            card.replaceChildren(text);

            // A success means the latest action worked, so an earlier failure no longer applies.
            for (let i = 0; i < maxToasts; i++) {
                if (i !== targetIndex && activeStates[i] === 1 && errorStates[i] === 1) {
                    dismiss(i);
                }
            }
        }

        card.className = `toast-notification ${isError ? 'toast-error' : 'toast-success'}${persist ? ' toast-persist' : ''}`;
        card.style.display = '';
        card.style.pointerEvents = 'auto';

        globalThis.requestAnimationFrame(() => {
            globalThis.requestAnimationFrame(() => {
                if (activeStates[targetIndex] === 1) {
                    card.classList.add('toast-visible');
                }
            });
        });

        if (!persist) {
            timers[targetIndex] = globalThis.setTimeout(() => dismiss(targetIndex), durationMs);
        }
    }

    // Screen readers ignore live regions inserted together with their content, so create it up front.
    getContainer();

    return Object.freeze({
        show,
    });
})();
