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

globalThis.OspreyCatalogValidator = (() => {
    const providerGroups = globalThis.OspreyProviderGroups;

    const validKinds = new Set(['proxy_builtin', 'direct_static']);
    const validLookupTargets = new Set(['hostname', 'url']);
    const validReportTypes = new Set(['mailto_false_positive', 'external_url', 'url_template', 'none']);
    const validProtocols = new Set(['http:', 'https:', 'mailto:']);
    const validRequestMethods = new Set(['GET', 'POST']);

    const validRuleOperators = new Set([
        'exists', 'not_exists', 'truthy', 'falsy', 'equals', 'not_equals',
        'contains', 'greater_than', 'less_than', 'greater_or_equal', 'less_or_equal', 'regex',
    ]);

    const idPattern = /^[a-z0-9-]+$/;
    const categoryKeyPattern = /^[a-z0-9_]+$/;
    // The address is placed before the link's own query, so it must not carry one of its own.
    const reportEmailPattern = /^[^\s@?&#/:%]+@[^\s@?&#/:%]+\.[^\s@?&#/:%]+$/;
    // Matches idPattern but collides with Object.prototype members used as keys on plain-object state.
    const reservedIds = new Set(['constructor', 'prototype']);
    const maxRegexPatternLength = 512;

    const isSafeRegexPattern = pattern => {
        if (typeof pattern !== 'string' || pattern.length > maxRegexPatternLength) {
            return false;
        }

        let inClass = false;
        let quantifiers = 0;

        for (let i = 0; i < pattern.length; i++) {
            const char = pattern[i];

            if (char === '\\') {
                if (++i >= pattern.length || /[1-9]/.test(pattern[i])) {
                    return false;
                }
                continue;
            }

            if (char === '[' && !inClass) {
                inClass = true;
            } else if (char === ']' && inClass) {
                inClass = false;
            } else if (!inClass) {
                if (char === '(' || char === ')' || char === '|' || char === '{' || char === '}') {
                    return false;
                }
                if (char === '*' || char === '+' || char === '?') {
                    if (++quantifiers > 1) {
                        return false;
                    }
                }
            }
        }
        return !inClass;
    };

    const isPrivateHost = hostname => {
        /* c8 ignore next 3 -- both callers pass the hostname of a parsed http: URL, which is never empty */
        const host = String(hostname || '').toLowerCase();

        if (!host) {
            return false;
        }

        if (host === 'localhost' || host === '[::1]' || host.endsWith('.localhost') || host.endsWith('.local')) {
            return true;
        }

        const v4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);

        if (!v4) {
            return false;
        }

        const a = Number(v4[1]);
        const b = Number(v4[2]);

        if (a === 127 || a === 10) {
            return true;
        }

        if (a === 192 && b === 168) {
            return true;
        }

        if (a === 169 && b === 254) {
            return true;
        }
        return a === 172 && b >= 16 && b <= 31;
    };

    const templateRegex = /{lookupValue}|{hostname}|{url}|{apiKey}|{api_key}/g;

    const urlValidationCache = new Map();

    const fail = (message, ErrorType = Error) => {
        throw new ErrorType(message);
    };

    const requireObject = (value, message) => value !== null && typeof value === 'object' && !Array.isArray(value) || fail(message);
    const requireString = (value, message) => typeof value === 'string' && value.trim().length > 0 || fail(message);
    const requireArray = (value, message) => Array.isArray(value) || fail(message, TypeError);
    const requireBoolean = (value, message) => typeof value === 'boolean' || fail(message, TypeError);
    const requireOneOf = (value, validSet, message) => validSet.has(value) || fail(message);
    const requirePattern = (value, pattern, message) => typeof value === 'string' && pattern.test(value) || fail(message);

    const addUnique = (set, value, message) => {
        if (set.has(value)) {
            fail(message);
        }

        set.add(value);
    };

    // Returns why the URL is rejected (to follow the field label), or '' when it is accepted.
    const findUrlProblem = strValue => {
        let parsed;

        try {
            parsed = new URL(strValue);
        } catch {
            return 'must be a valid URL';
        }

        if (!validProtocols.has(parsed.protocol)) {
            return 'uses an unsupported protocol';
        }

        if (parsed.protocol === 'http:' && !isPrivateHost(parsed.hostname)) {
            return 'must use https for non-private hosts';
        }
        return '';
    };

    const ensureUrl = (label, value) => {
        const strValue = String(value || '');
        let problem = urlValidationCache.get(strValue);

        if (problem === undefined) {
            problem = findUrlProblem(strValue);

            if (urlValidationCache.size >= 2048) {
                urlValidationCache.clear();
            }
            urlValidationCache.set(strValue, problem);
        }

        if (problem) {
            fail(`${label} ${problem}`);
        }
    };

    const validateReport = (definition, report) => {
        requireObject(report, `Missing report template for ${definition.id}`);
        requireOneOf(report.type, validReportTypes, `Invalid report type for ${definition.id}: ${report.type}`);

        switch (report.type) {
            case 'mailto_false_positive':
                if (typeof report.email !== 'string' || !reportEmailPattern.test(report.email)) {
                    fail(`Invalid report email for ${definition.id}`);
                }

                requireString(report.productName, `Missing report product name for ${definition.id}`);
                break;

            case 'external_url':
                ensureUrl(`External report URL for ${definition.id}`, report.url);
                break;

            case 'url_template':
                if (typeof report.template !== 'string' ||
                    (!report.template.includes('{url}') && !report.template.includes('{hostname}'))) {
                    fail(`URL-template report for ${definition.id} must include {url} or {hostname}`);
                }

                ensureUrl(`Template report URL for ${definition.id}`,
                    report.template.replaceAll('{url}', 'https%3A%2F%2Fexample.com').replaceAll('{hostname}', 'example.com'));
                break;
        }
    };

    const validateBlockCategories = definition => {
        if (definition.blockCategories === undefined) {
            return;
        }

        requireArray(definition.blockCategories, `Block categories must be an array for ${definition.id}`);
        const keys = new Set();

        for (const category of definition.blockCategories) {
            requireObject(category, `Invalid block category for ${definition.id}`);
            requirePattern(category.key, categoryKeyPattern, `Invalid block category key for ${definition.id}`);
            addUnique(keys, category.key, `Duplicate block category for ${definition.id}: ${category.key}`);
            requireString(category.label, `Missing block category label for ${definition.id}`);

            for (const flag of ['defaultEnabled', 'managedOnly']) {
                if (category[flag] !== undefined) {
                    requireBoolean(category[flag], `Invalid block category ${flag} flag for ${definition.id}`);
                }
            }
        }
    };

    const validateDirectRequestRule = (definition, rule) => {
        requireObject(rule, `Invalid response rule for ${definition.id}`);
        requireString(rule.path, `Response rule path missing for ${definition.id}`);
        requireOneOf(String(rule.operator || 'equals'), validRuleOperators, `Invalid response rule operator for ${definition.id}`);
        requireString(rule.result, `Response rule result missing for ${definition.id}`);

        // The rule engine skips a condition it cannot parse, so a typo would make a block rule
        // never match. Without the engine loaded the condition cannot be checked, so it is refused.
        if (rule.condition !== undefined && (typeof rule.condition !== 'string' ||
            rule.condition.trim() && !globalThis.OspreyResponseRuleEngine?.parseCondition?.(rule.condition))) {
            fail(`Invalid response rule condition for ${definition.id}`);
        }

        if (String(rule.operator || '') === 'regex') {
            const pattern = String(rule.value == null ? '' : rule.value);

            if (!isSafeRegexPattern(pattern)) {
                fail(`Unsafe response rule regex for ${definition.id}`);
            }

            // Constructing the RegExp is the check: an invalid pattern throws.
            try {
                // jshint -W031
                new RegExp(pattern);
                // jshint +W031
            } catch {
                fail(`Invalid response rule regex for ${definition.id}`);
            }
        }
    };

    const templateReplacer = match => {
        switch (match) {
            case '{url}':
                return 'https://example.com';

            case '{apiKey}':
            case '{api_key}':
                return 'sample';

            default:
                return 'example.com';
        }
    };

    const validateDirectRequest = definition => {
        const request = definition.request;
        const responseRules = definition.responseRules;

        requireObject(request, `Missing request definition for ${definition.id}`);
        requireString(request.urlTemplate, `Missing request URL template for ${definition.id}`);

        const template = request.urlTemplate.replace(templateRegex, templateReplacer);

        ensureUrl(`Request URL for ${definition.id}`, template);

        const method = String(request.method || 'GET').toUpperCase();
        requireOneOf(method, validRequestMethods, `Invalid request method for ${definition.id}`);
        requireArray(request.headers, `Headers must be an array for ${definition.id}`);
        requireArray(responseRules, `Direct provider ${definition.id} must declare response rules`);

        const rulesLength = responseRules.length;

        if (rulesLength === 0) {
            fail(`Direct provider ${definition.id} must declare response rules`);
        }

        for (let i = 0; i < rulesLength; i++) {
            validateDirectRequestRule(definition, responseRules[i]);
        }
    };

    const validateAliases = (definition, aliases) => {
        addUnique(aliases, definition.id, `Alias collision on provider id: ${definition.id}`);

        const definitionAliases = definition.aliases;

        if (definitionAliases !== undefined && definitionAliases !== null) {
            requireArray(definitionAliases, `Aliases must be an array on ${definition.id}`);
            const aliasLength = definitionAliases.length;

            for (let i = 0; i < aliasLength; i++) {
                const alias = definitionAliases[i];
                requireString(alias, `Invalid alias on ${definition.id}`);

                if (alias !== definition.id) {
                    addUnique(aliases, alias, `Duplicate alias: ${alias}`);
                }
            }
        }
    };

    const validateProxyBuiltin = (definition, proxyEndpoints) => {
        const proxyBaseUrl = definition.proxyBaseUrl;

        if (typeof proxyBaseUrl !== 'string' || !proxyBaseUrl.startsWith('http')) {
            fail(`Invalid proxy base URL for ${definition.id}`);
        }

        let parsedProxyBase = null;

        try {
            parsedProxyBase = new URL(proxyBaseUrl);
        } catch {
            fail(`Invalid proxy base URL for ${definition.id}`);
            return;
        }

        if (parsedProxyBase.protocol !== 'https:' &&
            !(parsedProxyBase.protocol === 'http:' && isPrivateHost(parsedProxyBase.hostname))) {
            fail(`Proxy base URL for ${definition.id} must use https for non-private hosts`);
        }

        requirePattern(definition.endpoint, idPattern, `Invalid proxy endpoint for ${definition.id}`);
        addUnique(proxyEndpoints, definition.endpoint, `Duplicate proxy endpoint: ${definition.endpoint}`);
    };

    const validateDefinition = (definition, state) => {
        requireObject(definition, 'Catalog entry must be an object');

        const id = definition.id;
        const kind = definition.kind;

        requireOneOf(kind, validKinds, `Invalid provider kind for ${id}: ${kind}`);
        requirePattern(id, idPattern, `Invalid provider id: ${id}`);

        if (reservedIds.has(id)) {
            fail(`Reserved provider id: ${id}`);
        }

        addUnique(state.ids, id, `Duplicate provider id: ${id}`);
        validateAliases(definition, state.aliases);

        if (!state.groups.has(definition.group)) {
            fail(`Unknown provider group for ${id}: ${definition.group}`);
        }

        requireString(definition.displayName, `Missing displayName for ${id}`);
        requireBoolean(definition.enabledByDefault, `Missing enabledByDefault boolean for ${id}`);
        requireOneOf(definition.lookupTarget, validLookupTargets, `Invalid lookup target for ${id}: ${definition.lookupTarget}`);

        if (definition.bypassBlockingThreshold !== undefined && definition.bypassBlockingThreshold !== null) {
            requireBoolean(definition.bypassBlockingThreshold, `Invalid bypassBlockingThreshold flag for ${id}`);
        }

        requireString(definition.icon, `Icon path must be a string for ${id}`);
        requireArray(definition.tags, `Tags must be an array for ${id}`);
        validateReport(definition, definition.report);
        validateBlockCategories(definition);

        if (kind === 'proxy_builtin') {
            validateProxyBuiltin(definition, state.proxyEndpoints);
        } else if (kind === 'direct_static') {
            validateDirectRequest(definition);
        }
    };

    const validate = definitions => {
        if (!Array.isArray(definitions)) {
            return;
        }

        const state = {
            ids: new Set(),
            aliases: new Set(),
            proxyEndpoints: new Set(),
            groups: new Set(Object.keys(providerGroups || {})),
        };

        const len = definitions.length;

        for (let i = 0; i < len; i++) {
            validateDefinition(definitions[i], state);
        }
    };

    const seedStateFromExisting = existingDefinitions => {
        const state = {
            ids: new Set(),
            aliases: new Set(),
            proxyEndpoints: new Set(),
            groups: new Set(Object.keys(providerGroups || {})),
        };

        if (!Array.isArray(existingDefinitions)) {
            return state;
        }

        for (const definition of existingDefinitions) {
            if (!definition) {
                continue;
            }

            if (definition.id) {
                state.ids.add(definition.id);
                state.aliases.add(definition.id);
            }

            if (Array.isArray(definition.aliases)) {
                for (const alias of definition.aliases) {
                    if (alias) {
                        state.aliases.add(alias);
                    }
                }
            }

            if (definition.kind === 'proxy_builtin' && definition.endpoint) {
                state.proxyEndpoints.add(definition.endpoint);
            }
        }
        return state;
    };

    const validateCustom = (customDefinitions, existingDefinitions) => {
        const valid = [];
        const errors = [];

        if (!Array.isArray(customDefinitions)) {
            return {valid, errors};
        }

        let committed = seedStateFromExisting(existingDefinitions);

        for (const candidate of customDefinitions) {
            const trial = {
                ids: new Set(committed.ids),
                aliases: new Set(committed.aliases),
                proxyEndpoints: new Set(committed.proxyEndpoints),
                groups: committed.groups,
            };

            try {
                // A shared group sends one request built from its first member and scores every member
                // as a direct provider, so custom providers, whose kinds and requests differ, can't join one.
                if (candidate && typeof candidate === 'object' && Object.hasOwn(candidate, 'sharedRequestGroup')) {
                    fail(`Custom provider ${candidate.id} cannot set sharedRequestGroup`);
                }

                validateDefinition(candidate, trial);
                valid.push(candidate);
                committed = trial;
            } catch (error) {
                errors.push({
                    id: candidate && typeof candidate === 'object' ? candidate.id : undefined,
                    message: error?.message ? error.message : String(error),
                });
            }
        }
        return {valid, errors};
    };

    return Object.freeze({
        validate,
        validateCustom,
        isSafeRegexPattern,
    });
})();
