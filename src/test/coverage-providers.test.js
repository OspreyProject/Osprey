/*
 * Copyright (C) 2024-2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
'use strict';

const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const main = path.join(__dirname, '..', 'main');
const load = (context, file) => vm.runInContext(
    readFileSync(path.join(main, file), 'utf8'), context, {filename: file},
);
const deferred = () => {
    let resolve;
    let reject;
    const promise = new Promise((done, fail) => {
        resolve = done;
        reject = fail;
    });
    return {promise, resolve, reject};
};
const tick = () => new Promise(resolve => setImmediate(resolve));
const waitFor = async (condition, label = 'condition') => {
    for (let i = 0; i < 100; i++) {
        if (condition()) {
            return;
        }
        await tick();
    }
    assert.fail(`timed out waiting for ${label}`);
};
const copy = value => JSON.parse(JSON.stringify(value));

const createConsole = () => {
    const logs = {warn: [], info: [], debug: [], error: []};
    const console = {};

    for (const level of Object.keys(logs)) {
        console[level] = (...args) => logs[level].push(args.map(String).join(' '));
    }
    return {console, logs};
};

// ---------------------------------------------------------------------------------------------
// provider-groups.js and proxy-builtins.js
// ---------------------------------------------------------------------------------------------

test('provider groups are frozen and ordered partners, filters, feeds, custom', () => {
    const context = vm.createContext({});
    load(context, 'providers/provider-groups.js');
    const groups = context.OspreyProviderGroups;
    assert.equal(Object.isFrozen(groups), true);
    assert.deepEqual(
        Object.values(groups).sort((a, b) => a.order - b.order).map(group => group.id),
        ['official_partners', 'security_filters', 'feeds', 'direct_integrations'],
    );

    for (const [key, group] of Object.entries(groups)) {
        assert.equal(group.id, key);
        assert.equal(Object.isFrozen(group), true);
    }
});

test('proxy builtins are built once, frozen, and pass catalog validation', () => {
    const context = vm.createContext({URL, console: createConsole().console});
    load(context, 'providers/provider-groups.js');
    load(context, 'providers/proxy-builtins.js');
    load(context, 'catalog/catalog-validator.js');

    assert.equal(context.OspreyDefaultProxyBaseUrl, 'https://api.osprey.ac');
    const builtins = context.OspreyProxyBuiltins;
    assert.equal(context.OspreyProxyBuiltins, builtins, 'the getter replaces itself with the built array');
    const descriptor = Object.getOwnPropertyDescriptor(context, 'OspreyProxyBuiltins');
    assert.equal(descriptor.writable, false);
    assert.equal(descriptor.configurable, false);
    assert.equal(Object.isFrozen(builtins), true);
    assert.equal(builtins.length, 17);

    assert.doesNotThrow(() => context.OspreyCatalogValidator.validate(builtins));

    const byId = new Map(builtins.map(definition => [definition.id, definition]));

    for (const definition of builtins) {
        assert.equal(Object.isFrozen(definition), true, definition.id);
        assert.equal(definition.kind, 'proxy_builtin', definition.id);
        assert.equal(definition.proxyBaseUrl, 'https://api.osprey.ac', definition.id);
        assert.equal(definition.endpoint, definition.id, definition.id);
        assert.match(definition.website, /^https:\/\/.+utm_source=osprey$/, definition.id);
    }

    // hostnameBuiltin forces hostname lookups and the hostname_only tag.
    assert.equal(byId.get('cloudflare').lookupTarget, 'hostname');
    assert.deepEqual([...byId.get('cloudflare').tags], ['proxy', 'hostname_only']);
    assert.deepEqual(copy(byId.get('cloudflare').report), {
        type: 'url_template', template: 'https://radar.cloudflare.com/domains/feedback/{hostname}',
    });
    // Plain builtins keep URL lookups unless they ask otherwise.
    assert.equal(byId.get('alphamountain').lookupTarget, 'url');
    assert.equal(byId.get('adguard-dns').lookupTarget, 'hostname');
    assert.deepEqual([...byId.get('alphamountain').blockCategories].map(category => [category.key, category.defaultEnabled]),
        [['suspicious', false], ['newly_registered', false], ['dynamic_dns', false]]);
    assert.equal(byId.get('bforeai').blockCategories.length, 0);
    assert.equal(byId.get('bforeai').bypassBlockingThreshold, false);
    assert.equal(byId.get('alphamountain').bypassBlockingThreshold, true);
    assert.deepEqual(copy(byId.get('izoologic').report), {
        type: 'mailto_false_positive', email: 'reporting.cti@izoologic.com', productName: 'iZOOlogic GetUrlVerdict API',
    });
});

test('providers the proxy looks up by host share one cache key across a host\'s pages', () => {
    const context = vm.createContext({URL, console: createConsole().console});
    load(context, 'providers/provider-groups.js');
    load(context, 'providers/proxy-builtins.js');
    load(context, 'platform/url-service.js');
    const byId = new Map(context.OspreyProxyBuiltins.map(definition => [definition.id, definition]));
    const keyFor = (id, url) => context.OspreyUrlService.lookupValueForTarget(url, byId.get(id).lookupTarget || 'url');

    // PrecisionSec (isStripToHost) and BforeAI (isStripToBareHost) answer for the host in
    // OspreyProxy, so a verdict, and a user's continue past it, cover every page of the host.
    for (const id of ['precisionsec', 'bforeai']) {
        assert.equal(keyFor(id, 'https://shop.example/login?step=1'), keyFor(id, 'https://shop.example/checkout'), id);
        assert.equal(byId.get(id).lookupTarget, 'hostname', id);
    }

    assert.deepEqual([...byId.get('precisionsec').tags], ['proxy', 'hostname_only', 'partner']);
    assert.deepEqual([...byId.get('bforeai').tags], ['proxy', 'hostname_only', 'partner']);

    // Providers the proxy looks up by full URL keep per-URL keys.
    for (const id of ['alphamountain', 'chainpatrol', 'izoologic']) {
        assert.notEqual(keyFor(id, 'https://shop.example/login'), keyFor(id, 'https://shop.example/checkout'), id);
    }
});

// ---------------------------------------------------------------------------------------------
// provider-catalog.js
// ---------------------------------------------------------------------------------------------

const createRealCatalog = () => {
    const {console, logs} = createConsole();
    const context = vm.createContext({URL, console});
    load(context, 'providers/provider-groups.js');
    load(context, 'platform/protection-result.js');
    load(context, 'providers/proxy-builtins.js');
    load(context, 'catalog/catalog-validator.js');
    load(context, 'providers/provider-catalog.js');
    return {catalog: context.OspreyProviderCatalog, logs, context};
};

test('the catalog resolves built-in providers by id and alias and warns on unknown ids', () => {
    const {catalog, logs} = createRealCatalog();
    const all = catalog.getAllDefinitions();
    assert.equal(all.length, 17);
    assert.equal(Object.isFrozen(all), true);

    const builtins = catalog.getBuiltins();
    assert.equal(builtins.length, 17);
    builtins.pop();
    assert.equal(catalog.getBuiltins().length, 17, 'getBuiltins returns a copy');

    assert.equal(catalog.getDefinition('alphamountain').displayName, 'AlphaMountain');
    assert.equal(catalog.getDefinition('alphaMountain').id, 'alphamountain');
    assert.equal(catalog.getDefinition(''), null);
    assert.equal(catalog.getDefinition(null), null);
    assert.equal(logs.warn.length, 0);

    assert.equal(catalog.getDefinition('   '), null);
    assert.equal(logs.warn.length, 0, 'a blank id is not worth a warning');
    assert.equal(catalog.getDefinition(' nope '), null);
    assert.deepEqual(logs.warn, ['OspreyProviderCatalog could not resolve provider \'nope\'']);
});

test('custom definitions are added without shadowing built-in ids or aliases', () => {
    const {catalog, logs} = createRealCatalog();
    const notified = [];
    catalog.onCustomDefinitionsChanged(() => notified.push('first'));
    catalog.onCustomDefinitionsChanged('not a function');
    catalog.onCustomDefinitionsChanged(() => {
        throw new Error('listener broke');
    });
    catalog.onCustomDefinitionsChanged(() => notified.push('last'));

    const myFeed = {id: 'my-feed', aliases: ['alphaMountain', '', 'myFeed', 'shared'], kind: 'direct_static'};
    const other = {id: 'other', aliases: ['shared', 'otherAlias']};
    const accepted = catalog.setCustomDefinitions([
        null, 'string', {}, {id: ''},
        {id: 'alphamountain'},
        {id: 'alphaMountain'},
        myFeed,
        {id: 'my-feed', aliases: ['second']},
        other,
    ]);

    assert.equal(accepted, 2);
    assert.deepEqual(notified, ['first', 'last'], 'a throwing listener does not stop the others');
    assert.equal(logs.error.length, 1);
    assert.match(logs.error[0], /custom definitions listener failed/);
    assert.deepEqual(logs.warn, [
        'OspreyProviderCatalog ignoring custom provider with conflicting id \'alphamountain\'',
        'OspreyProviderCatalog ignoring custom provider with conflicting id \'alphaMountain\'',
        'OspreyProviderCatalog ignoring custom provider with conflicting id \'my-feed\'',
    ]);

    const all = catalog.getAllDefinitions();
    assert.equal(all.length, 19);
    assert.equal(Object.isFrozen(all), true);
    assert.equal(all[17], myFeed);
    assert.equal(all[18], other);

    assert.equal(catalog.getDefinition('my-feed'), myFeed);
    assert.equal(catalog.getDefinition('myFeed'), myFeed);
    assert.equal(catalog.getDefinition('shared'), myFeed, 'the first custom provider keeps a shared alias');
    assert.equal(catalog.getDefinition('otherAlias'), other);
    assert.equal(catalog.getDefinition('alphaMountain').id, 'alphamountain', 'a custom alias cannot shadow a built-in one');
    assert.equal(catalog.getDefinition('second'), null);

    assert.equal(catalog.isCustomProvider('my-feed'), true);
    assert.equal(catalog.isCustomProvider('otherAlias'), true);
    assert.equal(catalog.isCustomProvider('alphamountain'), false);
    assert.equal(catalog.isCustomProvider(''), false);

    // A later document replaces the custom set wholesale; a non-array clears it.
    assert.equal(catalog.setCustomDefinitions('not an array'), 0);
    assert.equal(catalog.getAllDefinitions().length, 17);
    assert.equal(catalog.isCustomProvider('my-feed'), false);
    assert.equal(catalog.getDefinition('myFeed'), null);
    assert.deepEqual(notified, ['first', 'last', 'first', 'last']);
});

test('the catalog tolerates missing builtins, validator, and protection results', () => {
    const {console, logs} = createConsole();
    const context = vm.createContext({console});
    load(context, 'providers/provider-catalog.js');
    const catalog = context.OspreyProviderCatalog;
    assert.equal(catalog.getAllDefinitions().length, 0);
    assert.equal(catalog.getBuiltins().length, 0);
    assert.equal(catalog.supportsBlockingResult({}, 'malicious'), false, 'no result types means nothing blocks');
    assert.equal(catalog.getDefinition('anything'), null);
    assert.equal(logs.warn.length, 1);
});

test('the catalog skips empty builtin slots and maps aliases only for entries that have them', () => {
    const {console, logs} = createConsole();
    const validated = [];
    const context = vm.createContext({
        console,
        OspreyProxyBuiltins: [
            null,
            {aliases: ['orphan']},
            {id: 'a', aliases: 'not-an-array'},
            {id: 'b', aliases: ['bee']},
        ],
        OspreyCatalogValidator: {validate: 'not a function'},
    });
    load(context, 'providers/provider-catalog.js');
    const catalog = context.OspreyProviderCatalog;
    assert.deepEqual([...catalog.getAllDefinitions()].map(definition => definition.id ?? null), [null, 'a', 'b']);
    assert.equal(catalog.getDefinition('bee').id, 'b');
    assert.equal(catalog.getDefinition('a').id, 'a');
    assert.equal(catalog.getDefinition('orphan'), null, 'an alias of an entry without an id resolves to nothing');
    assert.equal(validated.length, 0);
    assert.equal(logs.warn.length, 1);

    const validatingContext = vm.createContext({
        console,
        OspreyProxyBuiltins: [{id: 'z'}],
        OspreyCatalogValidator: {validate: definitions => validated.push(definitions.length)},
    });
    load(validatingContext, 'providers/provider-catalog.js');
    assert.deepEqual(validated, [1]);
});

test('an invalid built-in definition stops the catalog from loading', () => {
    const context = vm.createContext({
        URL,
        console: createConsole().console,
        OspreyProxyBuiltins: [{id: 'broken', kind: 'mystery'}],
    });
    load(context, 'providers/provider-groups.js');
    load(context, 'catalog/catalog-validator.js');
    assert.throws(() => load(context, 'providers/provider-catalog.js'), /Invalid provider kind for broken: mystery/);
    assert.equal(context.OspreyProviderCatalog, undefined);
});

test('requiresApiKey detects key placeholders only on direct providers', () => {
    const {catalog} = createRealCatalog();
    const direct = request => ({kind: 'direct_static', request});
    const cases = [
        [null, false],
        [{kind: 'proxy_builtin', tags: ['api_key_required']}, false],
        [{kind: 'direct_static', tags: ['api_key_required']}, true],
        [{kind: 'direct_static', tags: 'api_key_required'}, false],
        [direct(undefined), false],
        // Exactly the placeholders request-builder substitutes: {apiKey} and {api_key}.
        [direct({urlTemplate: 'https://x.example/?key={apiKey}'}), true],
        [direct({urlTemplate: 'https://x.example/?key={api_key}'}), true],
        [direct({urlTemplate: 'https://x.example/?key={apikey}'}), false],
        [direct({urlTemplate: 'https://x.example/?key={APIKEY}'}), false],
        [direct({bodyTemplate: '{"k":"{apiKey}"}'}), true],
        [direct({headers: [{value: 'Bearer {apiKey}'}]}), true],
        [direct({urlTemplate: 42, bodyTemplate: '{"k":"{api_key}"}'}), true],
        [direct({urlTemplate: '', bodyTemplate: 7}), false],
        [direct({headers: [null, {value: 5}, {value: 'plain'}, {value: 'Bearer {api_key}'}]}), true],
        [direct({headers: [{value: 'plain'}]}), false],
        [direct({headers: {value: '{api_key}'}}), false],
    ];

    for (const [definition, expected] of cases) {
        assert.equal(catalog.requiresApiKey(definition), expected, JSON.stringify(definition));
    }

    for (const builtin of catalog.getBuiltins()) {
        assert.equal(catalog.requiresApiKey(builtin), false, builtin.id);
    }
});

test('supportsBlockingResult accepts only blocking results the provider declares', () => {
    const {catalog} = createRealCatalog();
    assert.equal(catalog.supportsBlockingResult({}, null), false);
    assert.equal(catalog.supportsBlockingResult({}, ''), false);
    assert.equal(catalog.supportsBlockingResult({}, 'allowed'), false);
    assert.equal(catalog.supportsBlockingResult({}, 'malicious'), true);
    assert.equal(catalog.supportsBlockingResult(null, 'malicious'), false);
    assert.equal(catalog.supportsBlockingResult({blockingResults: ['phishing']}, 'phishing'), true);
    assert.equal(catalog.supportsBlockingResult({blockingResults: ['phishing']}, 'malicious'), false);
});

test('resolveIconUrl makes icon paths relative to the calling page', () => {
    const {catalog} = createRealCatalog();
    assert.equal(catalog.resolveIconUrl({icon: 'assets/a.avif'}), '../../assets/a.avif');
    assert.equal(catalog.resolveIconUrl({icon: '//assets/a.avif'}, 1), '../assets/a.avif');
    assert.equal(catalog.resolveIconUrl({icon: '/assets/a.avif'}, 0), 'assets/a.avif');
    assert.equal(catalog.resolveIconUrl({icon: '///'}), '');
    assert.equal(catalog.resolveIconUrl({icon: '/'}, 0), '');
    assert.equal(catalog.resolveIconUrl({icon: 5}), '');
    assert.equal(catalog.resolveIconUrl({icon: ''}), '');
    assert.equal(catalog.resolveIconUrl(null), '');
});

// ---------------------------------------------------------------------------------------------
// catalog-validator.js
// ---------------------------------------------------------------------------------------------

const createValidator = ({groups = true} = {}) => {
    const context = vm.createContext({URL, console: createConsole().console});

    if (groups) {
        load(context, 'providers/provider-groups.js');
    }

    load(context, 'catalog/catalog-validator.js');
    return context.OspreyCatalogValidator;
};

const directDefinition = overrides => ({
    id: 'test-feed', kind: 'direct_static', group: 'feeds', displayName: 'Test Feed',
    enabledByDefault: true, lookupTarget: 'url', icon: 'icon.svg', tags: [],
    report: {type: 'none'},
    request: {urlTemplate: 'https://feed.example/check?u={url}', headers: []},
    responseRules: [{path: 'verdict', operator: 'equals', value: 'bad', result: 'malicious'}],
    ...overrides,
});

const proxyDefinition = overrides => ({
    id: 'test-proxy', kind: 'proxy_builtin', group: 'feeds', displayName: 'Test Proxy',
    enabledByDefault: false, lookupTarget: 'hostname', icon: 'icon.svg', tags: ['proxy'],
    report: {type: 'none'}, proxyBaseUrl: 'https://proxy.example', endpoint: 'test-proxy',
    ...overrides,
});

const errorFor = (validator, definition, existing = []) => {
    const {valid, errors} = validator.validateCustom([definition], existing);
    assert.equal(valid.length + errors.length, 1);
    return errors.length > 0 ? errors[0].message : null;
};

test('isSafeRegexPattern rejects patterns that could backtrack or reference groups', () => {
    const {isSafeRegexPattern} = createValidator();
    const cases = [
        [5, false],
        ['a'.repeat(512), true],
        ['a'.repeat(513), false],
        ['abc\\', false],
        ['(a)\\1', false],
        ['a\\1', false],
        ['\\d+\\.example', true],
        ['[(|){}]+', true],
        ['[[]', true],
        ['a]', true],
        ['[abc', false],
        ['a+b*', false],
        ['a?', true],
        ['(a)', false],
        ['a{2}', false],
        ['a|b', false],
    ];

    for (const [pattern, expected] of cases) {
        assert.equal(isSafeRegexPattern(pattern), expected, String(pattern).slice(0, 20));
    }
});

test('validate accepts well-formed catalogs and throws on the first invalid entry', () => {
    const validator = createValidator();
    assert.equal(validator.validate('not an array'), undefined);
    assert.doesNotThrow(() => validator.validate([directDefinition(), proxyDefinition()]));
    assert.throws(() => validator.validate([directDefinition(), directDefinition()]), /^Error: Duplicate provider id: test-feed$/);
    assert.throws(() => validator.validate([null]), /Catalog entry must be an object/);
    assert.throws(() => validator.validate([[]]), /Catalog entry must be an object/);
    assert.throws(() => validator.validate([proxyDefinition(), proxyDefinition({id: 'second'})]),
        /Duplicate proxy endpoint: test-proxy/);
});

test('validateCustom rejects a response rule whose condition does not parse', () => {
    // Background load order: the validator first, the rule engine later.
    const context = vm.createContext({URL, console: createConsole().console});
    load(context, 'providers/provider-groups.js');
    load(context, 'catalog/catalog-validator.js');
    load(context, 'platform/response-rule-engine.js');
    const validator = context.OspreyCatalogValidator;
    const engine = context.OspreyResponseRuleEngine;
    const withCondition = condition => directDefinition({
        responseRules: [{path: 'verdict', condition, result: 'malicious'}],
    });
    const invalid = 'Invalid response rule condition for test-feed';

    // The engine skips a condition it cannot parse, so the provider would never block.
    assert.equal(engine.evaluateRules({verdict: 'bad'}, [{condition: 'response.verdict = "bad"', result: 'malicious'}]), 'ALLOWED');
    assert.equal(engine.evaluateRules({verdict: 'bad'}, [{condition: 'response.verdict === "bad"', result: 'malicious'}]), 'MALICIOUS');

    assert.equal(errorFor(validator, withCondition('response.verdict === "bad" && response.score > 5')), null);
    for (const typo of ['response.verdict = "bad"', 'verdict === "bad"', 'response.verdict === "bad" &&', '(response.verdict === "bad"']) {
        assert.equal(errorFor(validator, withCondition(typo)), invalid, typo);
    }
    assert.equal(errorFor(validator, withCondition(5)), invalid);
    // A blank condition falls back to the rule's path, as the engine does.
    assert.equal(errorFor(validator, withCondition('  ')), null);

    // Without the rule engine a condition cannot be checked, so it is refused rather than trusted.
    assert.equal(errorFor(createValidator(), withCondition('response.verdict === "bad"')), invalid);
});

test('without provider groups every group is unknown', () => {
    const validator = createValidator({groups: false});
    assert.throws(() => validator.validate([directDefinition()]), /Unknown provider group for test-feed: feeds/);
    assert.equal(errorFor(validator, directDefinition()), 'Unknown provider group for test-feed: feeds');
});

test('validateCustom reports each invalid top-level field', () => {
    const validator = createValidator();
    const cases = [
        [{kind: 'other'}, 'Invalid provider kind for test-feed: other'],
        [{id: 'Bad_ID'}, 'Invalid provider id: Bad_ID'],
        [{id: 5}, 'Invalid provider id: 5'],
        [{id: 'constructor'}, 'Reserved provider id: constructor'],
        [{group: 'nowhere'}, 'Unknown provider group for test-feed: nowhere'],
        [{displayName: '   '}, 'Missing displayName for test-feed'],
        [{enabledByDefault: 'yes'}, 'Missing enabledByDefault boolean for test-feed'],
        [{lookupTarget: 'path'}, 'Invalid lookup target for test-feed: path'],
        [{bypassBlockingThreshold: 'yes'}, 'Invalid bypassBlockingThreshold flag for test-feed'],
        [{icon: 5}, 'Icon path must be a string for test-feed'],
        [{tags: 'proxy'}, 'Tags must be an array for test-feed'],
        [{sharedRequestGroup: undefined}, 'Custom provider test-feed cannot set sharedRequestGroup'],
    ];

    for (const [overrides, message] of cases) {
        assert.equal(errorFor(validator, directDefinition(overrides)), message, JSON.stringify(overrides));
    }

    assert.equal(errorFor(validator, directDefinition({bypassBlockingThreshold: null})), null);
    assert.equal(errorFor(validator, directDefinition({bypassBlockingThreshold: true})), null);
});

test('validateCustom checks aliases against each other and against existing providers', () => {
    const validator = createValidator();
    assert.equal(errorFor(validator, directDefinition({aliases: null})), null);
    assert.equal(errorFor(validator, directDefinition({aliases: ['test-feed', 'testFeed']})), null);
    assert.equal(errorFor(validator, directDefinition({aliases: 'testFeed'})), 'Aliases must be an array on test-feed');
    assert.equal(errorFor(validator, directDefinition({aliases: [5]})), 'Invalid alias on test-feed');
    assert.equal(errorFor(validator, directDefinition({aliases: ['x', 'x']})), 'Duplicate alias: x');

    const existing = [
        null,
        {aliases: ['ex-alias', '']},
        {id: 'existing', kind: 'proxy_builtin', endpoint: 'shared-endpoint'},
        {id: 'existing-two', kind: 'proxy_builtin'},
        {id: 'direct-one', kind: 'direct_static', endpoint: 'direct-endpoint', aliases: 'not-an-array'},
    ];
    assert.equal(errorFor(validator, directDefinition({id: 'existing'}), existing), 'Duplicate provider id: existing');
    assert.equal(errorFor(validator, directDefinition({id: 'ex-alias'}), existing), 'Alias collision on provider id: ex-alias');
    assert.equal(errorFor(validator, directDefinition({aliases: ['ex-alias']}), existing), 'Duplicate alias: ex-alias');
    assert.equal(errorFor(validator, proxyDefinition({endpoint: 'shared-endpoint'}), existing),
        'Duplicate proxy endpoint: shared-endpoint');
    assert.equal(errorFor(validator, proxyDefinition({endpoint: 'direct-endpoint'}), existing), null,
        'only proxy providers reserve endpoints');
    assert.equal(errorFor(validator, directDefinition({id: 'existing'}), 'not an array'), null);
});

test('validateCustom commits only candidates that pass, so a rejected one frees its names', () => {
    const validator = createValidator();
    const first = directDefinition({id: 'one', aliases: ['dup']});
    const second = directDefinition({id: 'two', aliases: ['dup']});
    let result = validator.validateCustom([first, second], []);
    assert.deepEqual([...result.valid].map(definition => definition.id), ['one']);
    assert.deepEqual(copy(result.errors), [{id: 'two', message: 'Duplicate alias: dup'}]);

    const rejected = directDefinition({id: 'bad', aliases: ['keep'], displayName: ''});
    const accepted = directDefinition({id: 'good', aliases: ['keep']});
    result = validator.validateCustom([rejected, accepted], []);
    assert.deepEqual([...result.valid].map(definition => definition.id), ['good']);
    assert.deepEqual(copy(result.errors), [{id: 'bad', message: 'Missing displayName for bad'}]);

    result = validator.validateCustom([null, 'text'], []);
    assert.deepEqual(copy(result.errors), [
        {message: 'Catalog entry must be an object'},
        {message: 'Catalog entry must be an object'},
    ]);
    assert.equal(result.errors[0].id, undefined);

    const throwsText = {
        id: 'getter',
        get kind() {
            throw 'kind exploded';
        },
    };
    assert.deepEqual(copy(validator.validateCustom([throwsText], []).errors), [{id: 'getter', message: 'kind exploded'}]);

    assert.deepEqual(copy(validator.validateCustom('nope', [])), {valid: [], errors: []});
});

test('validateCustom checks report templates by type', () => {
    const validator = createValidator();
    const report = value => directDefinition({report: value});
    const accepted = [
        {type: 'none'},
        {type: 'mailto_false_positive', email: 'abuse@feed.example', productName: 'Feed'},
        {type: 'external_url', url: 'https://feed.example/report'},
        {type: 'external_url', url: 'mailto:abuse@feed.example'},
        {type: 'url_template', template: 'https://feed.example/report?u={url}'},
        {type: 'url_template', template: 'https://feed.example/report/{hostname}'},
    ];

    for (const value of accepted) {
        assert.equal(errorFor(validator, report(value)), null, JSON.stringify(value));
    }

    const rejected = [
        [null, 'Missing report template for test-feed'],
        [[], 'Missing report template for test-feed'],
        [{type: 'phone'}, 'Invalid report type for test-feed: phone'],
        [{type: 'mailto_false_positive', email: 5, productName: 'Feed'}, 'Invalid report email for test-feed'],
        [{type: 'mailto_false_positive', email: 'no-at-sign', productName: 'Feed'}, 'Invalid report email for test-feed'],
        [{type: 'mailto_false_positive', email: 'a@b.example'}, 'Missing report product name for test-feed'],
        [{type: 'external_url', url: 'javascript:alert(1)'}, 'External report URL for test-feed uses an unsupported protocol'],
        [{type: 'external_url'}, 'External report URL for test-feed must be a valid URL'],
        [{type: 'url_template', template: 'https://feed.example/report'},
            'URL-template report for test-feed must include {url} or {hostname}'],
        [{type: 'url_template', template: 5}, 'URL-template report for test-feed must include {url} or {hostname}'],
        [{type: 'url_template', template: 'ftp://feed.example/{url}'},
            'Template report URL for test-feed uses an unsupported protocol'],
    ];

    for (const [value, message] of rejected) {
        assert.equal(errorFor(validator, report(value)), message, JSON.stringify(value));
    }
});

test('validateCustom checks block categories', () => {
    const validator = createValidator();
    const categories = value => directDefinition({blockCategories: value});
    assert.equal(errorFor(validator, categories([
        {key: 'suspicious', label: 'blockSuspicious', defaultEnabled: true, managedOnly: false},
        {key: 'dynamic_dns', label: 'blockDynamicDns'},
    ])), null);

    const rejected = [
        [{key: 'suspicious'}, 'Block categories must be an array for test-feed'],
        [[null], 'Invalid block category for test-feed'],
        [[{key: 'Bad-Key', label: 'x'}], 'Invalid block category key for test-feed'],
        [[{key: 'a', label: 'x'}, {key: 'a', label: 'y'}], 'Duplicate block category for test-feed: a'],
        [[{key: 'a', label: ''}], 'Missing block category label for test-feed'],
        [[{key: 'a', label: 'x', defaultEnabled: 'yes'}], 'Invalid block category defaultEnabled flag for test-feed'],
        [[{key: 'a', label: 'x', managedOnly: 1}], 'Invalid block category managedOnly flag for test-feed'],
    ];

    for (const [value, message] of rejected) {
        assert.equal(errorFor(validator, categories(value)), message, JSON.stringify(value));
    }
});

test('validateCustom checks direct requests and response rules', () => {
    const validator = createValidator();
    const request = value => directDefinition({request: value});
    const rules = value => directDefinition({responseRules: value});
    const rule = value => rules([{path: 'verdict', result: 'malicious', ...value}]);

    assert.equal(errorFor(validator, request({
        urlTemplate: 'https://{hostname}/v1?key={apiKey}&k={api_key}&l={lookupValue}&u={url}',
        method: 'post', headers: [{name: 'X', value: '{apiKey}'}],
    })), null);
    assert.equal(errorFor(validator, request({urlTemplate: 'https://feed.example/', headers: []})), null, 'method defaults to GET');
    assert.equal(errorFor(validator, rule({operator: undefined, value: 'x'})), null, 'operator defaults to equals');
    assert.equal(errorFor(validator, rule({operator: 'regex', value: null})), null);
    assert.equal(errorFor(validator, rule({operator: 'regex', value: '^bad\\.'})), null);

    const rejected = [
        [request(undefined), 'Missing request definition for test-feed'],
        [request({urlTemplate: ' ', headers: []}), 'Missing request URL template for test-feed'],
        [request({urlTemplate: 'feed.example/{url}', headers: []}), 'Request URL for test-feed must be a valid URL'],
        [request({urlTemplate: 'https://feed.example/', method: 'PUT', headers: []}), 'Invalid request method for test-feed'],
        [request({urlTemplate: 'https://feed.example/'}), 'Headers must be an array for test-feed'],
        [rules(undefined), 'Direct provider test-feed must declare response rules'],
        [rules([]), 'Direct provider test-feed must declare response rules'],
        [rules([null]), 'Invalid response rule for test-feed'],
        [rules([{result: 'malicious'}]), 'Response rule path missing for test-feed'],
        [rule({operator: 'bogus'}), 'Invalid response rule operator for test-feed'],
        [rules([{path: 'verdict'}]), 'Response rule result missing for test-feed'],
        [rule({operator: 'regex', value: '(a+)+'}), 'Unsafe response rule regex for test-feed'],
        [rule({operator: 'regex', value: '[z-a]'}), 'Invalid response rule regex for test-feed'],
    ];

    for (const [definition, message] of rejected) {
        assert.equal(errorFor(validator, definition), message);
    }
});

test('request URLs need https unless the host is private', () => {
    const validator = createValidator();
    const template = url => directDefinition({request: {urlTemplate: url, headers: []}});
    const privateHosts = [
        'localhost', '[::1]', 'api.localhost', 'printer.local', '127.0.0.1', '10.1.2.3', '192.168.0.1',
        '169.254.1.1', '172.16.0.1', '172.31.255.255',
    ];

    for (const host of privateHosts) {
        assert.equal(errorFor(validator, template(`http://${host}:8080/check?u={url}`)), null, host);
    }

    for (const host of ['example.com', '8.8.8.8', '11.0.0.1', '172.15.0.1', '172.32.0.1', '192.169.0.1', '169.255.0.1']) {
        // Checked twice: the second answer comes from the URL cache and must keep the same message.
        for (let round = 0; round < 2; round++) {
            assert.equal(errorFor(validator, template(`http://${host}/check?u={url}`)),
                'Request URL for test-feed must use https for non-private hosts', host);
        }
    }

    for (let round = 0; round < 2; round++) {
        assert.equal(errorFor(validator, template('ftp://feed.example/{url}')),
            'Request URL for test-feed uses an unsupported protocol');
        assert.equal(errorFor(validator, template('not a url')), 'Request URL for test-feed must be a valid URL');
    }
});

test('cached URL verdicts give the same answer as a fresh check, before and after the cache fills', () => {
    const validator = createValidator();
    const template = url => directDefinition({request: {urlTemplate: url, headers: []}});
    const invalid = 'not a url';
    const valid = 'https://cached.example/';

    for (let round = 0; round < 2; round++) {
        assert.equal(errorFor(validator, template(invalid)), 'Request URL for test-feed must be a valid URL');
        assert.equal(errorFor(validator, template(valid)), null);
    }

    // Fill past the 2048-entry limit so the cache is cleared and rebuilt.
    for (let i = 0; i < 2050; i++) {
        assert.equal(errorFor(validator, template(`https://h${i}.example/`)), null);
    }

    assert.equal(errorFor(validator, template(invalid)), 'Request URL for test-feed must be a valid URL');
    assert.equal(errorFor(validator, template(valid)), null);
});

test('proxy builtins need an https base URL (or http on a private host) and a unique endpoint', () => {
    const validator = createValidator();
    assert.equal(errorFor(validator, proxyDefinition()), null);
    assert.equal(errorFor(validator, proxyDefinition({proxyBaseUrl: 'http://10.0.0.1:8080'})), null);

    const rejected = [
        [{proxyBaseUrl: 5}, 'Invalid proxy base URL for test-proxy'],
        [{proxyBaseUrl: 'ftp://proxy.example'}, 'Invalid proxy base URL for test-proxy'],
        [{proxyBaseUrl: 'https://'}, 'Invalid proxy base URL for test-proxy'],
        [{proxyBaseUrl: 'http://proxy.example'}, 'Proxy base URL for test-proxy must use https for non-private hosts'],
        [{proxyBaseUrl: 'httpx://proxy.example'}, 'Proxy base URL for test-proxy must use https for non-private hosts'],
        [{endpoint: 'Bad_Endpoint'}, 'Invalid proxy endpoint for test-proxy'],
    ];

    for (const [overrides, message] of rejected) {
        assert.equal(errorFor(validator, proxyDefinition(overrides)), message, JSON.stringify(overrides));
    }
});

// ---------------------------------------------------------------------------------------------
// provider-runtime-factory.js
// ---------------------------------------------------------------------------------------------

const createFactory = ({
    definitions = [], persisted = {providers: {}}, policies = {}, customIds = [],
    storage = true, catalogListener = true,
} = {}) => {
    const storageListeners = [];
    const catalogListeners = [];
    const calls = {getState: 0, applyToState: 0, applyToAppState: 0};
    const harness = {persisted, policies, manual: false, pendingStates: [], failState: null};
    const context = vm.createContext({
        URL,
        console: createConsole().console,
        OspreyBrowserAPI: {
            api: storage ? {storage: {onChanged: {addListener: listener => storageListeners.push(listener)}}} : undefined,
        },
        OspreyPolicyService: {
            isAllowedTransport: url => url.protocol === 'https:',
            applyToState: async state => {
                calls.applyToState++;
                return {
                    effectiveState: state,
                    policies: harness.policies,
                    appManagedKeys: new Set(['app-key']),
                    providerManagedIds: new Set(['alpha']),
                    commercialDisabledIds: new Set(['beta']),
                };
            },
            applyToAppState: async state => {
                calls.applyToAppState++;
                return {effectiveApp: {...state.app}, policies: harness.policies, appManagedKeys: new Set(['theme'])};
            },
        },
        OspreyProviderCatalog: {
            getAllDefinitions: () => definitions,
            isCustomProvider: id => customIds.includes(id),
            supportsBlockingResult: (provider, result) =>
                Array.isArray(provider.blockingResults) && provider.blockingResults.includes(result),
            ...(catalogListener ? {onCustomDefinitionsChanged: listener => catalogListeners.push(listener)} : {}),
        },
        OspreyProviderStateStore: {
            stateKey: 'osprey_state',
            getState: () => {
                calls.getState++;

                if (harness.failState) {
                    return Promise.reject(harness.failState);
                }

                if (harness.manual) {
                    const pending = deferred();
                    harness.pendingStates.push(pending);
                    return pending.promise;
                }
                return Promise.resolve(harness.persisted);
            },
        },
    });
    load(context, 'providers/provider-groups.js');
    load(context, 'platform/protection-result.js');
    load(context, 'providers/provider-runtime-factory.js');
    return {factory: context.OspreyProviderRuntimeFactory, harness, calls, storageListeners, catalogListeners};
};

const allBlocking = ['phishing', 'malicious', 'lookalike', 'suspicious', 'newly_registered', 'dynamic_dns'];

test('runtime providers merge definitions with stored state and policy overrides', async () => {
    const definitions = [
        {
            id: 'alpha', kind: 'proxy_builtin', group: 'official_partners', displayName: 'Alpha',
            proxyBaseUrl: 'https://api.osprey.ac', enabledByDefault: true, bypassBlockingThreshold: true,
            blockingResults: allBlocking,
            blockCategories: [
                {key: 'suspicious', defaultEnabled: false},
                {key: 'dynamic_dns', defaultEnabled: true},
                {key: 'newly_registered'},
            ],
        },
        {id: 'beta', kind: 'direct_static', group: 'feeds', displayName: 'Beta', enabledByDefault: false, blockingResults: allBlocking},
        {id: 'gamma', kind: 'direct_static', group: 'feeds', displayName: 'Gamma', enabledByDefault: false, blockCategories: [], blockingResults: []},
        {id: 'delta', kind: 'direct_static', group: 'mystery', displayName: 'Delta', enabledByDefault: true},
        {
            id: 'custom-proxy', kind: 'proxy_builtin', group: 'direct_integrations', displayName: 'Custom Proxy',
            proxyBaseUrl: 'https://custom.example', enabledByDefault: true, blockCategories: [{key: 'suspicious', defaultEnabled: true}],
        },
        {id: 'aardvark', kind: 'direct_static', group: 'feeds', displayName: 'Aardvark', enabledByDefault: true},
    ];
    const persisted = {
        providers: {
            alpha: {
                enabled: 1, apiKey: 'k', bypassBlockingThreshold: false, requestTimeoutMs: '2500',
                blockCategories: {suspicious: true, dynamic_dns: 'yes'},
            },
            gamma: {enabled: true, apiKey: null, requestTimeoutMs: -5, blockCategories: null},
            'custom-proxy': {enabled: true, blockCategories: null, requestTimeoutMs: 'soon'},
        },
    };
    const {factory} = createFactory({
        definitions, persisted, customIds: ['custom-proxy'],
        policies: {ProxyBaseUrl: ' https://proxy.example/base ', ProxyApiKey: ' secret '},
    });
    const runtime = await factory.createRuntime();
    const byId = runtime.providersById;

    assert.deepEqual([...runtime.providers].map(provider => provider.id),
        ['alpha', 'aardvark', 'beta', 'gamma', 'custom-proxy', 'delta'],
        'sorted by group order, then name; unknown groups last');

    const alpha = byId.get('alpha');
    assert.equal(Object.isFrozen(alpha), true);
    assert.equal(alpha.proxyBaseUrl, 'https://proxy.example');
    assert.equal(alpha.proxyApiKey, 'secret');
    assert.equal(alpha.managed, true);
    assert.equal(alpha.bypassBlockingThreshold, false, 'a stored boolean overrides the definition');
    assert.deepEqual({...alpha.state, blockCategoryState: {...alpha.state.blockCategoryState}}, {
        enabled: true, apiKey: 'k', bypassBlockingThreshold: false, requestTimeoutMs: 2500,
        blockCategoryState: {suspicious: true, dynamic_dns: true, newly_registered: false},
    });

    const beta = byId.get('beta');
    assert.deepEqual({...beta.state, blockCategoryState: {...beta.state.blockCategoryState}}, {
        enabled: false, apiKey: '', bypassBlockingThreshold: false, requestTimeoutMs: 0, blockCategoryState: {},
    });
    assert.equal(beta.proxyApiKey, '', 'direct providers never receive the proxy key');
    assert.equal(beta.managed, false);

    const gamma = byId.get('gamma');
    assert.equal(gamma.state.enabled, true);
    assert.equal(gamma.state.apiKey, '');
    assert.equal(gamma.state.requestTimeoutMs, 0);
    assert.deepEqual(Object.keys(gamma.blockCategoryState), []);

    const custom = byId.get('custom-proxy');
    assert.equal(custom.proxyBaseUrl, 'https://custom.example', 'custom providers keep their own proxy');
    assert.equal(custom.proxyApiKey, '');
    assert.equal(custom.state.requestTimeoutMs, 0);
    assert.deepEqual({...custom.blockCategoryState}, {suspicious: true}, 'a missing stored map uses defaults');

    for (const result of allBlocking) {
        assert.deepEqual([...runtime.blockingProviderIdsByResult[result]], ['alpha'], result);
    }

    assert.equal(runtime.persistedState, persisted);
    assert.deepEqual([...runtime.appManagedKeys], ['app-key']);
    assert.deepEqual([...runtime.commercialDisabledIds], ['beta']);
});

test('invalid proxy overrides fall back to the built-in proxy without its key', async () => {
    const definition = {
        id: 'alpha', kind: 'proxy_builtin', group: 'feeds', displayName: 'Alpha',
        proxyBaseUrl: 'https://api.osprey.ac', enabledByDefault: true,
    };
    const {factory, harness} = createFactory({definitions: [definition], persisted: {}});
    const providerFor = async policies => {
        harness.policies = policies;
        return (await factory.createRuntime({fresh: true})).providers[0];
    };

    for (const ProxyBaseUrl of [undefined, 123, '   ', 'not a url', 'http://proxy.example']) {
        const provider = await providerFor({ProxyBaseUrl, ProxyApiKey: 'secret'});
        assert.equal(provider.proxyBaseUrl, 'https://api.osprey.ac', String(ProxyBaseUrl));
        assert.equal(provider.proxyApiKey, '', String(ProxyBaseUrl));
        assert.equal(provider.state.enabled, true, 'no stored state uses enabledByDefault');
    }

    const provider = await providerFor({ProxyBaseUrl: 'https://proxy.example', ProxyApiKey: 42});
    assert.equal(provider.proxyBaseUrl, 'https://proxy.example');
    assert.equal(provider.proxyApiKey, '', 'a non-string key is dropped');
});

test('a managed blocklist policy adds a local provider that blocks as malicious', async () => {
    const definitions = [{id: 'zed', kind: 'direct_static', group: 'feeds', displayName: 'Zed', enabledByDefault: true}];
    const {factory, harness} = createFactory({definitions});

    harness.policies = {ManagedBlocklist: ['  ', 'evil.example', 5]};
    let runtime = await factory.createRuntime({fresh: true});
    assert.deepEqual([...runtime.providers].map(provider => provider.id), ['managed-blocklist', 'zed']);
    const managed = runtime.providersById.get('managed-blocklist');
    assert.equal(managed.kind, 'managed_local');
    assert.equal(managed.managed, true);
    assert.equal(managed.state.enabled, true);
    assert.deepEqual([...runtime.blockingProviderIdsByResult.malicious], ['managed-blocklist']);
    assert.deepEqual([...runtime.blockingProviderIdsByResult.phishing], []);

    for (const ManagedBlocklist of [['', '   ', 7], 'evil.example', undefined]) {
        harness.policies = {ManagedBlocklist};
        runtime = await factory.createRuntime({fresh: true});
        assert.equal(runtime.providersById.has('managed-blocklist'), false, JSON.stringify(ManagedBlocklist));
        assert.equal(runtime.blockingProviderIdsByResult.malicious.size, 0);
    }
});

test('createRuntime caches one build, shares an in-flight build, and rebuilds when fresh', async () => {
    const {factory, harness, calls} = createFactory();
    const first = await factory.createRuntime();
    assert.equal(await factory.createRuntime(), first);
    assert.equal(calls.getState, 1);

    const fresh = await factory.createRuntime({fresh: true});
    assert.notEqual(fresh, first);
    assert.equal(calls.getState, 2);
    assert.equal(await factory.createRuntime(), fresh, 'a fresh build replaces the cache');

    harness.manual = true;
    const freshA = factory.createRuntime({fresh: true});
    const shared = factory.createRuntime({fresh: true});
    assert.equal(calls.getState, 4);
    harness.pendingStates[1].resolve({providers: {}});
    const resultB = await shared;
    harness.pendingStates[0].resolve({providers: {}});
    const resultA = await freshA;
    assert.notEqual(resultA, resultB);
    harness.manual = false;
    assert.equal(await factory.createRuntime(), resultA, 'the build that finished last is cached');
    assert.equal(calls.getState, 4);
});

test('concurrent createRuntime calls share one pending build', async () => {
    const {factory, harness, calls} = createFactory();
    harness.manual = true;
    const first = factory.createRuntime();
    const second = factory.createRuntime();
    await tick();
    assert.equal(calls.getState, 1);
    harness.pendingStates[0].resolve({providers: {}});
    assert.equal(await first, await second);
});

test('a failed runtime build is not cached and the next call retries', async () => {
    const {factory, harness, calls} = createFactory();
    harness.failState = new Error('storage unavailable');
    await assert.rejects(factory.createRuntime(), /storage unavailable/);
    await assert.rejects(factory.createAppRuntime(), /storage unavailable/);
    harness.failState = null;
    const runtime = await factory.createRuntime();
    assert.equal(runtime.providers.length, 0);
    assert.ok((await factory.createAppRuntime()).effectiveState);
    assert.equal(calls.getState, 4);
});

test('storage changes to provider state, remote config, or managed policy invalidate both runtimes', async () => {
    const {factory, calls, storageListeners, catalogListeners} = createFactory({persisted: {providers: {}, app: {theme: 'dark'}}});
    assert.equal(storageListeners.length, 1);
    assert.equal(catalogListeners.length, 1);
    const [onChanged] = storageListeners;

    let runtime = await factory.createRuntime();
    let appRuntime = await factory.createAppRuntime();
    assert.deepEqual({...appRuntime.effectiveState.app}, {theme: 'dark'});
    assert.deepEqual([...appRuntime.appManagedKeys], ['theme']);
    assert.equal(await factory.createAppRuntime(), appRuntime);

    for (const [changes, area] of [[{other: {}}, 'local'], [undefined, 'local'], [{osprey_state: {}}, 'sync']]) {
        onChanged(changes, area);
        assert.equal(await factory.createRuntime(), runtime, `${JSON.stringify(changes)} ${area}`);
        assert.equal(await factory.createAppRuntime(), appRuntime);
    }

    for (const [changes, area] of [[{osprey_state: {}}, 'local'], [{osprey_remote_config: {}}, 'local'], [{}, 'managed']]) {
        onChanged(changes, area);
        const nextRuntime = await factory.createRuntime();
        const nextAppRuntime = await factory.createAppRuntime();
        assert.notEqual(nextRuntime, runtime, `${JSON.stringify(changes)} ${area}`);
        assert.notEqual(nextAppRuntime, appRuntime);
        runtime = nextRuntime;
        appRuntime = nextAppRuntime;
    }

    catalogListeners[0]();
    assert.notEqual(await factory.createRuntime(), runtime, 'a custom-provider change invalidates');
    assert.equal(calls.getState, 9);
});

test('a runtime built while state changed is returned but not cached', async () => {
    for (const method of ['createRuntime', 'createAppRuntime']) {
        const {factory, harness, calls, storageListeners} = createFactory({persisted: {providers: {}, app: {}}});
        harness.manual = true;
        const building = factory[method]();
        storageListeners[0]({osprey_state: {}}, 'local');
        harness.pendingStates[0].resolve({providers: {}, app: {}});
        const stale = await building;
        harness.manual = false;
        const next = await factory[method]();
        assert.notEqual(next, stale, method);
        assert.equal(calls.getState, 2, method);
    }
});

test('createAppRuntime shares in-flight builds and rebuilds when fresh', async () => {
    const {factory, harness, calls} = createFactory({persisted: {app: {theme: 'light'}}});
    harness.manual = true;
    const first = factory.createAppRuntime();
    const second = factory.createAppRuntime();
    const fresh = factory.createAppRuntime({fresh: true});
    await tick();
    assert.equal(calls.getState, 2);
    harness.pendingStates[1].resolve({app: {theme: 'fresh'}});
    const freshRuntime = await fresh;
    harness.pendingStates[0].resolve({app: {theme: 'light'}});
    const [a, b] = await Promise.all([first, second]);
    assert.equal(a, b);
    assert.equal(freshRuntime.effectiveState.app.theme, 'fresh');
    assert.equal(a.effectiveState.app.theme, 'light');
    harness.manual = false;
    assert.equal(await factory.createAppRuntime(), a);
    assert.equal(calls.applyToAppState, 2);
});

test('the runtime factory loads without storage events or a catalog change hook', async () => {
    const {factory, storageListeners, catalogListeners} = createFactory({storage: false, catalogListener: false});
    assert.equal(storageListeners.length, 0);
    assert.equal(catalogListeners.length, 0);
    assert.equal((await factory.createRuntime()).providers.length, 0);
});

// ---------------------------------------------------------------------------------------------
// provider-engine.js
// ---------------------------------------------------------------------------------------------

const createEngineHarness = () => {
    const {console, logs} = createConsole();
    const requests = [];
    const keyOf = (id, key) => `${id}|${key}`;
    const harness = {
        logs,
        requests,
        managedDecision: {blocked: false, allowed: false},
        globalPattern: false,
        failWrites: false,
        failAllowedReadFor: null,
        abortRejection: signal => signal.reason,
        cleanups: 0,
        allowedEntries: new Map(),
        blockedEntries: new Map(),
        markedAllowed: [],
        markedBlocked: [],
        stored: [],
        processing: [],
        cleared: [],
        clearedTabs: [],
    };
    const write = () => harness.failWrites ? Promise.reject(new Error('quota exceeded')) : Promise.resolve();
    const context = vm.createContext({
        URL,
        AbortController,
        console,
        fetch: (url, options) => {
            const request = deferred();
            const entry = {
                url,
                options,
                respond: (body, {ok = true, status = 200} = {}) => request.resolve({ok, status, json: async () => body}),
                fail: error => request.reject(error),
            };
            options.signal.addEventListener('abort', () => request.reject(harness.abortRejection(options.signal)), {once: true});
            requests.push(entry);
            return request.promise;
        },
        OspreyUrlService: {
            parseHttpUrl: url => {
                try {
                    const parsed = new URL(url);
                    return /^https?:$/.test(parsed.protocol) ? parsed : null;
                } catch {
                    return null;
                }
            },
            isNavigableHost: host => host !== 'blank.invalid',
            isInternalHostname: host => host === 'intranet.example',
            // Like the real service, these take the URL as a string or as the parsed URL the scan holds.
            lookupValueForTarget: (url, target) => {
                if (target === 'none') {
                    return '';
                }
                return target === 'hostname' ? new URL(url).hostname : String(url);
            },
            normalizeLookupUrl: url => String(url),
        },
        OspreyRequestBuilder: {
            buildRequest: (provider, url) => ({
                url: `https://api.example/${provider.id}?u=${encodeURIComponent(url)}`,
                options: {method: 'GET'},
                timeoutMs: 1000,
            }),
        },
        OspreyResponseRuleEngine: {
            evaluateRules: (body, rules) => {
                if (rules.throws) {
                    throw new Error('rule failure');
                }
                return body.verdict;
            },
        },
        OspreyTimedSignal: {
            create: signal => ({
                signal,
                cleanup: () => {
                    harness.cleanups++;
                },
            }),
        },
        OspreyCacheService: {
            getManagedListDecision: async () => harness.managedDecision,
            matchesGlobalPattern: async () => harness.globalPattern,
            getAllowedEntry: async (id, key) => {
                if (harness.failAllowedReadFor === id) {
                    throw new Error('storage read failed');
                }
                return harness.allowedEntries.get(keyOf(id, key)) ?? null;
            },
            getBlockedEntry: async (id, key) => harness.blockedEntries.get(keyOf(id, key)) ?? null,
            markAllowed: (id, key, expiration) => {
                harness.markedAllowed.push({id, key, expiration});
                return write();
            },
            markBlocked: (id, key, result, expiration) => {
                harness.markedBlocked.push({id, key, result, expiration});
                return write();
            },
            storeOutcomes: (entries, expiration) => {
                harness.stored.push(...entries.map(entry => ({...entry, expiration})));
                return write();
            },
            markProcessing: (id, key, tabId) => harness.processing.push({id, key, tabId}),
            clearProcessing: (id, key) => harness.cleared.push({id, key}),
            clearProcessingByTab: tabId => harness.clearedTabs.push(tabId),
        },
    });
    load(context, 'platform/protection-result.js');
    load(context, 'providers/provider-engine.js');
    const engine = context.OspreyProviderEngine;

    harness.engine = engine;
    harness.keyOf = keyOf;
    harness.scan = (tabId, url, providers) => {
        const results = [];
        const promise = engine.scanUrl({
            tabId, url, providers, expirationSeconds: 3600,
            onResult: result => results.push({result: result.result, origin: result.origin, isBlocking: result.isBlocking}),
        });
        return {promise, results, verdicts: () => results.map(result => result.result)};
    };
    // Starts a scan, answers its next request with body, and waits for it to finish.
    harness.scanWith = async (tabId, url, providers, body, response) => {
        const before = requests.length;
        const scan = harness.scan(tabId, url, providers);
        await waitFor(() => requests.length > before, 'a provider request');
        requests[before].respond(body, response);
        await scan.promise;
        return scan;
    };
    return harness;
};

const direct = (id, overrides = {}) => ({
    id, displayName: id.toUpperCase(), kind: 'direct_static', lookupTarget: 'url', state: {enabled: true}, ...overrides,
});
const sharedPair = (overrides = {}) => [
    direct('a', {sharedRequestGroup: 'group', ...overrides}),
    direct('b', {sharedRequestGroup: 'group', ...overrides}),
];

test('direct provider responses map rule matches to results and cache what they decide', async () => {
    const cases = [
        [null, 'allowed', 'allowed'],
        [{}, 'known_safe', 'allowed'],
        [{verdict: 'KNOWN_SAFE'}, 'known_safe', 'allowed'],
        [{verdict: 'Known_Safe'}, 'known_safe', 'allowed'],
        [{verdict: 'ALLOWED'}, 'allowed', 'allowed'],
        [{verdict: 'Phishing'}, 'phishing', 'blocked'],
        [{verdict: 42}, 'failed', 'none'],
        [{verdict: 'unheard-of'}, 'failed', 'none'],
    ];
    const harness = createEngineHarness();

    for (const [index, [body, expected, cached]] of cases.entries()) {
        const url = `https://site${index}.example/`;
        const scan = await harness.scanWith(1, url, [direct('feed')], body);
        assert.deepEqual(scan.verdicts(), [expected], JSON.stringify(body));
        const key = harness.keyOf('feed', url);
        const allowed = harness.markedAllowed.some(entry => harness.keyOf(entry.id, entry.key) === key);
        const blocked = harness.markedBlocked.some(entry => harness.keyOf(entry.id, entry.key) === key);
        assert.equal(allowed ? 'allowed' : blocked ? 'blocked' : 'none', cached, JSON.stringify(body));
    }

    assert.equal(harness.markedBlocked[0].result, 'phishing');
    assert.equal(harness.markedBlocked[0].expiration, 3600);
    assert.equal(harness.cleanups, cases.length, 'every timed signal is cleaned up');
    assert.deepEqual(harness.processing.map(entry => entry.tabId), cases.map(() => 1));
    assert.equal(harness.cleared.length, cases.length);
});

test('categorized proxy verdicts block only on enabled categories and never treat unknown verdicts as safe', async () => {
    const harness = createEngineHarness();
    const provider = direct('proxy', {kind: 'proxy_builtin', blockCategoryState: {suspicious: true, newly_registered: false}});
    const cases = [
        [{results: ['suspicious']}, 'suspicious'],
        [{results: ['newly_registered']}, 'allowed'],
        [{results: ['  PHISHING ', 'suspicious']}, 'phishing'],
        [{results: ['malicious']}, 'malicious'],
        [{result: 'safe'}, 'allowed'],
        [{results: [], result: 'known_safe'}, 'allowed'],
        [{results: ['mystery', 'allowed']}, 'allowed'],
        [{results: [7, '', 'mystery']}, 'failed'],
        [{result: ''}, 'failed'],
        [{}, 'failed'],
        [null, 'failed'],
    ];

    for (const [index, [body, expected]] of cases.entries()) {
        const scan = await harness.scanWith(1, `https://p${index}.example/`, [provider], body);
        assert.deepEqual(scan.verdicts(), [expected], JSON.stringify(body));
    }

    // Uncategorized proxies take the single verdict as is.
    const plain = direct('plain', {kind: 'proxy_builtin', blockCategoryState: {}});
    assert.deepEqual((await harness.scanWith(1, 'https://plain.example/', [plain], {result: 'lookalike'})).verdicts(), ['lookalike']);
});

test('a categorized proxy answer with only blank or non-string verdicts fails and caches nothing', async () => {
    // Blank and non-string entries are not evidence of safety, like an unrecognized verdict.
    const harness = createEngineHarness();
    const provider = direct('proxy', {kind: 'proxy_builtin', blockCategoryState: {suspicious: true}});
    const scan = await harness.scanWith(1, 'https://blank.example/', [provider], {results: ['', 7, '   ']});
    assert.deepEqual(scan.verdicts(), ['failed']);
    assert.equal(harness.markedBlocked.length, 0);
    assert.equal(harness.markedAllowed.length, 0);

    // An allow signal beside a blank entry still allows.
    const mixed = await harness.scanWith(1, 'https://mixed.example/', [provider], {results: ['', 'safe']});
    assert.deepEqual(mixed.verdicts(), ['allowed']);
});

test('HTTP errors and network failures emit FAILED, cache nothing, and release the lookup', async () => {
    const harness = createEngineHarness();
    const provider = direct('feed');
    const url = 'https://flaky.example/';

    const httpError = await harness.scanWith(1, url, [provider], {verdict: 'malicious'}, {ok: false, status: 503});
    assert.deepEqual(httpError.verdicts(), ['failed']);
    assert.ok(harness.logs.warn.includes('[FEED] Failed to check URL: Error: HTTP 503'));

    const scan = harness.scan(2, url, [provider]);
    await waitFor(() => harness.requests.length === 2);
    harness.requests[1].fail(new TypeError('network down'));
    await scan.promise;
    assert.deepEqual(scan.verdicts(), ['failed']);
    assert.ok(harness.logs.warn.includes('[FEED] Failed to check URL: TypeError: network down'));

    assert.equal(harness.markedAllowed.length, 0);
    assert.equal(harness.markedBlocked.length, 0);
    assert.equal(harness.cleanups, 2);

    const retry = await harness.scanWith(3, url, [provider], {verdict: 'malicious'});
    assert.deepEqual(retry.verdicts(), ['malicious'], 'the failure did not leave the lookup pending or cached');
});

test('cache write failures do not change the emitted result', async () => {
    const harness = createEngineHarness();
    harness.failWrites = true;
    const blocked = await harness.scanWith(1, 'https://bad.example/', [direct('feed')], {verdict: 'malicious'});
    const allowed = await harness.scanWith(1, 'https://good.example/', [direct('feed')], {verdict: 'allowed'});
    const shared = await harness.scanWith(1, 'https://shared.example/', sharedPair(), {verdict: 'malicious'});
    await tick();
    assert.deepEqual(blocked.verdicts(), ['malicious']);
    assert.deepEqual(allowed.verdicts(), ['allowed']);
    assert.deepEqual(shared.verdicts(), ['malicious', 'malicious']);
    assert.equal(harness.markedBlocked.length, 1);
    assert.equal(harness.markedAllowed.length, 1);
    assert.equal(harness.stored.length, 2);
});

test('cached verdicts answer without a request, and a blocked entry wins over a non-user allow', async () => {
    const harness = createEngineHarness();
    const url = 'https://cached.example/';
    harness.allowedEntries.set(harness.keyOf('blocked', url), {userAllowed: false});
    harness.blockedEntries.set(harness.keyOf('blocked', url), {result: 'phishing'});
    harness.allowedEntries.set(harness.keyOf('allowed', url), {userAllowed: false});
    harness.blockedEntries.set(harness.keyOf('empty', url), {result: ''});
    harness.allowedEntries.set(harness.keyOf('empty', url), {});

    const scan = harness.scan(1, url, [direct('blocked'), direct('allowed'), direct('empty')]);
    await scan.promise;
    assert.deepEqual(scan.results.map(result => [result.origin, result.result]),
        [['blocked', 'phishing'], ['allowed', 'allowed'], ['empty', 'allowed']]);
    assert.equal(harness.requests.length, 0);
    assert.ok(harness.logs.debug.includes(`[BLOCKED] URL is already blocked: ${url}`));
});

test('global allow matches answer ALLOWED without a request or cache write', async () => {
    for (const setup of [h => {
        h.globalPattern = true;
    }, h => {
        h.managedDecision = {blocked: false, allowed: true};
    }]) {
        const harness = createEngineHarness();
        setup(harness);
        const scan = harness.scan(1, 'https://trusted.example/', [direct('feed'), ...sharedPair()]);
        await scan.promise;
        assert.deepEqual(scan.verdicts(), ['allowed', 'allowed', 'allowed']);
        assert.equal(harness.requests.length, 0);
        assert.equal(harness.markedAllowed.length + harness.stored.length, 0);
    }
});

test('scans of one tab under different ids run side by side until each is ended on its own or with the tab', async () => {
    const harness = createEngineHarness();
    const scanAs = (scanId, url) => {
        const results = [];
        const promise = harness.engine.scanUrl({
            tabId: 5, scanId, url, providers: [direct('feed')], expirationSeconds: 60,
            onResult: result => results.push(result.result),
        });
        return {promise, results};
    };

    const page = scanAs(1, 'https://page.example/');
    const started = scanAs(2, 'https://started.example/');
    await waitFor(() => harness.requests.length === 2);
    assert.ok(harness.requests.every(request => !request.options.signal.aborted), 'neither replaces the other');

    harness.engine.abortScan(5, 2);
    harness.engine.abortScan(5, 2);
    harness.engine.abortScan(6, 1);
    await started.promise;
    assert.deepEqual(started.results, ['failed']);
    assert.equal(harness.requests[0].options.signal.aborted, false, 'ending one scan leaves the other running');

    const later = scanAs(3, 'https://later.example/');
    await waitFor(() => harness.requests.length === 3);
    await harness.engine.abortTab(5);
    await Promise.all([page.promise, later.promise]);
    assert.deepEqual([page.results, later.results], [['failed'], ['failed']]);
    assert.deepEqual(harness.clearedTabs, [5]);

    // A finished scan no longer counts as running: a new one under its id starts cleanly.
    const done = scanAs(1, 'https://done.example/');
    await waitFor(() => harness.requests.length === 4);
    harness.requests[3].respond({verdict: 'allowed'});
    await done.promise;
    harness.engine.abortScan(5, 1);
    assert.deepEqual(done.results, ['allowed']);
});

test('a managed blocklist hit blocks as MALICIOUS and replaces the earlier scan with its id', async () => {
    const harness = createEngineHarness();
    const managed = {id: 'managed-blocklist', displayName: 'Managed Blocklist', kind: 'managed_local', state: {enabled: true}};
    const feed = direct('feed');

    const inFlight = harness.scan(7, 'https://first.example/', [feed]);
    await waitFor(() => harness.requests.length === 1);

    harness.managedDecision = {blocked: true, allowed: false};
    const scan = harness.scan(7, 'https://evil.example/', [managed, feed]);
    await Promise.all([scan.promise, inFlight.promise]);
    assert.deepEqual(scan.results, [{result: 'malicious', origin: 'managed-blocklist', isBlocking: true}]);
    assert.deepEqual(inFlight.verdicts(), ['failed'], 'the previous scan on the tab was replaced');
    assert.ok(harness.logs.info.includes('[FEED] Failed to check URL: navigation-replaced'));
    assert.deepEqual(harness.clearedTabs, [], 'only aborting the whole tab clears its processing markers');
    assert.equal(harness.requests.length, 1);

    // Without a managed provider a managed block decision is ignored.
    const unmanaged = harness.scan(8, 'https://evil.example/', [feed]);
    await waitFor(() => harness.requests.length === 2);
    harness.requests[1].respond({verdict: 'allowed'});
    await unmanaged.promise;
    assert.deepEqual(unmanaged.verdicts(), ['allowed']);
});

test('scans skip invalid, non-navigable, and internal URLs and tabs with no enabled providers', async () => {
    const harness = createEngineHarness();
    const managed = {id: 'managed-blocklist', displayName: 'M', kind: 'managed_local', state: {enabled: true}};

    for (const url of ['not a url', 'ftp://files.example/', 'https://blank.invalid/', 'https://intranet.example/']) {
        const scan = harness.scan(1, url, [direct('feed')]);
        await scan.promise;
        assert.deepEqual(scan.results, [], url);
    }
    assert.ok(harness.logs.debug.includes('OspreyProviderEngine skipping invalid URL: not a url'));
    assert.equal(harness.clearedTabs.length, 0, 'skipped URLs never reach abortTab');

    const disabled = harness.scan(1, 'https://ok.example/', [managed, direct('off', {state: {enabled: false}})]);
    await disabled.promise;
    assert.deepEqual(disabled.results, []);
    assert.equal(harness.requests.length, 0);
    assert.equal(harness.clearedTabs.length, 0);
});

test('providers without a lookup key are skipped with a warning', async () => {
    const harness = createEngineHarness();
    const scan = harness.scan(1, 'https://nokey.example/', [
        direct('single', {lookupTarget: 'none'}),
        ...sharedPair({lookupTarget: 'none'}),
    ]);
    await scan.promise;
    assert.deepEqual(scan.results, []);
    assert.equal(harness.requests.length, 0);
    assert.equal(harness.logs.warn.filter(line => line.includes('could not derive a lookup key')).length, 3);

    // A shared member with a key still runs when its sibling has none.
    const mixed = harness.scan(1, 'https://mixed.example/', [
        direct('a', {sharedRequestGroup: 'g', lookupTarget: 'none'}),
        direct('b', {sharedRequestGroup: 'g', lookupTarget: 'hostname'}),
    ]);
    await waitFor(() => harness.requests.length === 1);
    harness.requests[0].respond({verdict: 'malicious'});
    await mixed.promise;
    assert.deepEqual(mixed.results.map(result => [result.origin, result.result]), [['b', 'malicious']]);
    assert.deepEqual(copy(harness.stored.map(({providerId, lookupKey, outcome}) => ({providerId, lookupKey, outcome}))),
        [{providerId: 'b', lookupKey: 'mixed.example', outcome: 'malicious'}]);
});

test('a waiting tab re-checks by itself when the tab that owned the lookup navigates away', async () => {
    const harness = createEngineHarness();
    const url = 'https://race.example/';
    const first = harness.scan(1, url, [direct('feed')]);
    await waitFor(() => harness.requests.length === 1);
    const second = harness.scan(2, url, [direct('feed')]);
    await waitFor(() => second.results.length === 1);
    assert.deepEqual(second.verdicts(), ['waiting']);

    await harness.engine.abortTab(1);
    await first.promise;
    assert.deepEqual(first.verdicts(), ['failed']);
    await waitFor(() => harness.requests.length === 2, 'the waiting tab to fetch');
    harness.requests[1].respond({verdict: 'malicious'});
    await second.promise;
    assert.deepEqual(second.verdicts(), ['waiting', 'malicious']);
    assert.equal(harness.markedBlocked.length, 1);
});

test('a waiting tab that navigates away drops the other tab\'s verdict', async () => {
    for (const shared of [false, true]) {
        const harness = createEngineHarness();
        const url = 'https://race.example/';
        const providers = shared ? sharedPair() : [direct('feed')];
        const first = harness.scan(1, url, providers);
        await waitFor(() => harness.requests.length === 1);
        const second = harness.scan(2, url, providers);
        await waitFor(() => second.results.length === providers.length);

        await harness.engine.abortTab(2);
        harness.requests[0].respond({verdict: 'malicious'});
        await Promise.all([first.promise, second.promise]);
        assert.deepEqual(first.verdicts(), providers.map(() => 'malicious'));
        assert.deepEqual(second.verdicts(), providers.map(() => 'waiting'), shared ? 'shared' : 'individual');
        assert.equal(harness.requests.length, 1);
    }
});

test('an abort error raised while the tab navigates away is logged as a replacement, not a failure', async () => {
    const harness = createEngineHarness();
    harness.abortRejection = () => new Error('The operation was aborted');
    const scan = harness.scan(1, 'https://abort.example/', [direct('feed')]);
    await waitFor(() => harness.requests.length === 1);
    await harness.engine.abortTab(1);
    await scan.promise;
    assert.deepEqual(scan.verdicts(), ['failed']);
    assert.ok(harness.logs.info.includes('[FEED] Failed to check URL: Error: The operation was aborted'));
    assert.equal(harness.logs.warn.length, 0);

    // The replaced lookup is not recorded as failed: a new scan fetches again.
    const retry = await harness.scanWith(2, 'https://abort.example/', [direct('feed')], {verdict: 'allowed'});
    assert.deepEqual(retry.verdicts(), ['allowed']);
});

test('abortTab without an active scan still clears the tab\'s processing marks', async () => {
    const harness = createEngineHarness();
    await harness.engine.abortTab(42);
    assert.deepEqual(harness.clearedTabs, [42]);
});

test('a shared request scores each member and isolates one member\'s rule failure', async () => {
    const harness = createEngineHarness();
    const providers = [
        direct('a', {sharedRequestGroup: 'group'}),
        direct('b', {sharedRequestGroup: 'group', responseRules: {throws: true}}),
    ];
    const scan = await harness.scanWith(1, 'https://shared.example/', providers, {verdict: 'malicious'});
    assert.equal(harness.requests.length, 1);
    assert.match(harness.requests[0].url, /^https:\/\/api\.example\/a\?/, 'built from the first member');
    assert.deepEqual(scan.results.map(result => [result.origin, result.result]), [['a', 'malicious'], ['b', 'failed']]);
    assert.deepEqual(harness.stored.map(entry => entry.providerId), ['a']);
    assert.ok(harness.logs.warn.includes('[B] Failed to evaluate shared response: Error: rule failure'));

    // When every member fails to evaluate, nothing is stored.
    const failing = sharedPair({responseRules: {throws: true}});
    const allFailed = await harness.scanWith(1, 'https://shared2.example/', failing, {verdict: 'malicious'});
    assert.deepEqual(allFailed.verdicts(), ['failed', 'failed']);
    assert.equal(harness.stored.length, 1);
});

test('a failed shared request emits FAILED and replays it to waiting tabs', async () => {
    const harness = createEngineHarness();
    const url = 'https://shared-fail.example/';
    const first = harness.scan(1, url, sharedPair());
    await waitFor(() => harness.requests.length === 1);
    const second = harness.scan(2, url, sharedPair());
    await waitFor(() => second.results.length === 2);

    harness.requests[0].respond({}, {ok: false, status: 500});
    await Promise.all([first.promise, second.promise]);
    assert.deepEqual(first.verdicts(), ['failed', 'failed']);
    assert.deepEqual(second.verdicts(), ['waiting', 'waiting', 'failed', 'failed']);
    assert.equal(harness.requests.length, 1);
    assert.equal(harness.logs.warn.filter(line => line.endsWith('Failed to check URL: Error: HTTP 500')).length, 2);
    assert.equal(harness.stored.length, 0);
});

test('waiting tabs retry a shared lookup whose owner navigated away', async () => {
    const harness = createEngineHarness();
    const url = 'https://shared-retry.example/';
    const first = harness.scan(1, url, sharedPair());
    await waitFor(() => harness.requests.length === 1);
    const second = harness.scan(2, url, sharedPair());
    await waitFor(() => second.results.length === 2);

    await harness.engine.abortTab(1);
    await first.promise;
    assert.deepEqual(first.verdicts(), ['failed', 'failed']);
    assert.equal(harness.logs.info.filter(line => line.endsWith('Failed to check URL: navigation-replaced')).length, 2);

    await waitFor(() => harness.requests.length === 3, 'one retry per member');
    harness.requests[1].respond({verdict: 'phishing'});
    harness.requests[2].respond({verdict: 'phishing'});
    await second.promise;
    assert.deepEqual(second.results.map(result => [result.origin, result.result]),
        [['a', 'waiting'], ['b', 'waiting'], ['a', 'phishing'], ['b', 'phishing']]);
});

test('a cache read failure part-way through a shared group releases the lookups already claimed', async () => {
    const harness = createEngineHarness();
    const url = 'https://read-fail.example/';
    harness.failAllowedReadFor = 'b';
    const scan = harness.scan(1, url, sharedPair());
    await scan.promise;
    assert.deepEqual(scan.results, []);
    assert.equal(harness.requests.length, 0);
    assert.deepEqual(copy(harness.cleared), [{id: 'a', key: url}]);

    harness.failAllowedReadFor = null;
    const retry = await harness.scanWith(2, url, sharedPair(), {verdict: 'allowed'});
    assert.deepEqual(retry.verdicts(), ['allowed', 'allowed'], 'provider a is not left waiting on the failed claim');
});

test('a shared group with every member cached sends no request', async () => {
    const harness = createEngineHarness();
    const url = 'https://all-cached.example/';
    harness.allowedEntries.set(harness.keyOf('a', url), {});
    harness.blockedEntries.set(harness.keyOf('b', url), {result: 'malicious'});
    const scan = harness.scan(1, url, sharedPair());
    await scan.promise;
    assert.deepEqual(scan.results.map(result => [result.origin, result.result]), [['a', 'allowed'], ['b', 'malicious']]);
    assert.equal(harness.requests.length, 0);
});
