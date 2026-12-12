/*
 * Copyright (C) 2024-2026 Osprey Project LLC and contributors (https://osprey.ac)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
'use strict';

// Runs the unit tests and reports line, branch, and function coverage for every script in src/main.
//
// Usage: node src/test/coverage.js [--check]
//   --check  exits with status 1 unless every file is at 100% for all three measures.
//
// Node's own --experimental-test-coverage can't see the sources: the tests load them with
// vm.runInContext({filename: 'background/x.js'}), which V8 reports under that relative name. This
// script collects V8's raw block coverage (NODE_V8_COVERAGE) and matches those names to src/main.
//
// Measures:
//   lines      a code line is covered when its first non-blank character ran. Blank, comment-only, and
//              closing-punctuation-only lines are not counted.
//   branches   every block V8 reported as never run, in any test process, that no other process ran.
//              V8 only reports a block whose count differs from its parent, so blocks that always ran
//              are not listed; the total is the number of blocks some process reported separately.
//   functions  every function or method that never ran in any test process.
// A file no test loads counts every code line as uncovered.
//
// Code the tests can't reach is excluded with c8-style comments, each with a reason after "--":
//   /* c8 ignore next -- reason */        the next line
//   /* c8 ignore next 3 -- reason */      the next three lines
//   /* c8 ignore start -- reason */ ... /* c8 ignore stop */
// A block or function is excluded when it starts on an excluded line.

const {spawnSync} = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const testDir = __dirname;
const mainDir = path.join(testDir, '..', 'main');
const check = process.argv.includes('--check');

const listScripts = dir => fs.readdirSync(dir, {withFileTypes: true}).flatMap(entry => {
    const full = path.join(dir, entry.name);

    if (entry.isDirectory()) {
        return listScripts(full);
    }
    return entry.name.endsWith('.js') ? [full] : [];
});

const toRelative = full => path.relative(mainDir, full).split(path.sep).join('/');

const runTests = coverageDir => {
    const testFiles = fs.readdirSync(testDir).filter(name => name.endsWith('.test.js')).sort()
        .map(name => path.join(testDir, name));
    const result = spawnSync(process.execPath, ['--test', '--test-reporter=dot', ...testFiles], {
        env: {...process.env, NODE_V8_COVERAGE: coverageDir},
        stdio: 'inherit',
    });

    if (result.error) {
        throw result.error;
    }
    return result.status;
};

// Per line, whether it is code, and whether a c8 ignore comment excludes it.
const analyzeLines = (source, rel, problems) => {
    const lines = source.split('\n');
    const starts = [];
    const code = [];
    const ignored = [];
    let offset = 0;
    let inComment = false;
    let ignoreNext = 0;
    let ignoreBlock = false;

    for (const [index, line] of lines.entries()) {
        starts.push(offset);
        offset += line.length + 1;

        const trimmed = line.trim();
        const directive = /\/\*\s*c8\s+ignore\s+(next|start|stop)(?:\s+(\d+))?(.*?)\*\//.exec(line);

        if (directive) {
            const [, kind, count, rest] = directive;

            if (kind !== 'stop' && !/--\s*\S/.test(rest)) {
                problems.push(`${rel}:${index + 1} c8 ignore ${kind} has no "-- reason"`);
            }

            if (kind === 'next') {
                ignoreNext = Number(count || 1);
            } else if (kind === 'start') {
                ignoreBlock = true;
            } else {
                ignoreBlock = false;
            }
        }

        let isCode;

        if (inComment) {
            inComment = !trimmed.includes('*/');
            isCode = false;
        } else if (trimmed.startsWith('/*')) {
            inComment = !trimmed.includes('*/');
            isCode = false;
        } else {
            isCode = trimmed.length > 0 && !trimmed.startsWith('//') && !/^[})\];,]+$/.test(trimmed) &&
                trimmed !== '\'use strict\';';
        }

        code.push(isCode);

        if (directive && (directive[1] === 'next' || directive[1] === 'start')) {
            ignored.push(true);
        } else if (ignoreBlock) {
            ignored.push(true);
        } else if (ignoreNext > 0 && isCode) {
            ignored.push(true);
            ignoreNext--;
        } else {
            ignored.push(false);
        }
    }

    const lineOf = position => {
        let low = 0;
        let high = starts.length - 1;

        while (low < high) {
            const mid = (low + high + 1) >> 1;

            if (starts[mid] <= position) {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        return low;
    };

    return {lines, starts, code, ignored, lineOf};
};

// Only text that does something counts as a branch: V8 also reports blocks holding just a closing brace.
const hasCode = text => /[^\s{}();,]/.test(text.replace(/\/\/.*$|\/\*[\s\S]*?\*\//gm, ''));

const collect = coverageDir => {
    const byFile = new Map(listScripts(mainDir).map(full => [toRelative(full), {
        source: fs.readFileSync(full, 'utf8'),
        hits: null,
        functions: new Map(),
        blocks: new Map(),
    }]));

    for (const name of fs.readdirSync(coverageDir)) {
        const {result} = JSON.parse(fs.readFileSync(path.join(coverageDir, name), 'utf8'));

        for (const script of result) {
            const file = byFile.get(script.url.replace(/\\/g, '/'));

            if (!file) {
                continue;
            }

            const length = file.source.length;
            const counts = new Float64Array(length);
            const ranges = [];

            for (const fn of script.functions) {
                for (const [index, range] of fn.ranges.entries()) {
                    ranges.push(range);

                    if (index === 0) {
                        if (range.startOffset === 0 && range.endOffset >= length && fn.functionName === '') {
                            continue;
                        }

                        const key = `${range.startOffset}:${range.endOffset}`;
                        const previous = file.functions.get(key);
                        file.functions.set(key, {
                            name: fn.functionName,
                            start: range.startOffset,
                            ran: Boolean(previous?.ran) || range.count > 0,
                        });
                    } else if (range.count === 0) {
                        file.blocks.set(`${range.startOffset}:${range.endOffset}`, {
                            start: range.startOffset,
                            end: range.endOffset,
                        });
                    }
                }
            }

            // Outer ranges first, so each byte ends up with its innermost range's count.
            ranges.sort((a, b) => a.startOffset - b.startOffset || b.endOffset - a.endOffset);

            for (const range of ranges) {
                counts.fill(range.count, range.startOffset, Math.min(range.endOffset, length));
            }

            file.hits = file.hits || new Uint8Array(length);

            for (let i = 0; i < length; i++) {
                if (counts[i] > 0) {
                    file.hits[i] = 1;
                }
            }
        }
    }
    return byFile;
};

const formatLines = numbers => {
    const parts = [];

    for (let i = 0; i < numbers.length; i++) {
        let j = i;

        while (j + 1 < numbers.length && numbers[j + 1] === numbers[j] + 1) {
            j++;
        }

        parts.push(i === j ? `${numbers[i]}` : `${numbers[i]}-${numbers[j]}`);
        i = j;
    }
    return parts.join(', ');
};

const percent = (hit, total) => total === 0 ? '100.0' : (100 * hit / total).toFixed(1);

const report = byFile => {
    const problems = [];
    const totals = {lines: 0, linesHit: 0, branches: 0, branchesHit: 0, functions: 0, functionsHit: 0};
    const rows = [];

    for (const [rel, file] of [...byFile.entries()].sort(([a], [b]) => a.localeCompare(b))) {
        const {lines, starts, code, ignored, lineOf} = analyzeLines(file.source, rel, problems);
        const uncoveredLines = [];
        let lineTotal = 0;

        for (let index = 0; index < lines.length; index++) {
            if (!code[index] || ignored[index]) {
                continue;
            }

            lineTotal++;
            const first = starts[index] + lines[index].search(/\S/);

            if (!file.hits?.[first]) {
                uncoveredLines.push(index + 1);
            }
        }

        const uncoveredBranches = [];
        let branchTotal = 0;

        for (const block of file.blocks.values()) {
            const text = file.source.slice(block.start, block.end);

            if (!hasCode(text) || ignored[lineOf(block.start)]) {
                continue;
            }

            branchTotal++;
            let ran = false;

            for (let i = block.start; i < block.end && !ran; i++) {
                ran = file.hits[i] === 1;
            }

            if (!ran) {
                const line = lineOf(block.start);
                uncoveredBranches.push(`${line + 1}:${block.start - starts[line] + 1}`);
            }
        }

        const uncoveredFunctions = [];
        let functionTotal = 0;

        for (const fn of file.functions.values()) {
            const line = lineOf(fn.start);

            if (ignored[line]) {
                continue;
            }

            functionTotal++;

            if (!fn.ran) {
                uncoveredFunctions.push(`${fn.name || '(anonymous)'}@${line + 1}`);
            }
        }

        totals.lines += lineTotal;
        totals.linesHit += lineTotal - uncoveredLines.length;
        totals.branches += branchTotal;
        totals.branchesHit += branchTotal - uncoveredBranches.length;
        totals.functions += functionTotal;
        totals.functionsHit += functionTotal - uncoveredFunctions.length;

        rows.push({
            rel,
            loaded: file.hits !== null,
            lines: percent(lineTotal - uncoveredLines.length, lineTotal),
            branches: percent(branchTotal - uncoveredBranches.length, branchTotal),
            functions: percent(functionTotal - uncoveredFunctions.length, functionTotal),
            uncoveredLines,
            uncoveredBranches,
            uncoveredFunctions,
        });
    }

    console.log('\nfile | line % | branch % | function % | uncovered');

    for (const row of rows) {
        const complete = row.loaded && row.uncoveredLines.length === 0 && row.uncoveredBranches.length === 0 &&
            row.uncoveredFunctions.length === 0;
        console.log(`${row.rel} | ${row.lines} | ${row.loaded ? row.branches : '-'} | ` +
            `${row.loaded ? row.functions : '-'} |${complete ? '' : row.loaded ? '' : ' never loaded by a test;'}` +
            `${row.uncoveredLines.length ? ` lines ${formatLines(row.uncoveredLines)};` : ''}` +
            `${row.uncoveredBranches.length ? ` branches ${row.uncoveredBranches.join(', ')};` : ''}` +
            `${row.uncoveredFunctions.length ? ` functions ${row.uncoveredFunctions.join(', ')}` : ''}`);
    }

    console.log(`\nlines ${totals.linesHit}/${totals.lines} (${percent(totals.linesHit, totals.lines)}%), ` +
        `branches ${totals.branchesHit}/${totals.branches} (${percent(totals.branchesHit, totals.branches)}%), ` +
        `functions ${totals.functionsHit}/${totals.functions} (${percent(totals.functionsHit, totals.functions)}%)`);

    for (const problem of problems) {
        console.log(`problem: ${problem}`);
    }

    const unloaded = rows.filter(row => !row.loaded).length;
    return unloaded === 0 && problems.length === 0 && totals.linesHit === totals.lines &&
        totals.branchesHit === totals.branches && totals.functionsHit === totals.functions;
};

const coverageDir = fs.mkdtempSync(path.join(os.tmpdir(), 'osprey-coverage-'));

try {
    const status = runTests(coverageDir);
    const complete = report(collect(coverageDir));

    if (status !== 0) {
        console.log(`\nThe tests failed (exit status ${status}).`);
        process.exitCode = 1;
    } else if (check && !complete) {
        console.log('\nCoverage is below 100%.');
        process.exitCode = 1;
    }
} finally {
    fs.rmSync(coverageDir, {recursive: true, force: true});
}
