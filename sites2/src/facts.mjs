/**
 * File: sites2/src/facts.mjs
 * Purpose: the two repository counts the pages quote ("2,800+ test runs", "220+ feature
 *          pages"), kept here as fixed lower bounds instead of being counted when the pages
 *          are built.
 *
 * Why fixed: the committed pages must be reproducible from their sources, which is what
 *          `node sites2/tools/build.mjs --check` proves. A number counted from
 *          HistoryTest/runs/ or docs/features/ moves whenever any other work adds a test run
 *          or a feature page, so the pages went stale without anyone touching sites2/ (seen
 *          on 2026-12-22, when the 2,700th run was archived). A lower bound stays true while
 *          those folders only grow, and tools/check.mjs proves that it is still true.
 *
 * Inputs:  none.
 * Outputs: FLOORS, imported by tools/build.mjs (which writes the numbers into the pages) and
 *          by tools/check.mjs (which compares them with the repository).
 * Trust boundary: none crossed; this is source code. The values are claims shown to visitors.
 *
 * Security controls:
 *   - CWE-345 (a claim must be backed by evidence): tools/check.mjs counts the real run
 *     folders and feature pages and fails when a bound here is higher than the count, so
 *     the site can understate but never overstate. It also reads the published pages and
 *     fails when a "<number>+" label there is not one of these bounds beside the thing
 *     it counts.
 *   - NIST CM-3 (change control): a page changes only when a file under sites2/, a cited
 *     test run or the cited recording changes, never because of a count elsewhere.
 *
 * To raise a bound: edit the number, run `node sites2/tools/build.mjs`, then the checks in
 *          sites2/README.md. Never set a bound above the number check.mjs prints.
 *
 * Dependencies: none.
 */

/**
 * Lower bounds for the counts quoted on the pages. The pages show each as "<number>+".
 * - testRuns: run folders in HistoryTest/runs/ (2,840 when this bound was set, 2026-12-26).
 * - featurePages: Markdown files in docs/features/ (224 when this file was written).
 * Both must be whole numbers above zero; tools/build.mjs and tools/check.mjs refuse
 * anything else.
 * @type {Readonly<{testRuns: number, featurePages: number}>}
 */
export const FLOORS = Object.freeze({ testRuns: 2800, featurePages: 220 });
