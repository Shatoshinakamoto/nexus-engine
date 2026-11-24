/**
 * File: claude-ui/tests/support/register.mjs
 * Purpose: Registers the `?raw` import hooks (raw-hooks.mjs) before the unit tests load. Used by `npm test`
 *          through `tsx --import ./tests/support/register.mjs --test ...`.
 * Security: test-only; see raw-hooks.mjs.
 * Dependencies: node:module (`register`, Node 20.6+).
 */

import { register } from "node:module";

register("./raw-hooks.mjs", import.meta.url);
