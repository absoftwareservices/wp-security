# Contributing

## Setup

```sh
pnpm install
pnpm build
pnpm typecheck && pnpm test
```

The command line imports core from `packages/core/dist`, so core is built first; the root scripts take care of the order. Tests never use the network. Tests that talk to real services live under `packages/core/test/live/` (and one in `packages/cli/test/e2e.test.ts`) and skip unless `WP_AUDIT_LIVE=1`.

## Test-only environment variables

Two environment variables exist only so the end-to-end test can scan a loopback server and stay off the network. They are unsupported and must never be used for real scans; the command line prints a stderr note when either is set.

- `WP_AUDIT_TEST_ONLY_ALLOW_HOSTPORT`: a comma-separated list of `host:port` entries that are exempt from the private-address and port guards. It exists because the guard otherwise (correctly) refuses `127.0.0.1`.
- `WP_AUDIT_TEST_ONLY_OFFLINE=1`: makes the requests to wordpress.org, Wordfence and Google PageSpeed fail, so a test run never reaches them.

## Adding a check

1. Create `packages/core/src/checks/<group>/<name>.ts` exporting one `check` with `meta` (id, group, title, why in one or two plain sentences, fix steps, effort, `canFix`) and `run(ctx)`. Return findings with evidence, and say "couldn't tell" (never nothing) when the check cannot look.
2. Register it in `packages/core/src/checks/registry.ts`.
3. Test it under `packages/core/test/checks/` using `makeContext` from `packages/core/test/helpers/context.ts`. Cover the clean case, the finding, and the case where the check cannot tell.
4. Run `pnpm docs` to regenerate `docs/checks.md` and `docs/probes.md`. A test fails if they drift from the code.
5. If you add or remove a public export of core, update the pinned list in `packages/core/test/exports.test.ts`.

Wording rules: make no assurance claims about a site and never say one was compromised; `packages/core/test/docs.test.ts` lists the banned words. Versions are inferred and labelled. Anything shown from a scanned site is sanitised by the renderers.

## Yearly upkeep

`PHP_BRANCHES` in `packages/core/src/data/php-support.ts` (the PHP support end dates) needs a refresh each November, checked against php.net.
