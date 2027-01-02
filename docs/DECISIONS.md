# Decisions

Why this repo is the way it is, and whether each choice can be undone. One row
per decision, newest last. Rules whose reason is already in `CLAUDE.md` or
`.ai/PRD.md` are not repeated here. Where the reason was never written down,
the row says so.

| Date | Decision | Why | Can it be undone? |
| --- | --- | --- | --- |
| 2025-10-23 | A push to `trunk` updates only the readme and images on WordPress.org | Reason not recorded. The listing can change without a release. | Yes. Remove the workflow; listing changes then wait for a release. |
| 2025-10-23 | Development files are listed in both `.distignore` (the zip) and `.gitattributes` (git archives) | Reason not recorded. Users get only what the plugin needs. | Yes. A file missing from either list ships there. |
| 2025-10-23 | `composer.lock` and `package-lock.json` are not committed | Reason not recorded. Installs take the newest versions the ranges allow. | Yes. Remove them from `.gitignore` and commit them. |
| 2026-01-08 | The admin app is built and linted with `@wordpress/scripts` | Reason not recorded. | Yes. Replace the scripts in `package.json`; the output stays in `admin/build`. |
| 2026-01-11 | `vendor/` is committed, with the production autoloader only | Reason not recorded. A git install works without Composer. An autoloader that lists dev packages stops PHPStan in CI with a fatal error (`f17bf5b`). | Yes, if every install runs Composer. |
| 2026-10-05 | `admin/build` is committed, and ships next to `admin/src` | Reason not recorded. No workflow builds it, so the zip needs it in git. | Yes. Add a Node build step to the deploy and checks first. |
| 2026-10-05 | `typescript` is pinned to `~6.0` | The lint plugin does not load with 7.x. | Yes, once `npm run lint` passes with a newer one. |
| 2026-10-05 | No runtime PHP packages, and no JS or CSS framework beyond `@wordpress/scripts`. `lean-qr` is the one bundled library | A small zip (PRD §1.2). Two-factor codes need one `hash_hmac` function, not a library. | Yes. The zip grows, and each package has to be kept up to date. |
| 2026-10-05 | No database tables; the 1.x log table is moved into an option and dropped | All data has a hard cap, with no table to look after (PRD §1.3). | Hard. It needs a table, a migration and a clean-up. |
| 2026-10-05 | Four options, no more | Fewer options. `state` and `scan` stay apart so a failed sign-in does not rewrite the scan results (`CLAUDE.md`). | Hard. Stored data has to be migrated in `Core\Upgrade`. |
| 2026-10-05 | A pre-commit hook runs the lint, and PHPCS and the unit tests when they are installed | Reason not recorded. Problems show before CI. | Yes. Remove `.husky/` and the `prepare` script; CI still checks. |
| 2026-10-05 | Plugin Check runs on every pull request | Reason not recorded. WordPress.org runs the same tool. | Yes. Remove `plugin-check.yml`. |
| 2026-10-05 | Semgrep, PHPStan and an endpoint probe run on every pull request | WordPress.org's automated security review can block a release after it is sent; this finds problems first. | Yes. Remove `security.yml`; the release gate in `CLAUDE.md` expects all three. |
| 2026-10-05 | PHPCS uses the WordPress standard, and ESLint the WordPress rules | Reason not recorded. | Yes. Edit `phpcs.xml` or `.eslintrc.js`; existing code may need fixes. |
| 2026-10-05 | Unit tests use PHPUnit with WP_Mock | Reason not recorded. They run without a WordPress install. | Yes. Existing tests would need porting. |
| 2026-10-10 | PHP 7.4 to 8.6 is tested, and Composer resolves packages for 7.4 | One set of dev packages has to run on every supported PHP. 8.6 does not block until its release. | Yes. Raise the minimum in the plugin header, readme, `composer.json`, `phpcs.xml` and `php.yml`; sites on older PHP stop getting updates. |
| 2026-11-24 | Pushing a tag is the whole release: it deploys to WordPress.org (since 2025-10-23) and makes the GitHub release from the readme's changelog | Reason not recorded. The two cannot differ. | Yes. Remove a job from the workflow and do that part by hand. |
| 2026-12-12 | The pull request template asks whether AI was used, which tool and model, and for which parts | Reviews can start from that (#47). | Yes. Edit the template. |
| 2026-12-15 | The checks also run on pull requests into `dev` | Contributors target `dev`, and got no checks there. | Yes. Edit `branches` in the three workflows. |
| 2026-12-15 | CI downloads WP-CLI itself, with retries and a SHA-512 check | setup-php's own download sometimes failed, which stopped the job (#34). | Yes. Put `wp-cli` back in setup-php's `tools`. |
| 2026-12-16 | New issues without `help wanted` get `needs-triage` on their own | Contributors can see which issues are checked and ready. | Yes. Remove `triage.yml` and label by hand. |
| 2026-12-16 | Issues close at the release, and get `merged-to-dev` until then | A merged fix has not reached users yet (#71). The workflow runs on the push, since `pull_request_target` only runs from the default branch. | Yes. Remove `merged-to-dev.yml` and label by hand. |
| 2026-12-17 | Releases and reviews follow the shared skills in `nhrrob/.github`, turned on in `.claude/settings.json` | Every repository and device gets the same steps. | Yes. Put the skills back in this repo. |
| 2027-01-02 | The name says "Passkeys" in place of "Login Protection" | The name carries the most weight in the WordPress.org search. Passkeys are a feature people search for, and the name did not say the plugin has them. The slug stays. | Yes. Change the header and readme title back. |
