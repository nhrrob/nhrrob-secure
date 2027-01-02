# NHR Secure

WordPress security that stays out of the way: login protection, two-factor authentication, firewall, hardening, a scanner and an activity log.

- WordPress.org: https://wordpress.org/plugins/nhrrob-secure/
- On the blog: [Two-factor sign-in for WordPress with NHR Secure](https://nazmulrobin.com/blog/two-factor-sign-in-for-wordpress-with-nhr-secure/)
- Settings: **Tools → Secure**
- Locked out? `define( 'NHRROB_SECURE_SAFE_MODE', true );` in `wp-config.php`, or `wp nhrrob-secure safe-mode on`.

## Development

```
composer install
npm install
npm run build
npm run lint && composer run phpcs && composer run test:unit
```

Architecture, stored data, REST routes and the release gate are documented in `CLAUDE.md`. `docs/DECISIONS.md` says why things are built this way, and whether each choice can be undone.

Want to help? Pick an issue labelled [`help wanted`](https://github.com/nhrrob/nhrrob-secure/labels/help%20wanted): those are checked and ready. Other issues are still ideas, so ask on the issue before you start.
