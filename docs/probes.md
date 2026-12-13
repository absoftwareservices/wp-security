# Leftover-file probes

<!-- Generated from LEFTOVER_PROBES by `pnpm --filter @absoftware/wp-audit-core run docs`. Do not edit by hand. -->

The security.exposed-files check asks for these 13 fixed paths, one plain GET each (reading at most the first 4 KB), and nothing else.
A path counts only when the start of the response looks like the real file (for example a database dump or a PHP configuration file), not a catch-all page.
The response is judged in memory and is never printed, stored or logged: the report says the file exists, not what is in it.

| Path | What it is | Severity if found |
|---|---|---|
| `/wp-config.php.bak` | WordPress configuration backup | critical |
| `/wp-config.php~` | WordPress configuration backup | critical |
| `/wp-config.old` | WordPress configuration backup | critical |
| `/wp-config.txt` | WordPress configuration copy | critical |
| `/.env` | environment settings file | critical |
| `/.git/HEAD` | Git repository data | critical |
| `/wp-content/debug.log` | WordPress debug log | warning |
| `/backup.zip` | site backup archive | critical |
| `/backup.sql` | database dump | critical |
| `/db.sql` | database dump | critical |
| `/phpinfo.php` | PHP information page | warning |
| `/info.php` | PHP information page | warning |
| `/wp-content/uploads/` | open uploads folder listing | warning |
