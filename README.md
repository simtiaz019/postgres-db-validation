# DB Level Validation Checks

This folder contains a production-focused PostgreSQL validation script intended to address audit observations around missing scheduled integrity-check activity.

The script does not replace backups or restore testing. It complements them by adding direct database-level validation evidence for:

- page-checksum coverage
- checksum failure counters
- invalid indexes
- unvalidated constraints
- tables without primary keys
- B-tree structural checks through `amcheck`
- custom logical validation SQL defined by your team
- per-database and all-database summary reporting
- coverage across all non-system schemas in each discovered database

## Files

- `db_level_validation_checks.py`: Main CLI script.
- `db_level_validation_checks_config.json`: Database, runtime, SMTP, and custom validation config.
- `reports/`: Auto-created output directory for the consolidated HTML report.

## What The Report Contains

The generated report is intended to be usable by DBAs, auditors, and management.

- Database identity: host, port, database name, version, generation time.
- Scope identity: all non-system schemas discovered in that database and schema count.
- Summary counts: pass, warn, fail, error, skip.
- Physical-integrity findings:
  - `data_checksums` status
  - `pg_stat_database` checksum failure counters
  - `amcheck` availability and whether it is installed in each database
- Index-integrity findings:
  - invalid or not-ready indexes from catalogs
  - SQL-driven `bt_index_check()` validation on user B-tree indexes
- Logical-integrity findings:
  - unvalidated constraints
  - tables without primary keys
  - custom SQL validations defined in config
- Mitigation plan for every observation and non-pass item.
- Evidence lines for each check.

## Important Limitation

Some PostgreSQL integrity tooling such as `pg_checksums` and `pg_amcheck` are host-level utilities, not remote SQL functions. This script can report on checksum status and run SQL-level validation from the database connection, but it cannot replace host-side maintenance jobs running directly on the PostgreSQL server.

For strongest audit coverage, use this script together with:

- scheduled backup jobs
- restore verification jobs
- host-level `pg_amcheck` or equivalent maintenance
- infrastructure monitoring and alerting

## Config

Edit `db_level_validation_checks_config.json`.

### Database Section

```json
"databases": {
  "cluster_seed": {
    "host": "DB_HOST",
    "port": 5432,
    "database": "postgres",
    "schema": "public",
    "username": "DB_USER",
    "password": "DB_PASSWORD"
  }
}
```

Use a seed database such as `postgres` if you want the script to discover and run against all non-template databases on the same PostgreSQL instance. After connecting to each discovered database, the validator inspects all non-system schemas in that database.

Important: `amcheck` is a per-database extension. Creating it in `postgres` does not install it in every other database on the same PostgreSQL instance. The report now distinguishes:

- installed in this database
- available on the server but not installed in this database
- not available for use

### Discovery Settings

The script can automatically discover all non-template databases from `pg_database`.

```json
"settings": {
  "discover_all_databases": true,
  "include_databases": [],
  "exclude_databases": ["postgres"]
}
```

- `discover_all_databases = true`: enumerate every connectable non-template database on the server.
- `include_databases`: optional allow-list.
- `exclude_databases`: optional deny-list.

### Email Section

The script supports the proxied SMTP format below directly:

```json
"email": {
  "enabled": true,
  "SMTP_HOST": "172.16.5.30",
  "SMTP_PORT": "25",
  "SMTP_MAIL_FROM": "bi.report@pbftl.com",
  "SMTP_FROM_NAME": "Airflow",
  "SMTP_EHLO_IDENTITY": "airflow.pbftl",
  "SMTP_STARTTLS": "False",
  "SMTP_SSL": "False",
  "to": ["shariar.imtiaz@pbftl.com"]
}
```

### Custom Logical Validations

Use `logical_validations` for application-specific checks that a generic PostgreSQL script cannot know by itself.
For custom entries, you can define either `mitigation_plan` or `remediation`; the script will treat `mitigation_plan` as the preferred field name in the report.

Supported modes:

- `count_zero`: first column of first row must be `0`
- `row_empty`: query must return no rows
- `scalar_equals`: first column of first row must equal `expected`

## Usage

Run with config:

```powershell
.\.venv\Scripts\python.exe Scripts\DB_Level_Validation_Checks\db_level_validation_checks.py
```

Run explicitly across all discovered databases:

```powershell
.\.venv\Scripts\python.exe Scripts\DB_Level_Validation_Checks\db_level_validation_checks.py --all-databases
```

Run with direct CLI overrides:

```powershell
.\.venv\Scripts\python.exe Scripts\DB_Level_Validation_Checks\db_level_validation_checks.py `
  --host 127.0.0.1 `
  --port 5432 `
  --dbname postgres `
  --user postgres `
  --password secret `
  --no-email
```

Optional arguments:

- `--config`
- `--database-key`
- `--dsn`
- `--host`
- `--port`
- `--dbname`
- `--user`
- `--password`
- `--output-dir`
- `--connect-timeout`
- `--all-databases`
- `--no-email`

## Output

For multi-database execution the script creates:

- one consolidated HTML report containing all discovered databases
- one consolidated email with only that HTML report attached when SMTP is enabled

Inside the consolidated report, each database section shows the schema scope so there is explicit evidence that the run covered all non-system schemas in that database.

## Scheduling

This script is designed to be scheduled daily or weekly.

Typical approach:

1. Enable SMTP.
2. Enable `amcheck` in the target databases.
3. Set `discover_all_databases` to `true` or pass `--all-databases`.
4. Add application-specific logical validation SQL.
5. Schedule the script from Windows Task Scheduler or cron.
6. Preserve the generated consolidated HTML reports for audit evidence.

## Suggested Next Step

Add production-specific `logical_validations` for:

- orphan rows
- duplicate customer/account mappings
- invalid status transitions
- missing settlement references
- backup/restore audit-table verification if you store that evidence in PostgreSQL
