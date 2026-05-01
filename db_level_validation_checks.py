#!/usr/bin/env python3
import argparse
import json
import smtplib
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from email.utils import formataddr
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from html import escape
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import psycopg2


DEFAULT_SETTINGS = {
    "connect_timeout": 10,
    "statement_timeout_ms": 30000,
    "max_indexes_to_check": 100,
    "default_output_dir": "reports",
}
SYSTEM_SCHEMAS = {"pg_catalog", "information_schema", "pg_toast"}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
STATUS_ORDER = {"fail": 0, "warn": 1, "error": 2, "skip": 3, "pass": 4}


@dataclass
class CheckResult:
    check_id: str
    title: str
    category: str
    severity: str
    status: str
    summary: str
    details: str
    mitigation_plan: str
    evidence: List[str]


@dataclass
class DatabaseRunReport:
    database_label: str
    source_label: str
    target_database: str
    ok: bool
    metadata: Optional[Dict[str, Any]]
    results: List[CheckResult]
    error: Optional[str]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run PostgreSQL database-level validation checks and email the report."
    )
    parser.add_argument(
        "--config",
        default=str(Path(__file__).resolve().parent / "db_level_validation_checks_config.json"),
    )
    parser.add_argument("--database-key")
    parser.add_argument("--dsn")
    parser.add_argument("--host")
    parser.add_argument("--port", type=int)
    parser.add_argument("--dbname")
    parser.add_argument("--user")
    parser.add_argument("--password")
    parser.add_argument("--output-dir")
    parser.add_argument("--connect-timeout", type=int)
    parser.add_argument("--all-databases", action="store_true")
    parser.add_argument("--no-email", action="store_true")
    return parser.parse_args()


def quote_ident(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def relation_name(schema: str, object_name: str) -> str:
    return f"{quote_ident(schema)}.{quote_ident(object_name)}"


def load_full_config(config_path: Path) -> Dict[str, Any]:
    payload = json.loads(config_path.read_text(encoding="utf-8"))
    payload.setdefault("settings", {})
    payload.setdefault("databases", {})
    payload.setdefault("email", {})
    payload.setdefault("logical_validations", [])
    return payload


def load_runtime_settings(config_data: Dict[str, Any]) -> Dict[str, Any]:
    settings = dict(DEFAULT_SETTINGS)
    settings.update(config_data.get("settings", {}))
    return settings


def load_config_entry(
    config_data: Dict[str, Any], config_path: Path, database_key: Optional[str]
) -> Tuple[str, Dict[str, Any]]:
    databases = config_data.get("databases", {})
    if not databases:
        raise ValueError(f"No databases found in {config_path}")
    if database_key:
        if database_key not in databases:
            raise ValueError(f"Database key '{database_key}' not found in {config_path}")
        return database_key, databases[database_key]
    if len(databases) == 1:
        key = next(iter(databases))
        return key, databases[key]
    raise ValueError(f"{config_path} contains multiple databases. Use --database-key to choose one.")


def build_connection_kwargs(
    args: argparse.Namespace, config_data: Dict[str, Any], config_path: Path, settings: Dict[str, Any]
) -> Tuple[Dict[str, Any], str]:
    connect_timeout = args.connect_timeout or int(settings.get("connect_timeout", 10))
    if args.dsn:
        return {
            "dsn": args.dsn,
            "connect_timeout": connect_timeout,
            "application_name": "db-level-validation-checks",
        }, "dsn"

    source_label = "cli"
    values = {
        "host": args.host,
        "port": args.port,
        "dbname": args.dbname,
        "user": args.user,
        "password": args.password,
    }
    if not all(values.values()):
        config_key, config_entry = load_config_entry(config_data, config_path, args.database_key)
        source_label = f"config:{config_key}"
        values = {
            "host": config_entry.get("host"),
            "port": config_entry.get("port"),
            "dbname": config_entry.get("database") or config_entry.get("dbname"),
            "user": config_entry.get("username") or config_entry.get("user"),
            "password": config_entry.get("password"),
        }
        for field in ("host", "port", "dbname", "user", "password"):
            override_value = getattr(args, field)
            if override_value is not None:
                values[field] = override_value

    missing = [field for field, value in values.items() if value in (None, "")]
    if missing:
        raise ValueError(f"Missing connection values for: {', '.join(missing)}")

    values["connect_timeout"] = connect_timeout
    values["application_name"] = "db-level-validation-checks"
    return values, source_label


def fetch_all(conn, query: str, params: Optional[Sequence[Any]] = None) -> List[Dict[str, Any]]:
    with conn.cursor() as cur:
        cur.execute(query, params)
        columns = [desc[0] for desc in cur.description]
        return [dict(zip(columns, row)) for row in cur.fetchall()]


def fetch_one(conn, query: str, params: Optional[Sequence[Any]] = None) -> Optional[Dict[str, Any]]:
    rows = fetch_all(conn, query, params)
    return rows[0] if rows else None


def fetch_value(conn, query: str, params: Optional[Sequence[Any]] = None) -> Any:
    row = fetch_one(conn, query, params)
    if not row:
        return None
    return next(iter(row.values()))


def parse_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "y", "on"}


def build_result(
    check_id: str,
    title: str,
    category: str,
    severity: str,
    status: str,
    summary: str,
    details: str,
    mitigation_plan: str,
    evidence: Optional[List[str]] = None,
) -> CheckResult:
    return CheckResult(
        check_id=check_id,
        title=title,
        category=category,
        severity=severity,
        status=status,
        summary=summary,
        details=details,
        mitigation_plan=mitigation_plan,
        evidence=evidence or [],
    )


def result_sort_key(result: CheckResult) -> Tuple[int, int, str]:
    return (
        STATUS_ORDER.get(result.status, 99),
        SEVERITY_ORDER.get(result.severity, 99),
        result.check_id,
    )


def get_amcheck_state(conn) -> Tuple[bool, Optional[str], bool, Optional[str]]:
    installed = bool(fetch_value(conn, "select exists (select 1 from pg_extension where extname = 'amcheck')"))
    installed_version = None
    if installed:
        installed_version = fetch_value(conn, "select extversion from pg_extension where extname = 'amcheck'")
    available_row = fetch_one(
        conn,
        """
        select name, default_version
        from pg_available_extensions
        where name = 'amcheck'
        """,
    )
    available = bool(available_row)
    available_version = available_row.get("default_version") if available_row else None
    return installed, installed_version, available, available_version


def check_data_checksums(conn) -> CheckResult:
    value = str(fetch_value(conn, "show data_checksums") or "").strip().lower()
    if value == "on":
        return build_result(
            "data_checksums",
            "Data checksums are enabled",
            "physical_integrity",
            "info",
            "pass",
            "Cluster-level page checksums are enabled.",
            "This helps detect torn pages and on-disk corruption during reads and startup validation.",
            "Keep checksums enabled for every production cluster and new cluster build.",
            [f"show data_checksums = {value}"],
        )
    return build_result(
        "data_checksums",
        "Data checksums are disabled",
        "physical_integrity",
        "high",
        "fail",
        "Cluster-level page checksums are disabled.",
        "Without checksums, PostgreSQL cannot detect several classes of storage-level corruption until symptoms appear elsewhere.",
        "Enable checksums during cluster creation or schedule an outage-assisted checksum enablement path during a controlled maintenance window.",
        [f"show data_checksums = {value or 'unknown'}"],
    )


def check_checksum_failure_stats(conn) -> CheckResult:
    columns = fetch_all(
        conn,
        """
        select column_name
        from information_schema.columns
        where table_schema = 'pg_catalog'
          and table_name = 'pg_stat_database'
          and column_name in ('checksum_failures', 'checksum_last_failure')
        order by column_name
        """,
    )
    if len(columns) < 2:
        return build_result(
            "checksum_failure_stats",
            "Checksum failure statistics unavailable",
            "physical_integrity",
            "medium",
            "skip",
            "The connected PostgreSQL view does not expose checksum failure counters.",
            "This script could not verify whether the server has already observed checksum failures.",
            "Use `pg_checksums`, server logs, and platform monitoring to capture storage corruption evidence on the database host.",
            [],
        )

    rows = fetch_all(
        conn,
        """
        select datname, checksum_failures, checksum_last_failure
        from pg_stat_database
        where checksum_failures > 0
        order by checksum_failures desc, datname
        """,
    )
    if not rows:
        return build_result(
            "checksum_failure_stats",
            "No checksum failures reported in pg_stat_database",
            "physical_integrity",
            "info",
            "pass",
            "PostgreSQL is not currently reporting checksum failures.",
            "This is a good sign, but it is not a substitute for scheduled structural validation.",
            "Keep monitoring these counters and alert immediately on any non-zero value.",
            [],
        )

    evidence = [
        f"{row['datname']}: checksum_failures={row['checksum_failures']}, last_failure={row['checksum_last_failure']}"
        for row in rows[:20]
    ]
    return build_result(
        "checksum_failure_stats",
        "Checksum failures were reported by PostgreSQL",
        "physical_integrity",
        "critical",
        "fail",
        f"{len(rows)} database(s) report checksum failures.",
        "Checksum failures are a direct storage-integrity signal and should be treated as a corruption event until proven otherwise.",
        "Investigate storage, restore from known-good backup if needed, run host-level integrity tooling, and isolate affected relations before the issue spreads.",
        evidence,
    )


def check_amcheck_installed(conn) -> CheckResult:
    installed, installed_version, available, available_version = get_amcheck_state(conn)
    if installed:
        return build_result(
            "amcheck_extension",
            "amcheck extension is installed in this database",
            "physical_integrity",
            "info",
            "pass",
            "The amcheck extension is installed in the current database and can be used for structural index validation.",
            "This enables SQL-driven validation of B-tree index structure from the database itself.",
            "Schedule recurring index validation runs and review failures immediately.",
            [f"amcheck installed_version = {installed_version}"],
        )
    if available:
        return build_result(
            "amcheck_extension",
            "amcheck is available on the server but not installed in this database",
            "physical_integrity",
            "medium",
            "warn",
            "The amcheck extension files exist on the PostgreSQL server, but the extension was not created in the current database.",
            "PostgreSQL extensions are database-local. Installing `amcheck` in `postgres` does not install it in `db_lenden_prod`, `db_lenden_cbs_prod`, `db_ekyc_prod`, or other databases.",
            "Run `CREATE EXTENSION IF NOT EXISTS amcheck;` inside each database that must be validated, then rerun the job with the same service account.",
            [f"amcheck available_version = {available_version or 'unknown'}"],
        )
    return build_result(
        "amcheck_extension",
        "amcheck is not available for use in this database",
        "physical_integrity",
        "high",
        "warn",
        "The amcheck extension is neither installed in the current database nor visible in the server's available extension list.",
        "Without amcheck, the script cannot execute B-tree structural validation from SQL.",
        "Install the PostgreSQL contrib package if needed, then run `CREATE EXTENSION IF NOT EXISTS amcheck;` in each database and grant the execution path required for the validation service account.",
        [],
    )


def check_invalid_indexes(conn) -> CheckResult:
    rows = fetch_all(
        conn,
        """
        select
            ns.nspname as schema_name,
            idx.relname as index_name,
            tbl.relname as table_name,
            i.indisvalid,
            i.indisready,
            i.indislive
        from pg_index i
        join pg_class idx on idx.oid = i.indexrelid
        join pg_class tbl on tbl.oid = i.indrelid
        join pg_namespace ns on ns.oid = idx.relnamespace
        where ns.nspname not in ('pg_catalog', 'information_schema', 'pg_toast')
          and (
                i.indisvalid is false
             or i.indisready is false
             or i.indislive is false
          )
        order by ns.nspname, idx.relname
        """,
    )
    if not rows:
        return build_result(
            "invalid_indexes",
            "No invalid indexes found",
            "index_integrity",
            "info",
            "pass",
            "All discovered user indexes are marked valid, ready, and live.",
            "Catalog metadata does not currently indicate broken or unfinished indexes.",
            "Keep monitoring for invalid indexes after failed concurrent builds, crashes, or interrupted maintenance.",
            [],
        )

    evidence = [
        (
            f"{row['schema_name']}.{row['index_name']} on {row['table_name']} "
            f"(indisvalid={row['indisvalid']}, indisready={row['indisready']}, indislive={row['indislive']})"
        )
        for row in rows[:50]
    ]
    return build_result(
        "invalid_indexes",
        "Invalid or not-ready indexes were found",
        "index_integrity",
        "high",
        "fail",
        f"{len(rows)} index entries are not fully valid in the PostgreSQL catalogs.",
        "Queries may ignore these indexes, produce poor performance, or indicate interrupted index maintenance activity.",
        "Rebuild affected indexes with `REINDEX INDEX` or recreate them after confirming the underlying table is healthy.",
        evidence,
    )


def check_not_valid_constraints(conn) -> CheckResult:
    rows = fetch_all(
        conn,
        """
        select
            ns.nspname as schema_name,
            cls.relname as table_name,
            con.conname as constraint_name,
            con.contype as constraint_type
        from pg_constraint con
        join pg_class cls on cls.oid = con.conrelid
        join pg_namespace ns on ns.oid = cls.relnamespace
        where ns.nspname not in ('pg_catalog', 'information_schema', 'pg_toast')
          and con.convalidated is false
        order by ns.nspname, cls.relname, con.conname
        """,
    )
    if not rows:
        return build_result(
            "not_valid_constraints",
            "No unvalidated constraints found",
            "logical_integrity",
            "info",
            "pass",
            "All discovered user-table constraints are validated.",
            "Catalog metadata does not show deferred validation debt on constraints.",
            "Keep validating new constraints after online rollout windows.",
            [],
        )

    evidence = [
        f"{row['schema_name']}.{row['table_name']} -> {row['constraint_name']} (type={row['constraint_type']})"
        for row in rows[:50]
    ]
    return build_result(
        "not_valid_constraints",
        "Unvalidated constraints were found",
        "logical_integrity",
        "high",
        "warn",
        f"{len(rows)} constraint(s) are present but not validated against existing rows.",
        "This means PostgreSQL is not yet guaranteeing that all historical data satisfies those integrity rules.",
        "Validate each constraint during a controlled maintenance window and fix violating rows before final validation.",
        evidence,
    )


def check_tables_without_primary_key(conn) -> CheckResult:
    rows = fetch_all(
        conn,
        """
        select
            ns.nspname as schema_name,
            cls.relname as table_name
        from pg_class cls
        join pg_namespace ns on ns.oid = cls.relnamespace
        where cls.relkind in ('r', 'p')
          and ns.nspname not in ('pg_catalog', 'information_schema', 'pg_toast')
          and not exists (
              select 1
              from pg_constraint con
              where con.conrelid = cls.oid
                and con.contype = 'p'
          )
        order by ns.nspname, cls.relname
        """,
    )
    if not rows:
        return build_result(
            "tables_without_primary_key",
            "All user tables have a primary key",
            "logical_integrity",
            "info",
            "pass",
            "Every discovered user table has a primary key definition.",
            "Primary keys make deduplication, logical validation, and restore verification much more reliable.",
            "Preserve this baseline for all new application tables.",
            [],
        )

    evidence = [f"{row['schema_name']}.{row['table_name']}" for row in rows[:50]]
    return build_result(
        "tables_without_primary_key",
        "Tables without primary keys were found",
        "logical_integrity",
        "medium",
        "warn",
        f"{len(rows)} user table(s) do not have a primary key.",
        "Tables without primary keys are harder to validate logically, repair safely, replicate cleanly, and deduplicate after restore operations.",
        "Add a real business key or surrogate primary key to the affected tables where production design allows it.",
        evidence,
    )


def run_index_amcheck(conn, settings: Dict[str, Any]) -> CheckResult:
    installed, installed_version, available, available_version = get_amcheck_state(conn)
    if not installed:
        if available:
            return build_result(
                "btree_amcheck",
                "B-tree structural validation skipped because amcheck is not installed in this database",
                "index_integrity",
                "medium",
                "skip",
                "amcheck is available on the server but was not created in the current database, so SQL-driven index checks could not run here.",
                "This leaves a database-specific gap in scheduled structural index validation.",
                "Run `CREATE EXTENSION IF NOT EXISTS amcheck;` in this database and rerun the validator.",
                [f"amcheck available_version = {available_version or 'unknown'}"],
            )
        return build_result(
            "btree_amcheck",
            "B-tree structural validation skipped",
            "index_integrity",
            "high",
            "skip",
            "amcheck is not installed, so SQL-driven index structure validation could not run.",
            "This leaves a gap in scheduled structural index validation.",
            "Install `amcheck`, then schedule this script regularly with an account that can inspect the target indexes.",
            [],
        )

    max_indexes = int(settings.get("max_indexes_to_check", 100))
    rows = fetch_all(
        conn,
        """
        select
            ns.nspname as schema_name,
            idx.relname as index_name
        from pg_class idx
        join pg_index i on i.indexrelid = idx.oid
        join pg_class tbl on tbl.oid = i.indrelid
        join pg_namespace ns on ns.oid = idx.relnamespace
        join pg_am am on am.oid = idx.relam
        where idx.relkind = 'i'
          and am.amname = 'btree'
          and ns.nspname not in ('pg_catalog', 'information_schema', 'pg_toast')
        order by pg_relation_size(idx.oid) desc, ns.nspname, idx.relname
        limit %s
        """,
        (max_indexes,),
    )
    if not rows:
        return build_result(
            "btree_amcheck",
            "No user B-tree indexes found for amcheck",
            "index_integrity",
            "info",
            "pass",
            "No user B-tree indexes were selected for amcheck validation.",
            "There may be no user indexes in this database or the scope is empty.",
            "Review the scope if you expected user indexes to be present.",
            [],
        )

    failures: List[str] = []
    checked = 0
    timeout_ms = str(int(settings.get("statement_timeout_ms", 30000)))

    for row in rows:
        name = relation_name(row["schema_name"], row["index_name"])
        try:
            with conn.cursor() as cur:
                cur.execute("select set_config('statement_timeout', %s, false)", (timeout_ms,))
                cur.execute("select bt_index_check(%s::regclass)", (name,))
            conn.commit()
            checked += 1
        except Exception as exc:
            conn.rollback()
            failures.append(f"{name}: {exc}")

    evidence = [f"checked_indexes={checked}", f"failed_indexes={len(failures)}"]
    evidence.extend(failures[:25])
    if failures:
        return build_result(
            "btree_amcheck",
            "B-tree structural validation detected issues",
            "index_integrity",
            "critical",
            "fail",
            f"amcheck reported errors on {len(failures)} of {len(rows)} checked indexes.",
            "This indicates index corruption, insufficient privileges for the validation account, or another structural problem that must be reviewed immediately.",
            "Inspect the listed indexes, confirm permissions, and rebuild affected indexes after validating the underlying tables.",
            evidence,
        )

    return build_result(
        "btree_amcheck",
        "B-tree structural validation completed successfully",
        "index_integrity",
        "info",
        "pass",
        f"amcheck validated {checked} B-tree indexes without reported structural errors.",
        "This gives direct catalog-level evidence that the sampled production indexes are structurally healthy.",
        "Schedule this run daily or weekly depending on system size and maintenance windows.",
        [f"amcheck installed_version = {installed_version}"] + evidence,
    )


def run_custom_logical_validations(conn, config_data: Dict[str, Any]) -> List[CheckResult]:
    results: List[CheckResult] = []
    for entry in config_data.get("logical_validations", []):
        if not entry.get("enabled", False):
            continue

        check_id = str(entry.get("id") or "custom_validation")
        title = str(entry.get("title") or check_id)
        severity = str(entry.get("severity") or "medium")
        description = str(entry.get("description") or "Custom logical validation.")
        mitigation_plan = str(
            entry.get("mitigation_plan")
            or entry.get("remediation")
            or "Investigate the returned rows and fix the source data."
        )
        sql_text = entry.get("sql")
        mode = str(entry.get("mode") or "count_zero")

        if not sql_text:
            results.append(
                build_result(
                    check_id,
                    title,
                    "logical_integrity",
                    severity,
                    "skip",
                    "Validation entry skipped because SQL is missing.",
                    description,
                    mitigation_plan,
                    [],
                )
            )
            continue

        try:
            rows = fetch_all(conn, sql_text)
            if mode == "row_empty":
                passed = len(rows) == 0
                evidence = [json.dumps(row, default=str) for row in rows[:20]]
                summary = "No violating rows were returned." if passed else f"{len(rows)} violating row(s) were returned."
            elif mode == "scalar_equals":
                expected = entry.get("expected")
                actual = None if not rows else next(iter(rows[0].values()))
                passed = actual == expected
                evidence = [f"actual={actual}", f"expected={expected}"]
                summary = "Scalar validation matched the expected value." if passed else "Scalar validation did not match the expected value."
            else:
                actual = 0 if not rows else int(next(iter(rows[0].values())) or 0)
                passed = actual == 0
                evidence = [f"issue_count={actual}"]
                summary = "No logical issues were returned by the validation query." if passed else f"Validation query returned {actual} issue(s)."

            results.append(
                build_result(
                    check_id,
                    title,
                    "logical_integrity",
                    "info" if passed else severity,
                    "pass" if passed else "fail",
                    summary,
                    description,
                    mitigation_plan,
                    evidence,
                )
            )
        except Exception as exc:
            conn.rollback()
            results.append(
                build_result(
                    check_id,
                    title,
                    "logical_integrity",
                    severity,
                    "error",
                    "Validation query failed to run.",
                    description,
                    mitigation_plan,
                    [str(exc)],
                )
            )
    return results


def gather_metadata(conn, database_label: str, source_label: str) -> Dict[str, Any]:
    version_text = str(fetch_value(conn, "select version()") or "")
    current_database = fetch_value(conn, "select current_database()")
    server_addr = fetch_value(conn, "select inet_server_addr()::text")
    server_port = fetch_value(conn, "select inet_server_port()")
    now_ts = fetch_value(conn, "select now()")
    schema_rows = fetch_all(
        conn,
        """
        select nspname
        from pg_namespace
        where nspname not in ('pg_catalog', 'information_schema', 'pg_toast')
          and nspname not like 'pg_temp_%'
          and nspname not like 'pg_toast_temp_%'
        order by nspname
        """,
    )
    schema_names = [str(row["nspname"]) for row in schema_rows]
    return {
        "database_label": database_label,
        "source_label": source_label,
        "database_name": current_database,
        "server_addr": server_addr,
        "server_port": server_port,
        "version": version_text,
        "generated_at": str(now_ts),
        "schema_scope": "all_non_system_schemas",
        "schema_count": len(schema_names),
        "schemas": schema_names,
    }


def build_report_html(metadata: Dict[str, Any], results: List[CheckResult]) -> str:
    counter = Counter(result.status for result in results)
    summary_cards = "".join(
        [
            (
                "<div class='tile'>"
                f"<div class='tile-label'>{escape(status.title())}</div>"
                f"<div class='tile-value'>{counter.get(status, 0)}</div>"
                "</div>"
            )
            for status in ("fail", "warn", "error", "skip", "pass")
        ]
    )

    cards: List[str] = []
    for result in sorted(results, key=result_sort_key):
        evidence_html = ""
        if result.evidence:
            evidence_html = "<ul>" + "".join(
                f"<li>{escape(str(item))}</li>" for item in result.evidence
            ) + "</ul>"
        cards.append(
            (
                "<section class='card'>"
                f"<div class='card-header'><h3>{escape(result.title)}</h3>"
                f"<span class='badge badge-{escape(result.status)}'>{escape(result.status.upper())}</span>"
                f"<span class='severity severity-{escape(result.severity)}'>{escape(result.severity.upper())}</span></div>"
                f"<div class='meta'>{escape(result.check_id)} | {escape(result.category)}</div>"
                f"<p><strong>Observation:</strong> {escape(result.summary)}</p>"
                f"<p><strong>Why this matters:</strong> {escape(result.details)}</p>"
                f"<p><strong>Mitigation plan:</strong> {escape(result.mitigation_plan)}</p>"
                f"{('<div><strong>Evidence:</strong>' + evidence_html + '</div>') if evidence_html else ''}"
                "</section>"
            )
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>DB Level Validation Checks Report</title>
  <style>
    :root {{
      --bg: #f5f7fb;
      --card: #ffffff;
      --text: #122033;
      --muted: #62748a;
      --line: #d8e0eb;
      --fail: #b42318;
      --warn: #b54708;
      --error: #7a271a;
      --skip: #475467;
      --pass: #027a48;
      --critical: #b42318;
      --high: #c2410c;
      --medium: #b54708;
      --low: #344054;
      --info: #155eef;
    }}
    body {{
      margin: 0;
      font-family: "Segoe UI", Tahoma, sans-serif;
      background: linear-gradient(180deg, #eef3f9 0%, #f8fafc 100%);
      color: var(--text);
    }}
    .wrap {{
      max-width: 1200px;
      margin: 0 auto;
      padding: 24px;
    }}
    .hero {{
      background: #12324a;
      color: #fff;
      border-radius: 16px;
      padding: 24px;
      box-shadow: 0 18px 40px rgba(18, 50, 74, 0.18);
    }}
    .hero h1 {{
      margin: 0 0 12px 0;
      font-size: 28px;
    }}
    .hero-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 12px;
    }}
    .hero-item {{
      background: rgba(255, 255, 255, 0.08);
      border: 1px solid rgba(255, 255, 255, 0.12);
      border-radius: 12px;
      padding: 12px;
    }}
    .hero-label {{
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      opacity: 0.8;
    }}
    .hero-value {{
      margin-top: 6px;
      font-size: 15px;
      word-break: break-word;
    }}
    .tiles {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
      gap: 12px;
      margin: 20px 0;
    }}
    .tile {{
      background: var(--card);
      border: 1px solid var(--line);
      border-radius: 14px;
      padding: 16px;
      text-align: center;
    }}
    .tile-label {{
      color: var(--muted);
      font-size: 13px;
    }}
    .tile-value {{
      margin-top: 8px;
      font-size: 30px;
      font-weight: 700;
    }}
    .card {{
      background: var(--card);
      border: 1px solid var(--line);
      border-radius: 16px;
      padding: 18px;
      margin-bottom: 16px;
      box-shadow: 0 10px 24px rgba(15, 23, 42, 0.05);
    }}
    .card-header {{
      display: flex;
      gap: 10px;
      align-items: center;
      flex-wrap: wrap;
      margin-bottom: 8px;
    }}
    .card-header h3 {{
      margin: 0;
      font-size: 20px;
    }}
    .meta {{
      color: var(--muted);
      font-size: 13px;
      margin-bottom: 14px;
    }}
    .badge, .severity {{
      display: inline-block;
      border-radius: 999px;
      padding: 4px 10px;
      font-size: 12px;
      font-weight: 700;
      color: #fff;
    }}
    .badge-fail {{ background: var(--fail); }}
    .badge-warn {{ background: var(--warn); }}
    .badge-error {{ background: var(--error); }}
    .badge-skip {{ background: var(--skip); }}
    .badge-pass {{ background: var(--pass); }}
    .severity-critical {{ background: var(--critical); }}
    .severity-high {{ background: var(--high); }}
    .severity-medium {{ background: var(--medium); }}
    .severity-low {{ background: var(--low); }}
    .severity-info {{ background: var(--info); }}
    p {{ line-height: 1.55; }}
    ul {{ margin: 8px 0 0 0; padding-left: 18px; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="hero">
      <h1>Database Level Validation Checks Report</h1>
      <div class="hero-grid">
        <div class="hero-item"><div class="hero-label">Database Key</div><div class="hero-value">{escape(str(metadata['database_label']))}</div></div>
        <div class="hero-item"><div class="hero-label">Database Name</div><div class="hero-value">{escape(str(metadata['database_name']))}</div></div>
        <div class="hero-item"><div class="hero-label">Server</div><div class="hero-value">{escape(str(metadata['server_addr']))}:{escape(str(metadata['server_port']))}</div></div>
        <div class="hero-item"><div class="hero-label">Source</div><div class="hero-value">{escape(str(metadata['source_label']))}</div></div>
        <div class="hero-item"><div class="hero-label">Generated At</div><div class="hero-value">{escape(str(metadata['generated_at']))}</div></div>
        <div class="hero-item"><div class="hero-label">Version</div><div class="hero-value">{escape(str(metadata['version']))}</div></div>
        <div class="hero-item"><div class="hero-label">Schema Scope</div><div class="hero-value">{escape(str(metadata['schema_scope']))} ({escape(str(metadata['schema_count']))})</div></div>
      </div>
    </div>
    <div class="tiles">{summary_cards}</div>
    {''.join(cards)}
  </div>
</body>
</html>
"""


def build_database_section_html(metadata: Dict[str, Any], results: List[CheckResult]) -> str:
    counter = Counter(result.status for result in results)
    summary_cards = "".join(
        [
            (
                "<div class='tile'>"
                f"<div class='tile-label'>{escape(status.title())}</div>"
                f"<div class='tile-value'>{counter.get(status, 0)}</div>"
                "</div>"
            )
            for status in ("fail", "warn", "error", "skip", "pass")
        ]
    )

    cards: List[str] = []
    for result in sorted(results, key=result_sort_key):
        evidence_html = ""
        if result.evidence:
            evidence_html = "<ul>" + "".join(
                f"<li>{escape(str(item))}</li>" for item in result.evidence
            ) + "</ul>"
        cards.append(
            (
                "<section class='card'>"
                f"<div class='card-header'><h3>{escape(result.title)}</h3>"
                f"<span class='badge badge-{escape(result.status)}'>{escape(result.status.upper())}</span>"
                f"<span class='severity severity-{escape(result.severity)}'>{escape(result.severity.upper())}</span></div>"
                f"<div class='meta'>{escape(result.check_id)} | {escape(result.category)}</div>"
                f"<p><strong>Observation:</strong> {escape(result.summary)}</p>"
                f"<p><strong>Why this matters:</strong> {escape(result.details)}</p>"
                f"<p><strong>Mitigation plan:</strong> {escape(result.mitigation_plan)}</p>"
                f"{('<div><strong>Evidence:</strong>' + evidence_html + '</div>') if evidence_html else ''}"
                "</section>"
            )
        )

    return (
        "<section class='db-section'>"
        f"<h2>{escape(str(metadata['database_label']))} ({escape(str(metadata['database_name']))})</h2>"
        "<div class='hero-grid'>"
        f"<div class='hero-item'><div class='hero-label'>Server</div><div class='hero-value'>{escape(str(metadata['server_addr']))}:{escape(str(metadata['server_port']))}</div></div>"
        f"<div class='hero-item'><div class='hero-label'>Generated At</div><div class='hero-value'>{escape(str(metadata['generated_at']))}</div></div>"
        f"<div class='hero-item'><div class='hero-label'>Version</div><div class='hero-value'>{escape(str(metadata['version']))}</div></div>"
        f"<div class='hero-item'><div class='hero-label'>Schema Scope</div><div class='hero-value'>{escape(str(metadata['schema_scope']))} ({escape(str(metadata['schema_count']))})</div></div>"
        "</div>"
        f"<div class='tiles'>{summary_cards}</div>"
        f"{''.join(cards)}"
        "</section>"
    )


def build_email_bodies(metadata: Dict[str, Any], results: List[CheckResult]) -> Tuple[str, str]:
    counter = Counter(result.status for result in results)
    failures = [result for result in results if result.status in {"fail", "error"}]
    warnings = [result for result in results if result.status == "warn"]

    text_lines = [
        f"Database validation report for {metadata['database_name']} ({metadata['database_label']})",
        f"Generated at: {metadata['generated_at']}",
        f"Server: {metadata['server_addr']}:{metadata['server_port']}",
        "",
        f"Fail: {counter.get('fail', 0)}",
        f"Warn: {counter.get('warn', 0)}",
        f"Error: {counter.get('error', 0)}",
        f"Skip: {counter.get('skip', 0)}",
        f"Pass: {counter.get('pass', 0)}",
        "",
        "Top failing checks:",
    ]
    if not failures:
        text_lines.append("No failing checks.")
    else:
        for result in failures[:10]:
            text_lines.append(f"- {result.check_id}: {result.summary}")
            text_lines.append(f"  Mitigation plan: {result.mitigation_plan}")

    if warnings:
        text_lines.extend(["", "Warnings:"])
        for result in warnings[:10]:
            text_lines.append(f"- {result.check_id}: {result.summary}")
            text_lines.append(f"  Mitigation plan: {result.mitigation_plan}")

    html_lines = [
        "<html><body style='font-family:Segoe UI,Tahoma,sans-serif;color:#122033'>",
        f"<h2>Database validation report for {escape(str(metadata['database_name']))}</h2>",
        "<table cellpadding='6' cellspacing='0' style='border-collapse:collapse'>",
        f"<tr><td><strong>Database Key</strong></td><td>{escape(str(metadata['database_label']))}</td></tr>",
        f"<tr><td><strong>Generated At</strong></td><td>{escape(str(metadata['generated_at']))}</td></tr>",
        f"<tr><td><strong>Server</strong></td><td>{escape(str(metadata['server_addr']))}:{escape(str(metadata['server_port']))}</td></tr>",
        "</table>",
        "<h3>Summary</h3>",
        "<ul>",
        f"<li>Fail: {counter.get('fail', 0)}</li>",
        f"<li>Warn: {counter.get('warn', 0)}</li>",
        f"<li>Error: {counter.get('error', 0)}</li>",
        f"<li>Skip: {counter.get('skip', 0)}</li>",
        f"<li>Pass: {counter.get('pass', 0)}</li>",
        "</ul>",
    ]
    if failures:
        html_lines.append("<h3>Top failing checks</h3><ul>")
        for result in failures[:10]:
            html_lines.append(
                f"<li><strong>{escape(result.check_id)}</strong>: {escape(result.summary)}"
                f"<br><strong>Mitigation plan:</strong> {escape(result.mitigation_plan)}</li>"
            )
        html_lines.append("</ul>")
    if warnings:
        html_lines.append("<h3>Warnings</h3><ul>")
        for result in warnings[:10]:
            html_lines.append(
                f"<li><strong>{escape(result.check_id)}</strong>: {escape(result.summary)}"
                f"<br><strong>Mitigation plan:</strong> {escape(result.mitigation_plan)}</li>"
            )
        html_lines.append("</ul>")
    html_lines.append("<p>The consolidated HTML report is attached.</p></body></html>")
    return "\n".join(text_lines), "".join(html_lines)


def normalize_email_config(email_cfg: Dict[str, Any]) -> Dict[str, Any]:
    normalized = dict(email_cfg)
    normalized["enabled"] = parse_bool(
        email_cfg.get("enabled", email_cfg.get("SMTP_ENABLED", True)),
        default=True,
    )
    normalized["host"] = email_cfg.get("host") or email_cfg.get("SMTP_HOST")
    normalized["port"] = int(email_cfg.get("port") or email_cfg.get("SMTP_PORT") or 25)
    normalized["from"] = email_cfg.get("from") or email_cfg.get("SMTP_MAIL_FROM")
    normalized["from_name"] = email_cfg.get("from_name") or email_cfg.get("SMTP_FROM_NAME")
    normalized["ehlo_identity"] = email_cfg.get("ehlo_identity") or email_cfg.get("SMTP_EHLO_IDENTITY")
    normalized["username"] = email_cfg.get("username") or email_cfg.get("SMTP_USERNAME")
    normalized["password"] = email_cfg.get("password") or email_cfg.get("SMTP_PASSWORD")
    normalized["use_tls"] = parse_bool(
        email_cfg.get("use_tls", email_cfg.get("SMTP_STARTTLS")),
        default=False,
    )
    normalized["use_ssl"] = parse_bool(
        email_cfg.get("use_ssl", email_cfg.get("SMTP_SSL")),
        default=False,
    )
    return normalized


def send_email(
    email_cfg: Dict[str, Any],
    subject: str,
    text_body: str,
    html_body: str,
    attachments: List[Path],
) -> None:
    email_cfg = normalize_email_config(email_cfg)
    if not email_cfg.get("enabled", False):
        return

    recipients = email_cfg.get("to", [])
    if isinstance(recipients, str):
        recipients = [recipients]
    recipients = [item for item in recipients if item]
    if not recipients:
        raise ValueError("Email is enabled but no recipients are configured.")

    msg = MIMEMultipart()
    msg["Subject"] = subject
    from_name = email_cfg.get("from_name")
    from_address = str(email_cfg["from"])
    msg["From"] = formataddr((str(from_name), from_address)) if from_name else from_address
    msg["To"] = ", ".join(recipients)

    alternative = MIMEMultipart("alternative")
    alternative.attach(MIMEText(text_body, "plain", "utf-8"))
    alternative.attach(MIMEText(html_body, "html", "utf-8"))
    msg.attach(alternative)

    for attachment in attachments:
        part = MIMEApplication(attachment.read_bytes(), Name=attachment.name)
        part["Content-Disposition"] = f'attachment; filename="{attachment.name}"'
        msg.attach(part)

    host = str(email_cfg["host"])
    port = int(email_cfg.get("port", 25))
    username = email_cfg.get("username")
    password = email_cfg.get("password")
    use_tls = parse_bool(email_cfg.get("use_tls"), default=False)
    use_ssl = parse_bool(email_cfg.get("use_ssl"), default=False)
    ehlo_identity = email_cfg.get("ehlo_identity")
    smtp_cls = smtplib.SMTP_SSL if use_ssl else smtplib.SMTP

    with smtp_cls(host, port, timeout=30, local_hostname=ehlo_identity) as server:
        if ehlo_identity:
            server.ehlo(ehlo_identity)
        if use_tls:
            server.starttls()
            if ehlo_identity:
                server.ehlo(ehlo_identity)
        if username and password:
            server.login(str(username), str(password))
        server.sendmail(from_address, recipients, msg.as_string())


def run_checks(conn, config_data: Dict[str, Any], settings: Dict[str, Any]) -> List[CheckResult]:
    results = [
        check_data_checksums(conn),
        check_checksum_failure_stats(conn),
        check_amcheck_installed(conn),
        check_invalid_indexes(conn),
        check_not_valid_constraints(conn),
        check_tables_without_primary_key(conn),
        run_index_amcheck(conn, settings),
    ]
    results.extend(run_custom_logical_validations(conn, config_data))
    return results


def determine_output_dir(base_dir: Path, settings: Dict[str, Any], output_dir_arg: Optional[str]) -> Path:
    if output_dir_arg:
        return Path(output_dir_arg).resolve()
    return (base_dir / str(settings.get("default_output_dir", "reports"))).resolve()


def config_entry_to_connection_kwargs(
    entry: Dict[str, Any], settings: Dict[str, Any], connect_timeout_override: Optional[int]
) -> Dict[str, Any]:
    connect_timeout = connect_timeout_override or int(settings.get("connect_timeout", 10))
    values = {
        "host": entry.get("host"),
        "port": entry.get("port"),
        "dbname": entry.get("database") or entry.get("dbname"),
        "user": entry.get("username") or entry.get("user"),
        "password": entry.get("password"),
        "connect_timeout": connect_timeout,
        "application_name": "db-level-validation-checks",
    }
    missing = [field for field in ("host", "port", "dbname", "user", "password") if values.get(field) in (None, "")]
    if missing:
        raise ValueError(f"Missing connection values for: {', '.join(missing)}")
    return values


def clone_connection_kwargs(connection_kwargs: Dict[str, Any], dbname: str) -> Dict[str, Any]:
    cloned = dict(connection_kwargs)
    if "dsn" in cloned:
        dsn = str(cloned["dsn"])
        if "dbname=" in dsn:
            dsn = dsn + f" options='-c dbname={dbname}'"
        else:
            dsn = f"{dsn} dbname={dbname}"
        cloned["dsn"] = dsn
    else:
        cloned["dbname"] = dbname
    return cloned


def discover_database_names(connection_kwargs: Dict[str, Any], settings: Dict[str, Any]) -> List[str]:
    include = {str(item) for item in settings.get("include_databases", [])}
    exclude = {str(item) for item in settings.get("exclude_databases", [])}
    query = """
        select datname
        from pg_database
        where datallowconn
          and not datistemplate
        order by datname
    """
    conn = psycopg2.connect(**connection_kwargs)
    try:
        rows = fetch_all(conn, query)
    finally:
        conn.close()

    names = [str(row["datname"]) for row in rows]
    if include:
        names = [name for name in names if name in include]
    if exclude:
        names = [name for name in names if name not in exclude]
    return names


def resolve_single_target(
    args: argparse.Namespace, config_data: Dict[str, Any], config_path: Path, settings: Dict[str, Any]
) -> Tuple[str, Dict[str, Any], str]:
    connection_kwargs, source_label = build_connection_kwargs(args, config_data, config_path, settings)
    try:
        database_label, _ = load_config_entry(config_data, config_path, args.database_key)
    except ValueError:
        database_label = "adhoc"
        if source_label.startswith("config:"):
            database_label = source_label.split(":", 1)[1]
    return database_label, connection_kwargs, source_label


def resolve_all_targets(
    args: argparse.Namespace, config_data: Dict[str, Any], config_path: Path, settings: Dict[str, Any]
) -> List[Tuple[str, Dict[str, Any], str]]:
    targets: List[Tuple[str, Dict[str, Any], str]] = []
    seen: set[Tuple[str, Any, str, str]] = set()
    databases = config_data.get("databases", {})
    has_direct_overrides = any(
        getattr(args, field) is not None for field in ("dsn", "host", "port", "dbname", "user", "password")
    )

    seeds: List[Tuple[str, Dict[str, Any], str]] = []
    if has_direct_overrides or args.database_key or len(databases) <= 1:
        seeds.append(resolve_single_target(args, config_data, config_path, settings))
    else:
        for key, entry in databases.items():
            conn_kwargs = config_entry_to_connection_kwargs(entry, settings, args.connect_timeout)
            seeds.append((key, conn_kwargs, f"config:{key}"))

    for seed_label, seed_kwargs, source_label in seeds:
        try:
            discovered = discover_database_names(seed_kwargs, settings)
        except Exception as exc:
            unique_key = (
                str(seed_kwargs.get("host", "")),
                seed_kwargs.get("port"),
                str(seed_kwargs.get("user", "")),
                str(seed_kwargs.get("dbname", "")),
            )
            if unique_key in seen:
                continue
            seen.add(unique_key)
            targets.append((seed_label, seed_kwargs, f"{source_label}|discovery_failed:{exc}"))
            continue

        for database_name in discovered:
            conn_kwargs = clone_connection_kwargs(seed_kwargs, database_name)
            unique_key = (
                str(conn_kwargs.get("host", "")),
                conn_kwargs.get("port"),
                str(conn_kwargs.get("user", "")),
                database_name,
            )
            if unique_key in seen:
                continue
            seen.add(unique_key)
            targets.append((database_name, conn_kwargs, f"{source_label}|discovered"))

    return targets


def execute_database_run(
    database_label: str,
    connection_kwargs: Dict[str, Any],
    source_label: str,
    config_data: Dict[str, Any],
    settings: Dict[str, Any],
) -> DatabaseRunReport:
    try:
        conn = psycopg2.connect(**connection_kwargs)
    except Exception as exc:
        return DatabaseRunReport(
            database_label=database_label,
            source_label=source_label,
            target_database=str(connection_kwargs.get("dbname") or database_label),
            ok=False,
            metadata=None,
            results=[],
            error=f"Database connection failed: {exc}",
        )

    try:
        metadata = gather_metadata(conn, database_label, source_label)
        results = run_checks(conn, config_data, settings)
    except Exception as exc:
        conn.rollback()
        return DatabaseRunReport(
            database_label=database_label,
            source_label=source_label,
            target_database=str(connection_kwargs.get("dbname") or database_label),
            ok=False,
            metadata=None,
            results=[],
            error=f"Validation run failed: {exc}",
        )
    finally:
        conn.close()

    return DatabaseRunReport(
        database_label=database_label,
        source_label=source_label,
        target_database=str(metadata.get("database_name") or database_label),
        ok=True,
        metadata=metadata,
        results=results,
        error=None,
    )


def build_aggregate_report_html(run_reports: List[DatabaseRunReport]) -> str:
    rows: List[str] = []
    sections: List[str] = []
    for report in run_reports:
        if report.ok:
            counter = Counter(result.status for result in report.results)
            status = "OK" if counter.get("fail", 0) == 0 and counter.get("error", 0) == 0 else "ALERT"
            detail = (
                f"fail={counter.get('fail', 0)}, warn={counter.get('warn', 0)}, "
                f"error={counter.get('error', 0)}, skip={counter.get('skip', 0)}, pass={counter.get('pass', 0)}"
            )
        else:
            status = "ERROR"
            detail = report.error or "Run failed."
        rows.append(
            "<tr>"
            f"<td>{escape(report.database_label)}</td>"
            f"<td>{escape(report.target_database)}</td>"
            f"<td>{escape(status)}</td>"
            f"<td>{escape(detail)}</td>"
            "</tr>"
        )
        if report.ok and report.metadata:
            sections.append(build_database_section_html(report.metadata, report.results))
        else:
            sections.append(
                "<section class='db-section' style='background:#fff;border:1px solid #d8e0eb;border-radius:16px;padding:18px;margin:16px 0;'>"
                f"<h2>{escape(report.database_label)} ({escape(report.target_database)})</h2>"
                f"<p><strong>Status:</strong> ERROR</p>"
                f"<p><strong>Issue:</strong> {escape(report.error or 'Run failed.')}</p>"
                "</section>"
            )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>DB Level Validation Summary</title>
  <style>
    body {{ font-family: "Segoe UI", Tahoma, sans-serif; margin: 24px; background: #f8fafc; color: #122033; }}
    h1 {{ margin-bottom: 12px; }}
    h2 {{ margin-top: 28px; }}
    table {{ width: 100%; border-collapse: collapse; background: #fff; }}
    th, td {{ border: 1px solid #d8e0eb; padding: 10px; text-align: left; vertical-align: top; }}
    th {{ background: #12324a; color: #fff; }}
    tr:nth-child(even) td {{ background: #f5f7fb; }}
    .section-wrap {{ margin-top: 28px; }}
    .db-section {{ margin-top: 24px; }}
    .hero-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }}
    .hero-item {{ background: #ffffff; border: 1px solid #d8e0eb; border-radius: 12px; padding: 12px; }}
    .hero-label {{ font-size: 12px; text-transform: uppercase; letter-spacing: 0.06em; color: #62748a; }}
    .hero-value {{ margin-top: 6px; font-size: 15px; word-break: break-word; }}
    .tiles {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 12px; margin: 20px 0; }}
    .tile {{ background: #ffffff; border: 1px solid #d8e0eb; border-radius: 14px; padding: 16px; text-align: center; }}
    .tile-label {{ color: #62748a; font-size: 13px; }}
    .tile-value {{ margin-top: 8px; font-size: 30px; font-weight: 700; }}
    .card {{ background: #ffffff; border: 1px solid #d8e0eb; border-radius: 16px; padding: 18px; margin-bottom: 16px; box-shadow: 0 10px 24px rgba(15, 23, 42, 0.05); }}
    .card-header {{ display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-bottom: 8px; }}
    .card-header h3 {{ margin: 0; font-size: 20px; }}
    .meta {{ color: #62748a; font-size: 13px; margin-bottom: 14px; }}
    .badge, .severity {{ display: inline-block; border-radius: 999px; padding: 4px 10px; font-size: 12px; font-weight: 700; color: #fff; }}
    .badge-fail {{ background: #b42318; }}
    .badge-warn {{ background: #b54708; }}
    .badge-error {{ background: #7a271a; }}
    .badge-skip {{ background: #475467; }}
    .badge-pass {{ background: #027a48; }}
    .severity-critical {{ background: #b42318; }}
    .severity-high {{ background: #c2410c; }}
    .severity-medium {{ background: #b54708; }}
    .severity-low {{ background: #344054; }}
    .severity-info {{ background: #155eef; }}
  </style>
</head>
<body>
  <h1>DB Level Validation Summary</h1>
  <table>
    <thead>
      <tr><th>Database Label</th><th>Database Name</th><th>Status</th><th>Details</th></tr>
    </thead>
    <tbody>
      {''.join(rows)}
    </tbody>
  </table>
  <div class="section-wrap">
    {''.join(sections)}
  </div>
</body>
</html>
"""


def build_aggregate_email_bodies(run_reports: List[DatabaseRunReport]) -> Tuple[str, str]:
    text_lines = ["Database validation summary", ""]
    html_lines = ["<html><body style='font-family:Segoe UI,Tahoma,sans-serif;color:#122033'>", "<h2>Database validation summary</h2><ul>"]
    for report in run_reports:
        if report.ok:
            counter = Counter(result.status for result in report.results)
            detail = (
                f"fail={counter.get('fail', 0)}, warn={counter.get('warn', 0)}, "
                f"error={counter.get('error', 0)}, skip={counter.get('skip', 0)}, pass={counter.get('pass', 0)}"
            )
        else:
            detail = report.error or "Run failed."
        text_lines.append(f"- {report.database_label} ({report.target_database}): {detail}")
        html_lines.append(
            f"<li><strong>{escape(report.database_label)}</strong> ({escape(report.target_database)}): {escape(detail)}</li>"
        )
    html_lines.append("</ul><p>The consolidated HTML report is attached.</p></body></html>")
    return "\n".join(text_lines), "".join(html_lines)


def main() -> int:
    args = parse_args()
    config_path = Path(args.config).resolve()
    base_dir = Path(__file__).resolve().parent

    try:
        config_data = load_full_config(config_path)
    except FileNotFoundError:
        print(f"Config file not found: {config_path}")
        return 1
    except json.JSONDecodeError as exc:
        print(f"Config file is not valid JSON: {config_path} ({exc})")
        return 1

    settings = load_runtime_settings(config_data)
    output_dir = determine_output_dir(base_dir, settings, args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    run_all_databases = args.all_databases or bool(settings.get("discover_all_databases", False))

    try:
        if run_all_databases:
            targets = resolve_all_targets(args, config_data, config_path, settings)
        else:
            targets = [resolve_single_target(args, config_data, config_path, settings)]
    except ValueError as exc:
        print(str(exc))
        return 1

    if not targets:
        print("No databases matched the current configuration and discovery filters.")
        return 1

    run_reports: List[DatabaseRunReport] = []
    for database_label, connection_kwargs, source_label in targets:
        report = execute_database_run(
            database_label,
            connection_kwargs,
            source_label,
            config_data,
            settings,
        )
        run_reports.append(report)
        if report.ok:
            counter = Counter(result.status for result in report.results)
            print(
                f"{report.target_database}: "
                f"fail={counter.get('fail', 0)} "
                f"warn={counter.get('warn', 0)} "
                f"error={counter.get('error', 0)} "
                f"skip={counter.get('skip', 0)} "
                f"pass={counter.get('pass', 0)}"
            )
        else:
            print(f"{report.target_database}: {report.error}")

    aggregate_html_path = output_dir / f"db_level_validation_summary_{timestamp}.html"
    aggregate_html_path.write_text(build_aggregate_report_html(run_reports), encoding="utf-8")
    print(f"Consolidated report written: {aggregate_html_path}")

    email_cfg = config_data.get("email", {})
    if not args.no_email and email_cfg.get("enabled", False):
        try:
            text_body, html_body = build_aggregate_email_bodies(run_reports)
            has_failures = any(
                (not report.ok) or Counter(result.status for result in report.results).get("fail", 0) or Counter(result.status for result in report.results).get("error", 0)
                for report in run_reports
            )
            subject_prefix = "ALERT" if has_failures else "OK"
            subject = f"{subject_prefix}: DB validation summary for {len(run_reports)} database(s)"
            send_email(email_cfg, subject, text_body, html_body, [aggregate_html_path])
            print("Email summary sent successfully.")
        except Exception as exc:
            print(f"Email delivery failed: {exc}")
            return 2

    return 0 if all(report.ok for report in run_reports) else 1


if __name__ == "__main__":
    raise SystemExit(main())
