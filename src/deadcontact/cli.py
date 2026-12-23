"""Command-line entry point."""

import io
import ipaddress
import os
import sys
import time
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import click
from rich.console import Console

from deadcontact import dnscheck, safehttp, survey
from deadcontact.cache import Cache, default_directory
from deadcontact.config import (
    FAIL_ON,
    Config,
    ConfigError,
    load_config,
    parse_ignore,
    threshold,
)
from deadcontact.dnscheck import DEFAULT_RESOLVERS, DnsClient, udp_query
from deadcontact.engine import Engine, ScanResult
from deadcontact.github import GitHubClient, GitHubError, local_repository, parse_target
from deadcontact.models import Ignore
from deadcontact.rdap import RdapClient
from deadcontact.report import json, sanitize, sarif
from deadcontact.report.text import print_report
from deadcontact.rules import RULES, apply_ignores, exit_code
from deadcontact.ruletext import explain
from deadcontact.safehttp import SafeHttp


@click.group()
@click.version_option(package_name="deadcontact", prog_name="deadcontact")
def main() -> None:
    """Check whether a project's security contact is dead or could be taken over."""
    for stream in (sys.stdout, sys.stderr):
        if reconfigure := getattr(stream, "reconfigure", None):
            reconfigure(errors="backslashreplace")  # some Windows consoles are not Unicode


def _check_resolvers(
    context: click.Context, parameter: click.Parameter, value: tuple[str, ...]
) -> tuple[str, ...]:
    if not value:
        return DEFAULT_RESOLVERS
    try:
        distinct = {str(ipaddress.ip_address(text)) for text in value}
    except ValueError as error:
        raise click.BadParameter("must be an IP address") from error
    if len(value) != 2 or len(distinct) != 2:
        raise click.BadParameter("give exactly two different resolvers")
    return value


class ScanError(click.ClickException):
    """The scan could not run."""

    exit_code = 2

    def __init__(self, message: str) -> None:
        super().__init__(sanitize(message))  # it can quote the scanned project


def _github_token() -> str | None:
    token = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
    if not token.isascii() or not token.isprintable() or " " in token:
        raise ScanError("GITHUB_TOKEN or GH_TOKEN contains characters that a token cannot have.")
    return token or None


Clients = tuple[DnsClient, RdapClient, SafeHttp, GitHubClient]


def _new_clients(resolvers: tuple[str, ...], timeout: float | None, *, use_cache: bool) -> Clients:
    dns = DnsClient(udp_query(timeout or dnscheck.DEFAULT_TIMEOUT), resolvers)
    http = SafeHttp(dns.addresses, timeout=timeout or safehttp.DEFAULT_TIMEOUT)
    rdap = RdapClient(http, Cache(default_directory()) if use_cache else None)
    return dns, rdap, http, GitHubClient(http, _github_token())


def _new_engine(resolvers: tuple[str, ...], timeout: float | None, *, use_cache: bool) -> Engine:
    return Engine(*_new_clients(resolvers, timeout, use_cache=use_cache))


def _check_ignores(
    context: click.Context, parameter: click.Parameter, value: tuple[str, ...]
) -> tuple[Ignore, ...]:
    try:
        return tuple(parse_ignore(text) for text in value)
    except ConfigError as error:
        raise click.BadParameter(str(error)) from error


@main.command()
@click.argument("target", default=".")
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["text", "json", "sarif"]),
    default="text",
    show_default=True,
)
@click.option(
    "--output",
    type=click.Path(dir_okay=False, writable=True, path_type=Path),
    help="Write the report to this file.",
)
@click.option(
    "--fail-on",
    type=click.Choice(FAIL_ON),
    help="Exit with 1 if a finding is at least this severe.  [default: high]",
)
@click.option("--strict", is_flag=True, help="Exit with 3 if a check was inconclusive.")
@click.option(
    "--ignore",
    "ignores",
    multiple=True,
    metavar="RULE[:VALUE]",
    callback=_check_ignores,
    help="Ignore a rule, or a rule for one contact. Can be repeated.",
)
@click.option("--all-links", is_flag=True, help="Also check contacts that are not for reporting.")
@click.option(
    "--resolver",
    "resolvers",
    multiple=True,
    metavar="IP",
    callback=_check_resolvers,
    help=f"DNS resolver. Give exactly two.  [default: {' and '.join(DEFAULT_RESOLVERS)}]",
)
@click.option(
    "--timeout",
    type=click.FloatRange(min=0, min_open=True, max=300),
    metavar="SECONDS",
    help=f"Time limit for each request.  [default: {dnscheck.DEFAULT_TIMEOUT:g} for DNS, "
    f"{safehttp.DEFAULT_TIMEOUT:g} for HTTP]",
)
@click.option("--no-cache", is_flag=True, help="Do not read or write cached lookups.")
@click.option("--verbose", is_flag=True, help="Also list every contact and unused policy file.")
@click.option("--quiet", is_flag=True, help="Show only the findings.")
def scan(
    target: str,
    output_format: str,
    output: Path | None,
    fail_on: str | None,
    strict: bool,
    ignores: tuple[Ignore, ...],
    all_links: bool,
    resolvers: tuple[str, ...],
    timeout: float | None,
    no_cache: bool,
    verbose: bool,
    quiet: bool,
) -> None:
    """Check the security policy of TARGET.

    TARGET is a local folder, a GitHub repository as owner/repo, or its URL. Set GITHUB_TOKEN to
    read private repositories or to scan many repositories.

    Settings are read from .deadcontact.toml or pyproject.toml in a local folder, but never from a
    GitHub repository.
    """
    if verbose and quiet:
        raise click.UsageError("--verbose and --quiet cannot be used together")
    root = Path(target)
    remote = None if root.is_dir() else parse_target(target)
    if not root.is_dir() and remote is None:
        raise click.UsageError(f"{target!r} is not a folder or a GitHub repository.")
    try:
        config = Config() if remote else load_config(root)
    except ConfigError as error:
        raise ScanError(f"{error}.") from error
    engine = _new_engine(resolvers, timeout, use_cache=not no_cache)
    if not quiet:
        click.echo("Checking contacts...", err=True)
    try:
        if remote:
            result = engine.scan_github(remote, all_links=all_links)
        else:
            repository = local_repository(root, os.environ)
            result = engine.scan_local(root, repository=repository, all_links=all_links)
    except GitHubError as error:
        raise ScanError(f"cannot read {remote}: {error}.") from error
    except OSError as error:
        raise ScanError(f"cannot read {target!r}: {error.strerror}.") from error
    judgement = apply_ignores(result.judgement, (*ignores, *config.ignores))
    result = replace(result, judgement=judgement)
    _write_report(result, output_format, output, verbose=verbose, quiet=quiet)
    limit = threshold(fail_on or config.fail_on or "high")
    sys.exit(exit_code(judgement.findings, limit, strict))


def _write_report(
    result: ScanResult, output_format: str, output: Path | None, *, verbose: bool, quiet: bool
) -> None:
    if output_format == "text" and output is None:
        print_report(Console(highlight=False), result, verbose=verbose, quiet=quiet)
        return
    if output_format == "json":
        report = json.render(result, datetime.now(UTC))
    elif output_format == "sarif":
        report = sarif.render(result)
    else:
        file = io.StringIO()
        console = Console(file=file, highlight=False, no_color=True, force_terminal=False)
        print_report(console, result, verbose=verbose, quiet=quiet)
        report = file.getvalue()
    if output is None:
        click.echo(report, nl=False)
        return
    try:
        output.write_text(report, encoding="utf-8", newline="\n")
    except OSError as error:
        raise ScanError(f"cannot write {output}: {error.strerror}.") from error
    if not quiet:
        count = len(result.judgement.findings)
        summary = result.judgement.summary.value
        click.echo(f"{summary}, findings: {count}. Report written to {output}.", err=True)


@main.command("explain")
@click.argument("rule", metavar="RULE_ID")
def explain_command(rule: str) -> None:
    """Explain a rule, such as DC001."""
    if rule.upper() not in RULES:
        raise click.UsageError(f"unknown rule {rule!r}. The rules are {', '.join(RULES)}.")
    click.echo(explain(RULES[rule.upper()]))


@main.command("survey")
@click.option(
    "--input",
    "source",
    required=True,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="File with one owner/repo on each line.",
)
@click.option(
    "--output-dir",
    "directory",
    required=True,
    type=click.Path(file_okay=False, path_type=Path),
    help="Folder for the results.",
)
@click.option("--resume", is_flag=True, help="Continue a survey, and retry what failed.")
def survey_command(source: Path, directory: Path, resume: bool) -> None:
    """Scan many GitHub repositories and write totals without names.

    The totals are in aggregate.json and aggregate.md. The results for each project are in
    results.private.jsonl, which must not be published, because it would help attackers. Read
    docs/ETHICS.md first.
    """

    def progress(text: str) -> None:
        click.echo(text, err=True)

    try:
        projects = survey.read_projects(source)
        clients = _new_clients(DEFAULT_RESOLVERS, None, use_cache=True)
        github = clients[3]
        results = survey.Results(directory, resume=resume)
        progress(
            f"Warning: {directory / survey.RESULTS_NAME} will name projects with problems. "
            "Never publish it."
        )
        if not github.has_token:
            progress("Without GITHUB_TOKEN, GitHub allows only a few projects an hour.")
        survey.run(
            projects,
            results,
            lambda: Engine(*clients),
            github,
            now=lambda: datetime.now(UTC),
            sleep=time.sleep,
            progress=progress,
        )
        survey.write_aggregates(directory, projects, results)
    except survey.SurveyError as error:
        raise ScanError(f"{error}.") from error
    except OSError as error:
        raise ScanError(f"cannot write to {directory}: {error.strerror}.") from error
    except KeyboardInterrupt as error:
        raise ScanError("interrupted. Use --resume to continue.") from error
    progress(f"Totals written to {directory / 'aggregate.md'}.")
    if any(results.records[p.lower()]["status"] == survey.FAILED for p in projects):
        progress("Some projects failed. Use --resume to try them again.")


@main.group()
def cache() -> None:
    """Manage cached lookups."""


@cache.command()
def clear() -> None:
    """Delete all cached lookups."""
    click.echo(f"Deleted {Cache(default_directory()).clear()} cached lookups.")
