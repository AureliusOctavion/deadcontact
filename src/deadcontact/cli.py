"""Command-line entry point."""

import ipaddress
import os
import sys
from pathlib import Path

import click
from rich.console import Console

from deadcontact import dnscheck, safehttp
from deadcontact.cache import Cache, default_directory
from deadcontact.dnscheck import DEFAULT_RESOLVERS, DnsClient, udp_query
from deadcontact.engine import Engine
from deadcontact.github import GitHubClient, GitHubError, local_repository, parse_target
from deadcontact.models import Severity
from deadcontact.rdap import RdapClient
from deadcontact.report.text import print_report
from deadcontact.rules import exit_code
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


def _github_token() -> str | None:
    token = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
    if not token.isascii() or not token.isprintable() or " " in token:
        raise ScanError("GITHUB_TOKEN or GH_TOKEN contains characters that a token cannot have.")
    return token or None


def _new_engine(resolvers: tuple[str, ...], timeout: float | None, *, use_cache: bool) -> Engine:
    dns = DnsClient(udp_query(timeout or dnscheck.DEFAULT_TIMEOUT), resolvers)
    http = SafeHttp(dns.addresses, timeout=timeout or safehttp.DEFAULT_TIMEOUT)
    rdap = RdapClient(http, Cache(default_directory()) if use_cache else None)
    return Engine(dns, rdap, http, GitHubClient(http, _github_token()))


@main.command()
@click.argument("target", default=".")
@click.option(
    "--fail-on",
    type=click.Choice(["critical", "high", "medium", "low", "never"]),
    default="high",
    show_default=True,
    help="Exit with 1 if a finding is at least this severe.",
)
@click.option("--strict", is_flag=True, help="Exit with 3 if a check was inconclusive.")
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
    fail_on: str,
    strict: bool,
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
    """
    if verbose and quiet:
        raise click.UsageError("--verbose and --quiet cannot be used together")
    root = Path(target)
    remote = None if root.is_dir() else parse_target(target)
    if not root.is_dir() and remote is None:
        raise click.UsageError(f"{target!r} is not a folder or a GitHub repository.")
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
    print_report(Console(highlight=False), result, verbose=verbose, quiet=quiet)
    threshold = None if fail_on == "never" else Severity[fail_on.upper()]
    sys.exit(exit_code(result.judgement.findings, threshold, strict))


@main.group()
def cache() -> None:
    """Manage cached lookups."""


@cache.command()
def clear() -> None:
    """Delete all cached lookups."""
    click.echo(f"Deleted {Cache(default_directory()).clear()} cached lookups.")
