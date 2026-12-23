"""Command-line entry point."""

import click


@click.group()
@click.version_option(package_name="deadcontact", prog_name="deadcontact")
def main() -> None:
    """Check whether a project's security contact is dead or could be taken over."""
