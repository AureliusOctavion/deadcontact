# Safety rules and what enforces them

Each rule is listed with the code that implements it and the tests that fail if it breaks. A test
checks that every test named here exists.

## 1. Never send email

The tool contains no mail code. It asks DNS where mail would go and stops there, so it cannot know
whether a mailbox exists, and every report says so.

- Code: `safehttp.py` allows only ports 80 and 443.
- Tests: `test_docs.py::test_the_source_uses_no_mail_or_shell_modules`,
  `test_safehttp.py::test_refuses_unsafe_urls_directly_and_after_a_redirect`,
  `test_cli.py::test_clean_report_states_its_limits`

## 2. Never register a domain or link to a registrar

- Code: the texts in `rules.py` and `ruletext.py`.
- Tests: `test_rules.py::test_wording_never_invites_registering_a_domain`,
  `test_docs.py::test_the_source_links_only_to_known_sites`

## 3. Read-only requests

- Code: `SafeHttp.fetch` accepts only `GET` and `HEAD`, which the type checker enforces, and has no
  way to send a body. All HTTP requests go through it. DNS uses ordinary queries.
- Tests: `test_docs.py::test_only_safehttp_sends_http_requests`,
  `test_engine.py::test_placeholder_makes_no_request`

## 4. Scanned repositories are untrusted

- **Nothing is run from them.** `gitrun.py` is the only code that starts a program. It starts git by
  its full path, with a list of arguments and without hooks, pagers, external diff programs or
  network access.
  - Tests: `test_gitrun.py::test_a_git_program_in_the_current_folder_is_never_started`,
    `test_gitrun.py::test_repository_settings_cannot_run_a_program`,
    `test_gitrun.py::test_signatures_are_never_checked`,
    `test_gitrun.py::test_environment_cannot_redirect_git`,
    `test_history.py::test_repository_settings_cannot_run_a_program`
- **Symlinks cannot leave them.** `safe_target` in `discover.py`.
  - Tests: `test_discover.py::test_symlink_outside_is_refused_and_the_next_file_is_used`,
    `test_discover.py::test_symlinked_directory_outside_is_ignored`,
    `test_discover.py::test_symlink_into_git_directory_is_refused`,
    `test_config.py::test_symlink_out_of_the_repository`
- **At most 1 MiB is read,** and hostile text cannot slow the scan down much.
  - Tests: `test_discover.py::test_long_file_is_cut_at_a_line_end`,
    `test_github.py::test_long_policy_is_cut`,
    `test_extract.py::test_one_mebibyte_of_hostile_input_is_fast`,
    `test_engine.py::test_a_flood_of_contacts_is_limited`
- **A repository scanned by name cannot hide its findings.**
  - Tests: `test_cli.py::test_settings_of_a_github_repository_are_not_used`

## 5. No requests to internal systems

- Code: `safehttp.py`. The host is resolved, all its addresses must be public, and the connection
  goes to the address that was checked. This is repeated for every redirect.
- Tests: `test_safehttp.py::test_unsafe_addresses`,
  `test_safehttp.py::test_connects_to_the_checked_address_with_the_original_name`,
  `test_safehttp.py::test_refuses_a_mix_of_public_and_private_addresses`,
  `test_safehttp.py::test_refuses_a_redirect_to_a_private_address`,
  `test_safehttp.py::test_dns_is_checked_again_for_every_hop`,
  `test_safehttp.py::test_real_transport_checks_certificates_and_ignores_proxies`,
  `test_rdap.py::test_a_private_rdap_server_is_refused`,
  `test_urlcheck.py::test_private_address_is_never_contacted`

## 6. Untrusted text is escaped

- Code: `sanitize` in `report/__init__.py`, used by all three report formats and by error messages.
- Tests: `test_report.py::test_dangerous_characters_are_removed`,
  `test_cli.py::test_untrusted_text_cannot_control_the_terminal`,
  `test_outputs.py::test_control_characters_never_reach_a_report`,
  `test_cli.py::test_invalid_settings_stop_the_scan`

## 7. Tokens stay secret

- Code: `cli.py` reads the token, and `safehttp.py` adds it only to requests for
  `https://api.github.com`. git does not receive it, and only RDAP answers are cached.
- Tests: `test_safehttp.py::test_token_goes_nowhere_else`,
  `test_engine.py::test_the_token_reaches_only_github`,
  `test_github.py::test_errors_never_contain_the_token`,
  `test_cli.py::test_an_impossible_token_is_refused_without_showing_it`,
  `test_gitrun.py::test_git_does_not_receive_the_github_token`

## 8. Affected projects are never named

- Code: `survey.py` builds totals only from fixed labels and numbers. [ETHICS.md](ETHICS.md) covers
  what the code cannot enforce.
- Tests: `test_survey.py::test_aggregates_name_nobody`,
  `test_survey.py::test_results_are_private`,
  `test_survey.py::test_hidden_groups_cannot_be_calculated`,
  `test_survey.py::test_progress_does_not_name_projects`

## The GitHub Action

- Code: `action.yml` passes inputs as variables, pins other actions to full commits and installs
  packages before it receives the token.
- Tests: `test_action.py::test_expressions_never_reach_a_script`,
  `test_action.py::test_actions_are_pinned`
