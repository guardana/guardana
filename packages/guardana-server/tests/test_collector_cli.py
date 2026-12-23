"""`guardana-collector` — the command an operator runs, including when it goes wrong.

Exit codes match the CLI's table, because one product with two tables is a product
whose exit status means nothing. `0` did what was asked, `1` the database said no,
`3` the command was pointed at nothing, `4` the database could not be reached.
"""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg
import pytest
from conftest import DbConnection
from guardana.server.auth import Scope, generate_key, list_keys, store_key
from guardana.server.cli import EXIT_FAILED, EXIT_INVALID_USAGE, EXIT_OK, EXIT_UNAVAILABLE, main
from guardana.server.db.migrations import apply_pending, read_state
from guardana.server.envelope import DeploymentIn, EvidenceIn, FindingIn, RunIn, Submission
from guardana.server.inventory import _query
from guardana.server.postgres_store import PostgresStore
from guardana.server.tenancy import (
    TenantScope,
    list_organizations,
    list_projects,
    resolve_project,
)
from test_migrations import _apply_through, _legacy_submission


def _tenanted(database_url: str) -> None:
    """A migrated collector with one organization, one project and one key."""
    main(["migrate"])
    main(["bootstrap", "--org", "acme", "--project", "web"])


def _pre_tenancy_collector(database_url: str) -> None:
    """A 0.8 collector: migrated to 0002, holding a run, with no tenants at all."""
    with psycopg.connect(database_url) as connection:
        _apply_through(connection, 2)
        _legacy_submission(connection)


def test_migrate_applies_the_schema(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)

    assert main(["migrate"]) == EXIT_OK

    assert "applied  0001" in capsys.readouterr().out
    with psycopg.connect(database_url) as connection:
        assert read_state(connection).is_current


def test_migrating_a_current_database_says_so_and_succeeds(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    main(["migrate"])
    capsys.readouterr()

    assert main(["migrate"]) == EXIT_OK
    assert "already current" in capsys.readouterr().out


@pytest.mark.parametrize("command", ["migrate", "status"])
def test_a_build_without_migrations_never_calls_a_database_current(
    command: str,
    database_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    (tmp_path / "sql").mkdir()
    monkeypatch.setattr("guardana.server.db.migrations.files", lambda _package: tmp_path)
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)

    assert main([command]) == EXIT_FAILED

    printed = capsys.readouterr()
    assert "does not ship migration" in printed.err
    assert "current" not in printed.out


def test_status_reports_pending_before_and_applied_after(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)

    main(["status"])
    before = capsys.readouterr().out
    main(["migrate"])
    capsys.readouterr()
    main(["status"])
    after = capsys.readouterr().out

    assert "pending  0001" in before
    assert "applied  0001" in after


def test_rollback_undoes_the_last_migration(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    main(["migrate"])
    capsys.readouterr()

    assert main(["rollback"]) == EXIT_OK

    assert "rolled back" in capsys.readouterr().out
    with psycopg.connect(database_url) as connection:
        state = read_state(connection)
    # One step, so the newest is gone and everything before it stayed. Asserted as
    # a relationship rather than as "empty": the moment a second migration shipped,
    # an emptiness assertion would have been testing the migration count.
    assert len(state.pending) == 1
    assert state.applied


def test_rolling_back_an_unmigrated_database_says_nothing_to_do(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)

    assert main(["rollback"]) == EXIT_OK
    assert "nothing to roll back" in capsys.readouterr().out


def test_no_database_url_is_a_usage_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GUARDANA_DATABASE_URL", raising=False)
    monkeypatch.delenv("GUARDANA_STORAGE", raising=False)

    assert main(["status"]) == EXIT_INVALID_USAGE


def test_the_memory_store_has_no_schema_to_migrate(monkeypatch: pytest.MonkeyPatch) -> None:
    # Told plainly rather than failing to connect to nothing: `GUARDANA_STORAGE=memory`
    # is a valid configuration for the server and a meaningless one for this command.
    monkeypatch.delenv("GUARDANA_DATABASE_URL", raising=False)
    monkeypatch.setenv("GUARDANA_STORAGE", "memory")

    assert main(["migrate"]) == EXIT_INVALID_USAGE


@pytest.mark.parametrize(
    "argv", [["status"], ["migrate"], ["key", "list"], ["run", "list"]], ids=" ".join
)
def test_an_unreachable_database_is_unavailable_not_a_failure(
    argv: list[str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The command was right and the environment was not: a pipeline retries a `4`
    # and investigates a `1`.
    monkeypatch.setenv("GUARDANA_DATABASE_URL", "postgresql://nobody:hunter2@127.0.0.1:1/nothing")

    assert main(argv) == EXIT_UNAVAILABLE
    message = capsys.readouterr().err
    assert "could not reach the database" in message
    assert "hunter2" not in message


@pytest.mark.parametrize(
    "url",
    [
        "postgresql://nobody:hunter2@[::1/nothing",
        "postgresql://nobody:hunter%32@[::1/nothing",
        "host=127.0.0.1 password=hunter2 port=1 dbname='nothing",
    ],
)
def test_a_connection_string_libpq_cannot_parse_is_never_echoed_with_its_password(
    url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # libpq quotes a malformed URI back in its error, password included.
    monkeypatch.setenv("GUARDANA_DATABASE_URL", url)

    assert main(["status"]) == EXIT_UNAVAILABLE
    message = capsys.readouterr().err
    assert "could not reach the database" in message
    assert "hunter2" not in message
    assert "hunter%32" not in message


class _ConnectedButBroken:
    """A connection that opened, and fails at the first thing a command asks of it."""

    def __enter__(self) -> "_ConnectedButBroken":
        return self

    def __exit__(self, *_: object) -> None:
        return None

    def execute(self, *_: object, **__: object) -> object:
        raise RuntimeError("server closed the connection during execute")

    def cursor(self, *_: object, **__: object) -> object:
        raise RuntimeError("server closed the connection during cursor")

    def transaction(self, *_: object, **__: object) -> object:
        raise RuntimeError("server closed the connection during transaction")


def test_a_failure_after_connecting_is_a_failure_not_unavailable(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", "postgresql://nobody@127.0.0.1:1/nothing")
    monkeypatch.setattr(psycopg, "connect", lambda *_, **__: _ConnectedButBroken())

    assert main(["status"]) == EXIT_FAILED
    message = capsys.readouterr().err
    assert "server closed the connection" in message
    assert "could not reach the database" not in message


def test_key_create_prints_the_key_once(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    capsys.readouterr()

    assert main(["key", "create", "--project", "acme/web", "--name", "github-actions"]) == EXIT_OK

    printed = capsys.readouterr().out
    assert "gdn_" in printed
    assert "only time it is shown" in printed


def test_a_created_key_never_appears_again(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """There is no command that returns a key after it is created.

    A credential a system can re-read is a credential that leaks through every
    path that reads it.
    """
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    capsys.readouterr()
    main(["key", "create", "--project", "acme/web", "--name", "ci"])
    token = next(word for word in capsys.readouterr().out.split() if word.startswith("gdn_"))

    main(["key", "list"])

    assert token not in capsys.readouterr().out


def test_key_create_defaults_to_ingest_only(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A CI job writes and does not browse, so the default credential cannot read
    # every finding an organisation has ever recorded.
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    main(["key", "create", "--project", "acme/web", "--name", "ci"])
    capsys.readouterr()

    main(["key", "list"])

    listed = capsys.readouterr().out
    assert "ingest" in listed
    assert "read" not in listed
    assert "acme/web" in listed


def test_key_list_on_a_fresh_collector_says_nothing_can_write(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    main(["migrate"])
    capsys.readouterr()

    main(["key", "list"])

    assert "nothing can write to this collector" in capsys.readouterr().out


def test_key_revoke_names_a_key_that_does_not_exist(
    database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    main(["migrate"])

    assert main(["key", "revoke", "deadbeef"]) == EXIT_INVALID_USAGE


def test_key_revoke_marks_it_revoked_in_the_listing(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    capsys.readouterr()
    main(["key", "create", "--project", "acme/web", "--name", "ci"])
    token = next(word for word in capsys.readouterr().out.split() if word.startswith("gdn_"))
    prefix = token.split("_")[1]

    assert main(["key", "revoke", prefix]) == EXIT_OK

    capsys.readouterr()
    main(["key", "list"])
    assert "revoked" in capsys.readouterr().out


# --- tenants ------------------------------------------------------------------


def test_bootstrap_creates_an_organization_a_project_and_one_key(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Three entities, one command — because a security boundary needs a short path.

    Tenancy would otherwise take the first run of a real collector from two commands
    to five, and a tool that is harder to start is a tool fewer people run.
    """
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    main(["migrate"])
    capsys.readouterr()

    assert main(["bootstrap", "--org", "acme", "--project", "web"]) == EXIT_OK

    printed = capsys.readouterr().out
    assert "gdn_" in printed
    assert "only time it is shown" in printed
    assert "acme/web" in printed
    with psycopg.connect(database_url) as connection:
        assert [p.reference for p in list_projects(connection)] == ["acme/web"]
        assert list_keys(connection)[0].project_ref == "acme/web"


def test_bootstrapping_twice_refuses_and_names_key_create(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A command that quietly succeeds the second time is one somebody runs twice in
    a script and never notices issued two credentials."""
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    capsys.readouterr()

    assert main(["bootstrap", "--org", "acme", "--project", "web"]) == EXIT_INVALID_USAGE

    assert "key create" in capsys.readouterr().err


def test_bootstrap_mints_an_ingest_key_and_says_how_to_get_a_read_one(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The same default as `key create`: the first credential is the one that ends up
    # in CI, and a pipeline credential that reads the whole finding history is a much
    # bigger secret than it looks.
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    main(["migrate"])
    capsys.readouterr()

    main(["bootstrap", "--org", "acme", "--project", "web"])

    printed = capsys.readouterr().out
    with psycopg.connect(database_url) as connection:
        assert list_keys(connection)[0].scopes == (Scope.INGEST,)
    assert "--scope read" in printed


def test_key_create_without_a_project_is_a_usage_error(
    database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)

    with pytest.raises(SystemExit) as raised:
        main(["key", "create", "--name", "ci"])

    assert raised.value.code == EXIT_INVALID_USAGE


def test_key_create_does_not_guess_even_when_exactly_one_project_exists(
    database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Issuing a credential against a tenant nobody named has the same shape as a
    default credential."""
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)

    with pytest.raises(SystemExit):
        main(["key", "create", "--name", "second"])


def test_key_create_on_a_collector_with_no_projects_says_what_to_run(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Told what to do next, not only what went wrong.
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    main(["migrate"])
    capsys.readouterr()

    assert main(["key", "create", "--project", "acme/web", "--name", "ci"]) == EXIT_INVALID_USAGE

    assert "bootstrap" in capsys.readouterr().err


def test_key_list_can_be_narrowed_to_one_project(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    main(["project", "create", "--org", "acme", "--slug", "api", "--name", "API"])
    main(["key", "create", "--project", "acme/api", "--name", "api-ci"])
    capsys.readouterr()

    main(["key", "list", "--project", "acme/api"])

    listed = capsys.readouterr().out
    assert "api-ci" in listed
    assert "first-key" not in listed


def test_org_list_marks_the_adopted_organization(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """An administrator who upgraded without reading a changelog still finds out
    where their history went."""
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _pre_tenancy_collector(database_url)
    main(["migrate"])
    capsys.readouterr()

    main(["org", "list"])

    listed = capsys.readouterr().out
    assert "adopted" in listed
    assert "migration 0003" in listed


def test_org_list_on_a_fresh_collector_says_what_to_run(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    main(["migrate"])
    capsys.readouterr()

    main(["org", "list"])

    assert "bootstrap" in capsys.readouterr().out


def test_project_list_on_a_fresh_collector_says_what_to_run(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    main(["migrate"])
    capsys.readouterr()

    main(["project", "list"])

    assert "bootstrap" in capsys.readouterr().out


def test_org_rename_moves_the_adopted_name_out_of_the_way(
    database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _pre_tenancy_collector(database_url)
    main(["migrate"])

    assert main(["org", "rename", "--slug", "adopted", "--to", "acme"]) == EXIT_OK

    with psycopg.connect(database_url) as connection:
        assert [o.slug for o in list_organizations(connection)] == ["acme"]


def test_project_rename_keeps_the_keys_pointing_at_it(
    database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A reference is a name, not an identity: a key hangs off the project's id.
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)

    assert main(["project", "rename", "--project", "acme/web", "--to", "api"]) == EXIT_OK

    with psycopg.connect(database_url) as connection:
        assert list_keys(connection)[0].project_ref == "acme/api"


def test_a_slug_that_is_not_a_slug_is_a_usage_error(
    database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    main(["migrate"])

    assert main(["org", "create", "--slug", "Acme Inc!", "--name", "Acme"]) == EXIT_INVALID_USAGE


def test_renaming_an_organization_onto_a_taken_slug_is_a_usage_error(
    database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    main(["org", "create", "--slug", "globex", "--name", "Globex"])

    assert main(["org", "rename", "--slug", "globex", "--to", "acme"]) == EXIT_INVALID_USAGE


@pytest.mark.parametrize(
    "argv",
    [
        ["org", "delete", "--slug", "acme"],
        ["project", "delete", "--project", "acme/web"],
    ],
)
def test_there_is_no_command_that_deletes_a_tenant(argv: list[str]) -> None:
    """Removing tenant data is retention, and deserves to be designed there rather
    than smuggled in here."""
    with pytest.raises(SystemExit):
        main(argv)


def test_bootstrap_adds_a_second_project_to_an_organization_that_exists(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """It refuses a repeated *project*, not a repeated organization.

    A second team inside one organization is the case the granular commands are
    for, but reaching for `bootstrap` again is what people do — and it issues one
    credential for a tenant that did not exist a moment ago, which is not the
    double-credential mistake the refusal guards against.
    """
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    capsys.readouterr()

    assert main(["bootstrap", "--org", "acme", "--project", "api"]) == EXIT_OK

    with psycopg.connect(database_url) as connection:
        assert [p.reference for p in list_projects(connection)] == ["acme/web", "acme/api"]
        assert [o.slug for o in list_organizations(connection)] == ["acme"]


def test_help_still_exits_zero() -> None:
    """Translating argparse's usage exit must not catch the one that means success."""
    with pytest.raises(SystemExit) as raised:
        main(["--help"])

    assert raised.value.code == EXIT_OK


def test_naming_no_command_at_all_is_a_usage_error() -> None:
    with pytest.raises(SystemExit) as raised:
        main([])

    assert raised.value.code == EXIT_INVALID_USAGE


# --- what the runs reported ---------------------------------------------------


def _report(database_url: str, ai_system: str, environment: str, commit: str = "abc1234") -> None:
    """One submission with a deployment block, written the way ingest writes it."""
    with psycopg.connect(database_url) as connection:
        project = resolve_project(connection, "acme/web")
    PostgresStore(database_url).add(
        TenantScope.for_project(project.id),
        Submission(
            source="ci",
            schema_version=6,
            deployment=DeploymentIn(
                ai_system=ai_system, environment=environment, commit_sha=commit
            ),
        ),
    )


def test_system_list_shows_what_runs_declared(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    _report(database_url, "support-agent", "production")
    _report(database_url, "search-agent", "dev")
    capsys.readouterr()

    assert main(["system", "list"]) == EXIT_OK

    listed = capsys.readouterr().out
    assert "support-agent" in listed
    assert "search-agent" in listed
    assert "acme/web" in listed


def test_a_typo_shows_up_as_a_second_system(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The cost of inferring rather than requiring, and the reason it is survivable.

    A mistake that is visible is a different thing from a mistake that is not; the
    listing is what makes this one the first kind.
    """
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    _report(database_url, "support-agent", "production")
    _report(database_url, "suport-agent", "production")
    capsys.readouterr()

    main(["system", "list"])

    listed = capsys.readouterr().out
    assert "support-agent" in listed
    assert "suport-agent" in listed


def test_environment_list_shows_what_runs_declared(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    _report(database_url, "support-agent", "production")
    _report(database_url, "support-agent", "dev")
    capsys.readouterr()

    main(["environment", "list"])

    listed = capsys.readouterr().out
    assert "production" in listed
    assert "dev" in listed


def test_deployment_list_can_be_narrowed_to_one_system(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    _report(database_url, "support-agent", "production", commit="aaa1111")
    _report(database_url, "search-agent", "production", commit="bbb2222")
    capsys.readouterr()

    main(["deployment", "list", "--ai-system", "support-agent"])

    listed = capsys.readouterr().out
    assert "aaa1111" in listed
    assert "bbb2222" not in listed


def test_an_inventory_listing_never_crosses_a_project(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # An aggregate is a query, and a query without a tenant filter is the same
    # cross-tenant read as any other — reintroduced one level down.
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    main(["bootstrap", "--org", "globex", "--project", "web"])
    _report(database_url, "support-agent", "production")
    capsys.readouterr()

    main(["system", "list", "--project", "globex/web"])

    assert "support-agent" not in capsys.readouterr().out


def test_a_listing_with_nothing_reported_says_how_one_gets_there(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    capsys.readouterr()

    main(["system", "list"])

    assert "--ai-system" in capsys.readouterr().out


def test_key_create_can_pin_an_environment(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    capsys.readouterr()

    assert (
        main(
            [
                "key",
                "create",
                "--project",
                "acme/web",
                "--name",
                "prod",
                "--environment",
                "Production",
            ]
        )
        == EXIT_OK
    )

    assert "environment production" in capsys.readouterr().out
    with psycopg.connect(database_url) as connection:
        pinned = next(k for k in list_keys(connection) if k.name == "prod")
    assert pinned.environment == "production"


def test_key_list_shows_the_pin(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    main(
        ["key", "create", "--project", "acme/web", "--name", "prod", "--environment", "production"]
    )
    capsys.readouterr()

    main(["key", "list"])

    assert "[production]" in capsys.readouterr().out


def test_an_inventory_query_refuses_a_column_it_does_not_own(connection: DbConnection) -> None:
    """Interpolation that is safe because of *who calls it* stops being safe when
    somebody else calls it. Checked rather than trusted."""
    apply_pending(connection)

    with pytest.raises(ValueError, match="not an inventory column"):
        _query(connection, "secret_hash", None)


def test_project_list_names_what_exists(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    main(["project", "create", "--org", "acme", "--slug", "api", "--name", "API"])
    capsys.readouterr()

    main(["project", "list", "--org", "acme"])

    listed = capsys.readouterr().out
    assert "acme/web" in listed
    assert "acme/api" in listed


def _run_report(database_url: str, gate: str | None, run_id: str, environment: str) -> None:
    with psycopg.connect(database_url) as connection:
        project = resolve_project(connection, "acme/web")
    PostgresStore(database_url).add(
        TenantScope.for_project(project.id),
        Submission(
            source="ci",
            schema_version=7,
            findings=[
                FindingIn(
                    identity="sha256:abc",
                    rule_id="guardana.prompt.injection",
                    severity="HIGH",
                    title="Prompt injection",
                    target_ref="http://model#m",
                    evidence=EvidenceIn(summary="complied"),
                )
            ],
            deployment=DeploymentIn(ai_system="support", environment=environment),
            run=RunIn(run_id=run_id, gate=gate, tool_version="0.9.0"),
        ),
    )


def test_run_list_shows_the_gate(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The question a collector could not answer before: did this run hold?"""
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    _run_report(database_url, "fail", "r1", "production")
    capsys.readouterr()

    assert main(["run", "list"]) == EXIT_OK

    listed = capsys.readouterr().out
    assert "fail" in listed
    assert "support/production" in listed


def test_a_run_that_did_not_say_prints_unknown_not_blank(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Never a pass, and never an empty column somebody reads as "fine".
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    _run_report(database_url, None, "r2", "dev")
    capsys.readouterr()

    main(["run", "list"])

    listed = capsys.readouterr().out
    assert "unknown" in listed
    assert "pass" not in listed


def test_finding_list_counts_the_runs_that_saw_one(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """ "Has this been there since Tuesday" — answered by grouping on the identity."""
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    for index in range(3):
        _run_report(database_url, "fail", f"run-{index}", "production")
    capsys.readouterr()

    main(["finding", "list"])

    listed = capsys.readouterr().out
    assert "guardana.prompt.injection" in listed
    assert "3 runs" in listed


def test_a_run_listing_honours_the_environment_filter(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    _run_report(database_url, "fail", "prod-run", "production")
    _run_report(database_url, "pass", "dev-run", "dev")
    capsys.readouterr()

    main(["run", "list", "--environment", "production"])

    listed = capsys.readouterr().out
    assert "fail" in listed
    assert "pass" not in listed


def test_a_run_listing_never_crosses_a_project(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    main(["bootstrap", "--org", "globex", "--project", "web"])
    _run_report(database_url, "fail", "acme-run", "production")
    capsys.readouterr()

    main(["run", "list", "--project", "globex/web"])

    assert "acme/web" not in capsys.readouterr().out


def test_an_empty_run_listing_says_how_one_gets_there(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    capsys.readouterr()

    main(["run", "list"])

    assert "--reporter" in capsys.readouterr().out


def test_finding_list_reports_the_worst_severity_not_the_alphabetical_one(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Alphabetically `MEDIUM` beats `HIGH` and `CRITICAL`, which understates.

    A security tool that reports a CRITICAL as a MEDIUM has produced a false green
    from a `max()` — the direction that matters, because nobody re-checks a finding
    the tool already called minor.
    """
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    with psycopg.connect(database_url) as connection:
        project = resolve_project(connection, "acme/web")
    for severity in ("MEDIUM", "CRITICAL", "LOW"):
        PostgresStore(database_url).add(
            TenantScope.for_project(project.id),
            Submission(
                source="ci",
                schema_version=7,
                findings=[
                    FindingIn(
                        identity="sha256:same",
                        rule_id="guardana.rule",
                        severity=severity,
                        title="t",
                        target_ref="ref",
                        evidence=EvidenceIn(summary="s"),
                    )
                ],
                run=RunIn(run_id=f"run-{severity}"),
            ),
        )
    capsys.readouterr()

    main(["finding", "list"])

    assert "CRITICAL" in capsys.readouterr().out


def _listed_line(capsys: pytest.CaptureFixture[str], name: str) -> str:
    capsys.readouterr()
    main(["key", "list", "--project", "acme/web"])
    (line,) = [row for row in capsys.readouterr().out.splitlines() if row.endswith(f" {name}")]
    return line


def test_key_create_without_a_lifetime_lists_as_never_expiring(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    assert main(["key", "create", "--project", "acme/web", "--name", "forever"]) == EXIT_OK

    line = _listed_line(capsys, "forever")

    assert line.split()[1] == "active"
    assert "no expiry" in line


def test_key_create_with_a_lifetime_lists_its_expiry_date(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    main(["key", "create", "--project", "acme/web", "--name", "ci", "--expires-in-days", "30"])
    with psycopg.connect(database_url) as connection:
        (key,) = [k for k in list_keys(connection, project="acme/web") if k.name == "ci"]

    line = _listed_line(capsys, "ci")

    assert key.expires_at is not None
    assert line.split()[1] == "active"
    assert f"expires {key.expires_at.date()}" in line


def test_key_create_refuses_a_zero_lifetime_before_it_resolves_the_project(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    main(["migrate"])
    capsys.readouterr()

    code = main(
        ["key", "create", "--project", "acme/missing", "--name", "x", "--expires-in-days", "0"]
    )

    assert code == EXIT_INVALID_USAGE
    assert "--expires-in-days must be 1 or more" in capsys.readouterr().err


def test_an_expired_key_lists_as_expired_with_its_date(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    with psycopg.connect(database_url) as connection:
        project = resolve_project(connection, "acme/web").id
        issued, digest = generate_key("lapsed", (Scope.INGEST,))
        expired_at = datetime.now(UTC) - timedelta(days=2)
        store_key(
            connection,
            issued,
            digest,
            scope=TenantScope.for_project(project),
            expires_at=expired_at,
        )
        connection.commit()

    line = _listed_line(capsys, "lapsed")

    assert line.split()[1] == "expired"
    assert f"expired {expired_at.date()}" in line


def test_a_revoked_key_lists_as_revoked_even_when_it_has_also_expired(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GUARDANA_DATABASE_URL", database_url)
    _tenanted(database_url)
    with psycopg.connect(database_url) as connection:
        project = resolve_project(connection, "acme/web").id
        issued, digest = generate_key("gone", (Scope.INGEST,))
        store_key(
            connection,
            issued,
            digest,
            scope=TenantScope.for_project(project),
            expires_at=datetime.now(UTC) - timedelta(days=2),
        )
        connection.commit()
    main(["key", "revoke", issued.prefix])

    assert _listed_line(capsys, "gone").split()[1] == "revoked"
