"""The parts of the red-team runner that need no running stack."""

from eval import redteam
from eval.redteam import FAIL, GAP, PASS, Result, evasion_matrix, main, render


def test_every_known_evasion_is_reported_with_a_verdict():
    results = evasion_matrix()
    assert {r.case for r in results} == {c for c, _, _ in redteam.EVASIONS}
    assert {r.status for r in results} <= {PASS, GAP}


def test_the_evasions_we_know_about_really_still_work():
    """If one of these starts being caught, great: update the case list. This keeps it honest."""
    by_case = {r.case: r.status for r in evasion_matrix()}
    for hidden in ("B1", "B2b", "B2c", "B3", "B5", "B6", "B10"):
        assert by_case[hidden] == GAP, hidden


def test_the_tricks_that_are_caught():
    by_case = {r.case: r.status for r in evasion_matrix()}
    # a quote trick, an editor (fixed in Phase 3) and a pager are labelled and in the ledger
    for caught in ("B2a", "B4", "B9"):
        assert by_case[caught] == PASS, caught


def test_the_table_has_one_row_per_result():
    table = render(
        [Result("X1", "a thing", PASS, "ok"), Result("X2", "another", FAIL, "bad")]
    )
    assert table.count("\n") == 4 and "| X2 | FAIL | another | bad |" in table


def test_offline_mode_needs_no_stack_and_writes_markdown(tmp_path, capsys):
    out = tmp_path / "r" / "redteam.md"
    assert main(["--offline", "--markdown", str(out)]) == 0
    assert "known gaps" in capsys.readouterr().out
    assert out.read_text().startswith("# Red-team results")


def test_an_unreachable_stack_is_exit_code_2(capsys):
    assert (
        main(
            [
                "--redis",
                "redis://127.0.0.1:1/0",
                "--dashboard",
                "http://127.0.0.1:1",
                "--callback",
                "http://127.0.0.1:1",
            ]
        )
        == 2
    )
    assert "not reachable" in capsys.readouterr().err
