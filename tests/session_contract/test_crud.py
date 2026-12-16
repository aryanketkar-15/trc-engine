"""The database functions for Team 2's three tables, on a temporary database (rolled back after each test)."""

from __future__ import annotations

from typing import Any

import pytest

pytest.importorskip("pydantic")


def functions() -> Any:
    from agents.team2_contract import crud

    return crud


CASES = [
    ("threat", {"total_threats": 3}, "total_threats"),
    ("risk", {"total_risks": 5, "high_risks": 2}, "total_risks"),
    ("compliance", {}, None),
]


@pytest.mark.parametrize(("kind", "counts", "total"), CASES)
class TestEachTable:
    def create(self, db: Any, session: str, kind: str, counts: dict[str, int], uc: str = "UC-01") -> Any:
        return getattr(functions(), f"create_{kind}_artefact")(
            db, session_id=session, usecase_id=uc, content_json={"n": 1}, confidence=0.5, **counts
        )

    def test_create_starts_pending_at_version_1_with_the_counts(
        self, db: Any, team1_session: str, kind: str, counts: dict[str, int], total: str | None
    ) -> None:
        row = self.create(db, team1_session, kind, counts)
        assert row.approval_status == "pending" and row.version == 1 and row.needs_review is True
        assert row.content_json == {"n": 1} and row.confidence == 0.5 and row.parent_version_id is None
        for column, value in counts.items():
            assert getattr(row, column) == value
        assert getattr(functions(), f"get_{kind}_artefact")(db, str(row.id)).id == row.id

    def test_the_latest_approved_ignores_pending_rows_and_current_does_not(
        self, db: Any, team1_session: str, kind: str, counts: dict[str, int], total: str | None
    ) -> None:
        f = functions()
        first = self.create(db, team1_session, kind, counts)
        getattr(f, f"approve_{kind}_artefact")(db, str(first.id), approved_by="Chetan")
        second = getattr(f, f"version_{kind}_artefact")(db, str(first.id), {"n": 2}, confidence=0.6)
        latest = getattr(f, f"get_latest_{kind}_for_session")(db, team1_session)
        current = getattr(f, f"get_current_{kind}_artefact")(db, team1_session)
        assert latest.id == first.id and latest.approved_by == "Chetan"
        assert current.id == second.id and current.version == 2

    def test_a_new_version_keeps_the_parent_and_stores_the_diff(
        self, db: Any, team1_session: str, kind: str, counts: dict[str, int], total: str | None
    ) -> None:
        f = functions()
        first = self.create(db, team1_session, kind, counts)
        second = getattr(f, f"version_{kind}_artefact")(
            db, old_artefact_id=str(first.id), new_content_json={"n": 2, "extra": True}, confidence=0.7,
            usecase_id="UC-01",
        )
        assert second.version == 2 and str(second.parent_version_id) == str(first.id)
        assert second.approval_status == "pending" and second.diff_from_parent
        assert first.content_json == {"n": 1}  # the old row is never touched

    def test_a_version_cannot_move_to_another_use_case(
        self, db: Any, team1_session: str, kind: str, counts: dict[str, int], total: str | None
    ) -> None:
        first = self.create(db, team1_session, kind, counts)
        with pytest.raises(ValueError, match="stays in its parent's lineage"):
            getattr(functions(), f"version_{kind}_artefact")(
                db, str(first.id), {"n": 2}, usecase_id="UC-02"
            )

    def test_reject_records_who_when_and_why(
        self, db: Any, team1_session: str, kind: str, counts: dict[str, int], total: str | None
    ) -> None:
        row = self.create(db, team1_session, kind, counts)
        done = getattr(functions(), f"reject_{kind}_artefact")(
            db, str(row.id), rejected_by="Aryan", reason="wrong asset"
        )
        assert done.approval_status == "rejected" and done.rejected_by == "Aryan"
        assert done.rejection_reason == "wrong asset" and done.needs_review is True

    def test_use_cases_keep_their_own_lineage_in_one_session(
        self, db: Any, team1_session: str, kind: str, counts: dict[str, int], total: str | None
    ) -> None:
        f = functions()
        one = self.create(db, team1_session, kind, counts, "UC-01")
        two = self.create(db, team1_session, kind, counts, "UC-02")
        for row in (one, two):
            getattr(f, f"approve_{kind}_artefact")(db, str(row.id), approved_by="Chetan")
        getattr(f, f"version_{kind}_artefact")(db, str(one.id), {"n": 9})
        get = getattr(f, f"get_latest_{kind}_for_session")
        assert get(db, team1_session, usecase_id="UC-02").id == two.id
        assert get(db, team1_session, usecase_id="UC-01").id == one.id

    def test_a_missing_row_gives_none_and_never_creates_one(
        self, db: Any, team1_session: str, kind: str, counts: dict[str, int], total: str | None
    ) -> None:
        f = functions()
        missing = "00000000-0000-0000-0000-000000000000"
        assert getattr(f, f"approve_{kind}_artefact")(db, missing, approved_by="x") is None
        assert getattr(f, f"reject_{kind}_artefact")(db, missing, rejected_by="x") is None
        assert getattr(f, f"version_{kind}_artefact")(db, missing, {}) is None
        assert getattr(f, f"get_latest_{kind}_for_session")(db, team1_session) is None


def test_the_parameter_names_match_team_1s_asset_functions() -> None:
    import inspect

    from tests.session_contract.conftest import TEAM1

    if not (TEAM1 / "app").is_dir():
        pytest.skip("Team 1's package is not available")
    mine = functions()
    t1 = mine._team1()
    for ours, theirs in (
        ("create_threat_artefact", "create_asset_artefact"),
        ("get_threat_artefact", "get_asset_artefact"),
        ("get_current_threat_artefact", "get_current_asset_artefact"),
        ("get_latest_threat_for_session", "get_latest_asset_for_session"),
        ("approve_threat_artefact", "approve_asset_artefact"),
        ("reject_risk_artefact", "reject_asset_artefact"),
        ("version_compliance_artefact", "version_asset_artefact"),
    ):
        a = list(inspect.signature(getattr(mine, ours)).parameters)
        b = list(inspect.signature(getattr(t1.crud, theirs)).parameters)
        extra = {"total_threats", "total_risks", "high_risks"}
        assert [p for p in a if p not in extra] == [p for p in b if p != "total_assets"], ours
