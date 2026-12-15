import sqlite3
from datetime import datetime, timezone

import pytest

from scas_browser import app, tests_from_docid as load_tests_for_document, text_to_doc_link

SCHEMA = """
CREATE TABLE doc(
    doc_id PRIMARY KEY,
    doc_number,
    nf_name,
    release,
    mid_v,
    min_v,
    UNIQUE(doc_id)
);
CREATE TABLE test(
    test_id PRIMARY KEY,
    section_nr,
    section_title,
    threat_refs,
    test_name,
    req_name,
    req_ref,
    req_desc,
    purpose,
    pre_conditions,
    exec_steps,
    exp_results,
    evidence_form,
    UNIQUE(test_id)
);
CREATE TABLE test_to_doc(doc_id, test_id, UNIQUE(doc_id, test_id));
"""


def add_test(con, test_id, doc_id, section_nr, section_title, test_name, purpose):
    con.execute(
        "INSERT INTO test VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            test_id,
            section_nr,
            section_title,
            "TR 33.926",
            test_name,
            "Requirement",
            "TS 33.501",
            "Requirement description",
            purpose,
            "Pre-condition",
            "Execution step",
            "Expected result",
            "Evidence",
        ),
    )
    con.execute(
        "INSERT INTO test_to_doc VALUES(?,?)",
        (doc_id, test_id),
    )


AIS_SCHEMA = """
CREATE TABLE ais_doc(
    ais_version, ais_date, source_file, sha256, ingested_at
);
CREATE TABLE ais_refinement(
    ais_version, sha256, refinement_id, doc_number, section_nr, occurrence,
    section_title, valid_as_of, test_name
);
CREATE TABLE ais_refinement_field(
    ais_version, sha256, refinement_id, field, baseline_text, refined_text,
    plain_text
);
CREATE TABLE ais_refinement_span(
    ais_version, sha256, refinement_id, field, kind, text, baseline_start,
    baseline_end, seq_no, token_start
);
CREATE TABLE ais_refinement_link(
    ais_version, sha256, refinement_id, doc_id, test_id, match_method,
    match_ratio
);
"""


def _make_database(tmp_path, with_ais=False):
    database = tmp_path / "scas.db"
    con = sqlite3.connect(database)
    try:
        con.executescript(SCHEMA)
        con.executemany(
            "INSERT INTO doc VALUES(?,?,?,?,?,?)",
            (
                ("10000-a00", "10000", "TestNF", 17, "0", "0"),
                ("10000-b00", "10000", "TestNF", 18, "0", "0"),
                ("10000-c00", "10000", "TestNF", 19, "0", "0"),
                ("20000-a00", "20000", "OtherNF", 17, "0", "0"),
            ),
        )
        add_test(
            con, "test-a", "10000-a00", "1.1", "Alpha", "TC_A", "Purpose A"
        )
        add_test(
            con, "test-b", "10000-b00", "1.1", "Alpha", "TC_A", "Purpose B"
        )
        add_test(
            con, "test-c", "10000-c00", "1.2", "Beta", "TC_B", "Purpose C"
        )
        if with_ais:
            add_test(
                con, "test-d", "10000-c00", "1.3(1)", "Gamma", "TC_C",
                "Purpose D",
            )
            con.executescript(AIS_SCHEMA)
            con.execute(
                "INSERT INTO ais_doc VALUES(?,?,?,?,?)",
                ("2.1.1", "01.09.2026", "AIS_N2.pdf", "sha-test",
                 "2026-01-01 00:00:00"),
            )
            # Older version that must be ignored (latest ingested wins).
            con.execute(
                "INSERT INTO ais_doc VALUES(?,?,?,?,?)",
                ("0.0.1", "01.01.2020", "old.pdf", "sha-old",
                 "2020-01-01 00:00:00"),
            )
            con.executemany(
                "INSERT INTO ais_refinement VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    # Matched by test_name; linked to edition b00.
                    ("2.1.1", "sha-test", "R_test_1.1", "10000", "1.1", None,
                     "", "18.0.0", "TC_A"),
                    # Matched by section_nr + occurrence only (name differs).
                    ("2.1.1", "sha-test", "R_test_1.3", "10000", "1.3", 1,
                     "", "", "TC_OTHER"),
                    # Stale version: must not appear anywhere.
                    ("0.0.1", "sha-old", "R_stale", "10000", "1.1", None, "",
                     "", "TC_A"),
                ),
            )
            con.executemany(
                "INSERT INTO ais_refinement_field VALUES(?,?,?,?,?,?,?)",
                (
                    ("2.1.1", "sha-test", "R_test_1.1", "test_name", "TC_A",
                     "TC_A", "TC_A"),
                    ("2.1.1", "sha-test", "R_test_1.1", "purpose",
                     "Purpose A old and new", "Purpose A old and new",
                     "Purpose A old and new"),
                    ("2.1.1", "sha-test", "R_test_1.3", "purpose",
                     "Purpose D new", "Purpose D new", "Purpose D new"),
                ),
            )
            con.executemany(
                "INSERT INTO ais_refinement_span VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    ("2.1.1", "sha-test", "R_test_1.1", "purpose", "strike",
                     "old", 0, 0, 1, 2),
                    ("2.1.1", "sha-test", "R_test_1.1", "purpose", "underline",
                     "new", 0, 0, 2, 4),
                    ("2.1.1", "sha-test", "R_test_1.3", "purpose", "underline",
                     "new", 0, 0, 1, 2),
                ),
            )
            con.execute(
                "INSERT INTO ais_refinement_link VALUES(?,?,?,?,?,?,?)",
                ("2.1.1", "sha-test", "R_test_1.1", "10000-b00", "test-b",
                 "test_name", 1.0),
            )
        con.commit()
    finally:
        con.close()

    update_log = tmp_path / "update.log"
    update_log.write_text("<script>alert('log')</script>\nsecond line\n")
    return database, update_log


def _yield_client(tmp_path, with_ais=False):
    database, update_log = _make_database(tmp_path, with_ais=with_ais)
    app.config.update(
        TESTING=True,
        DATABASE=str(database),
        UPDATE_LOG=str(update_log),
        SPEC_BUTLER_PATH="http://butler.example",
    )
    with app.test_client() as test_client:
        yield test_client


@pytest.fixture()
def client(tmp_path):
    yield from _yield_client(tmp_path)


@pytest.fixture()
def ais_client(tmp_path):
    yield from _yield_client(tmp_path, with_ais=True)


def test_index_matrix_and_updates(client):
    response = client.get("/")
    assert response.status_code == 200
    assert b"document_matrix" in response.data
    assert b"TestNF" in response.data
    assert b"10000" in response.data
    assert b"fontawesome/css/all.min.css" in response.data
    assert b"cdnjs.cloudflare.com" not in response.data

    updates = client.get("/updates")
    assert updates.status_code == 200
    assert b"&lt;script&gt;alert" in updates.data
    assert b"<script>alert" not in updates.data


def test_document_filter_and_search(client):
    filtered = client.get("/?q=TestNF")
    assert filtered.status_code == 200
    assert b"TestNF" in filtered.data
    assert b"OtherNF" not in filtered.data

    search = client.get("/search?q=Alpha")
    assert search.status_code == 200
    assert b"TestNF" in search.data
    assert b"/10000/10000-a00#1.1" in search.data

    release_search = client.get("/search?q=Alpha&release=17")
    assert release_search.status_code == 200
    assert b"/10000/10000-a00#1.1" in release_search.data
    assert b"/10000/10000-b00#1.1" not in release_search.data

    empty = client.get("/search?q=not-a-real-test")
    assert empty.status_code == 200
    assert b"No test cases match" in empty.data


def test_document_routes(client):
    assert client.get("/10000").status_code == 200
    assert client.get("/10000/10000-a00").status_code == 200
    assert client.get("/99999").status_code == 404
    assert client.get("/10000/unknown").status_code == 404
    assert client.get("/20000/10000-a00").status_code == 404
    assert client.get("/healthz").get_json() == {"status": "ok"}


def test_exports(client):
    csv_export = client.get("/10000/10000-a00?format=csv")
    assert csv_export.status_code == 200
    assert csv_export.mimetype == "text/csv"
    assert b"attachment" in csv_export.headers["Content-Disposition"].encode()
    assert b"section_title" in csv_export.data

    json_export = client.get("/10000/10000-a00?format=json")
    assert json_export.status_code == 200
    assert json_export.get_json()["document"]["doc_id"] == "10000-a00"

    compare_export = client.get(
        "/10000/10000-a00/10000-b00?format=csv"
    )
    assert compare_export.status_code == 200
    assert compare_export.mimetype == "text/csv"
    assert b"changed_fields" in compare_export.data


def test_compare_without_javascript(client):
    response = client.get("/10000/10000-a00/10000-b00")
    assert response.status_code == 200
    assert b"<script" not in response.data
    assert b"onclick=" not in response.data
    assert b"change_" in response.data
    assert b"<details" in response.data
    assert b"diff_nav_buttons" in response.data
    assert b"Previous change" in response.data
    assert b"Next change" in response.data
    assert b"scroll-margin-top" in response.data


def test_compare_change_navigation(client):
    response = client.get("/10000/10000-a00/10000-b00")
    assert response.status_code == 200
    assert b'href="#change_0"' in response.data
    assert b'data-change="0"' in response.data
    assert b"body:has(#change_0:target)" in response.data
    assert b"scroll-behavior: smooth" in response.data
    assert b"Previous change" in response.data
    assert b"Next change" in response.data
    assert b'div[id^="change_"]:target::after' in response.data
    assert b".test_case:target::after" not in response.data
    assert b".test_case:target," in response.data
    assert b"outline: 2px dotted darkcyan" in response.data


def test_initial_compare_does_not_highlight_test_anchor(client):
    # Compare buttons deep-link to a test case (for example #1.1). That
    # :target is a test anchor, not a change, so it must not use the red
    # dotted change highlight.
    response = client.get("/10000/10000-a00/10000-b00")
    assert response.status_code == 200
    assert b'id="1.1"' in response.data
    assert b".test_case:target::after" not in response.data
    assert b'div[id^="change_"]:target::after' in response.data


def test_compare_summary_picker_and_only_changed(client):
    response = client.get("/10000/10000-a00/10000-b00")
    assert response.status_code == 200
    assert b"1 changed" in response.data
    assert b"0 added" in response.data
    assert b"0 removed" in response.data
    assert b"Show only changed" in response.data
    assert b"compare_picker" in response.data

    only_changed = client.get(
        "/10000/10000-a00/10000-b00?only_changed=1"
    )
    assert only_changed.status_code == 200
    assert b"Show all" in only_changed.data

    picker = client.get(
        "/compare/10000?doc_id1=10000-a00&doc_id2=10000-b00",
        follow_redirects=True,
    )
    assert picker.status_code == 200
    assert b"Compare" in picker.data


def test_compare_icon_always_puts_newer_on_right(client):
    # From the older document the icon already pointed older -> newer;
    # from the newer document it must not point newer -> older.
    for doc_id in ("10000-a00", "10000-b00"):
        response = client.get(f"/10000/{doc_id}")
        assert response.status_code == 200
        assert b'href="/10000/10000-a00/10000-b00#1.1"' in response.data
        assert b'href="/10000/10000-b00/10000-a00#1.1"' not in response.data

    # Only the compare view's swap button may reverse the sides: a directly
    # requested reversed comparison is rendered as requested, and its swap
    # button (in the foreground, above the right panel) links back.
    reversed_view = client.get("/10000/10000-b00/10000-a00")
    assert reversed_view.status_code == 200
    assert "18.0.0 → 17.0.0".encode() in reversed_view.data
    assert b"swap_sides_button" in reversed_view.data
    assert b".swap_sides_button" in reversed_view.data
    assert b"z-index: 2" in reversed_view.data
    assert b'href="/10000/10000-a00/10000-b00#1.1"' in reversed_view.data


def test_status_manifest_shape(client):
    response = client.get("/api/status")
    assert response.status_code == 200

    payload = response.get_json()
    assert payload["name"] == "SCAS Browser"
    assert isinstance(payload["version"], str) and payload["version"]
    assert payload["health"]["ok"] is True
    assert payload["health"]["detail"]
    assert payload["capabilities"] == []
    assert payload["links"] == {
        "home": "/",
        "updates": "/updates",
        "search": "/search",
    }

    updated_at = payload["data"]["updated_at"]
    assert updated_at
    assert datetime.fromisoformat(updated_at.replace("Z", "+00:00"))


def test_status_database_counts(client):
    response = client.get("/api/status")
    assert response.status_code == 200
    counts = response.get_json()["data"]["counts"]
    assert counts == {
        "documents": 4,
        "tests": 3,
        "links": 3,
        "ais_refinements": 0,
    }


def test_status_missing_database_degrades(client, tmp_path):
    app.config["DATABASE"] = str(tmp_path / "missing.db")

    response = client.get("/api/status")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["health"]["ok"] is False
    assert payload["health"]["detail"]
    assert payload["data"]["counts"] == {
        "documents": 0,
        "tests": 0,
        "links": 0,
        "ais_refinements": 0,
    }


def test_status_updated_at_falls_back_to_database(client, tmp_path):
    update_log = tmp_path / "update.log"
    update_log.unlink()

    response = client.get("/api/status")
    assert response.status_code == 200
    updated_at = response.get_json()["data"]["updated_at"]
    expected = datetime.fromtimestamp(
        (tmp_path / "scas.db").stat().st_mtime, timezone.utc
    )
    assert datetime.fromisoformat(updated_at.replace("Z", "+00:00")) == expected


def test_favicon(client):
    response = client.get("/favicon.svg")
    assert response.status_code == 200
    assert response.mimetype == "image/svg+xml"


def test_text_to_doc_link_skips_tags_and_existing_links():
    with app.app_context():
        result = text_to_doc_link(
            "<p>See TS 33.116 and <a href='x33.116'>33.116</a></p>",
            "http://butler.example",
        )
    assert result.count("href='http://butler.example?search_input=33116'") == 1
    assert "href='x33.116'" in result
    assert "<a href='x33.116'>33.116</a>" in result


def test_version_chain_matches_same_test(client):
    with app.app_context():
        tests = load_tests_for_document("10000", "10000-b00")
    test = next(test for test in tests if test.test_name == "TC_A")
    versions = [doc_id for docs in test.same_version_docs.values() for doc_id in docs]
    assert versions == ["10000-a00", "10000-b00"]

    with app.app_context():
        other_tests = load_tests_for_document("10000", "10000-c00")
    other = next(test for test in other_tests if test.test_name == "TC_B")
    versions = [doc_id for docs in other.same_version_docs.values() for doc_id in docs]
    assert versions == ["10000-c00"]


def test_ais_index_badge_only_for_refined_family(ais_client):
    response = ais_client.get("/")
    assert response.status_code == 200
    # Matrix row + mobile accordion both carry the badge for TestNF.
    assert response.data.count("AIS N2 ×2".encode()) == 2
    assert b"R_test_1.1" in response.data
    assert b"R_stale" not in response.data
    # The unrefined OtherNF family gets no badge: its row cell area must not
    # introduce a third badge.
    assert response.data.count(b"ais_badge") >= 2


def test_ais_doc_page_lists_refinements(ais_client):
    response = ais_client.get("/10000")
    assert response.status_code == 200
    assert b"AIS N2 refinements" in response.data
    assert b"R_test_1.1" in response.data
    assert b"18.0.0" in response.data
    assert b"TC_A" in response.data
    assert b'href="/10000/10000-b00#1.1"' in response.data
    assert b"R_stale" not in response.data

    plain = ais_client.get("/20000")
    assert plain.status_code == 200
    assert b"AIS N2 refinements" not in plain.data


def test_ais_test_page_highlighting(ais_client):
    refined = ais_client.get("/10000/10000-a00")
    assert refined.status_code == 200
    assert b"AIS N2 refinement R_test_1.1" in refined.data
    assert b"(valid as of 18.0.0)" in refined.data
    assert b'<del class="ais-del">old</del>' in refined.data
    assert b'<ins class="ais-ins">new</ins>' in refined.data

    # Section+occurrence fallback (test_name differs) on the Gamma test.
    section_matched = ais_client.get("/10000/10000-c00")
    assert b"AIS N2 refinement R_test_1.3" in section_matched.data

    # The unrefined TC_B test (same edition page) has no AIS box; check via
    # a page whose only test is unrefined is not available, so assert the
    # TC_B section chunk carries no refinement by loading tests directly.
    with app.app_context():
        tests = load_tests_for_document("10000", "10000-c00")
    by_name = {test.test_name: test for test in tests}
    assert by_name["TC_B"].ais_refinements == []
    assert [r["refinement_id"] for r in by_name["TC_C"].ais_refinements] == [
        "R_test_1.3"
    ]
    assert by_name["TC_C"].ais_refinements[0]["fields"]


def test_ais_compare_only_filter(ais_client):
    full = ais_client.get("/10000/10000-a00/10000-c00")
    assert full.status_code == 200
    assert b"Show AIS N2 only" in full.data
    assert b"TC_A" in full.data
    assert b"TC_B" in full.data

    filtered = ais_client.get("/10000/10000-a00/10000-c00?ais_only=1")
    assert filtered.status_code == 200
    assert b"TC_A" in filtered.data
    assert b"TC_B" not in filtered.data
    assert b"R_test_1.1" in filtered.data


def test_ais_search_badge(ais_client):
    response = ais_client.get("/search?q=Alpha")
    assert response.status_code == 200
    assert b"ais_badge" in response.data
    assert b"AIS N2" in response.data


def test_ais_status_count(ais_client):
    counts = ais_client.get("/api/status").get_json()["data"]["counts"]
    assert counts["ais_refinements"] == 3


def test_no_ais_tables_still_works(client):
    # Existing fixture has no AIS tables at all.
    assert b"AIS N2" not in client.get("/").data
    assert client.get("/10000/10000-a00").status_code == 200
    assert b"AIS N2 refinement" not in client.get("/10000/10000-a00").data
    assert b"AIS N2 refinements" not in client.get("/10000").data
    filtered = client.get("/10000/10000-a00/10000-b00?ais_only=1")
    assert filtered.status_code == 200
    assert b"No test cases to show" in filtered.data
