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


@pytest.fixture()
def client(tmp_path):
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
        con.commit()
    finally:
        con.close()

    update_log = tmp_path / "update.log"
    update_log.write_text("<script>alert('log')</script>\nsecond line\n")

    app.config.update(
        TESTING=True,
        DATABASE=str(database),
        UPDATE_LOG=str(update_log),
        SPEC_BUTLER_PATH="http://butler.example",
    )
    with app.test_client() as test_client:
        yield test_client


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
    assert counts == {"documents": 4, "tests": 3, "links": 3}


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
