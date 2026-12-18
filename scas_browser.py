import configparser
import csv
import difflib
import html
import io
import json
import logging
import os
import pathlib
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import NamedTuple

import markdown
from flask import (
    Flask,
    Response,
    abort,
    current_app,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    url_for,
)

SCRIPT_PATH = pathlib.Path(__file__).resolve().parent
CONFIG_PATH = SCRIPT_PATH / "scas_browser.ini"

logging.basicConfig(
    filename="/tmp/scas_browser.log",
    level=logging.INFO,
    format="%(asctime)s %(message)s",
)

CONFIG = configparser.ConfigParser()
CONFIG.read(CONFIG_PATH)


def _configured_path(key, default):
    """Return a config path, resolving relative values against this directory."""
    value = CONFIG.get("default", key, fallback="").strip()
    if not value:
        return default
    path = pathlib.Path(value).expanduser()
    return path if path.is_absolute() else (SCRIPT_PATH / path).resolve()


DATABASE_PATH = pathlib.Path(
    os.environ.get("SCAS_DB") or _configured_path("Database_Path", SCRIPT_PATH / "scas.db")
)
UPDATE_LOG_PATH = pathlib.Path(
    os.environ.get("SCAS_UPDATE_LOG")
    or _configured_path("Update_Log_Path", SCRIPT_PATH / "update.log")
)


@dataclass
class SCAS_Document:
    doc_id: str
    doc_number: str
    nf_name: str
    release: int
    version: str
    test_count: int = 0


@dataclass
class SCAS_Test:
    test_id: str
    section_nr: str
    section_title: str
    threat_refs: str
    test_name: str
    req_name: str
    req_ref: str
    req_desc: str
    purpose: str
    pre_conditions: str
    exec_steps: str
    exp_results: str
    evidence_for: str
    # section_nr is kept as the stable HTML id / sort key. The display value is
    # kept separately because a diff may turn it into HTML.
    section_nr_display: str = ""
    same_version_docs: dict[int, list[str]] = field(default_factory=dict)
    ais_refinements: list = field(default_factory=list)

    @staticmethod
    def empty(section_nr="", section_title=""):
        return SCAS_Test(
            "", section_nr, section_title, "", "", "", "", "", "", "", "",
            "", "",
        )

    def same_test(self, other_test):
        return _match_rank(self, other_test) is not None


class FamilyTest(NamedTuple):
    doc_id: str
    test_id: str
    section_nr: str
    section_title: str
    test_name: str


HTML_TAG_RE = re.compile(r"(<[^>]+>)")
SCAS_REF_RE = re.compile(r"(?<!\d)(?P<major>\d{2})\.(?P<minor>\d{3})(?!\d)")
ANCHOR_OPEN_RE = re.compile(r"<a\b", re.IGNORECASE)
ANCHOR_CLOSE_RE = re.compile(r"</a\s*>", re.IGNORECASE)

MARKDOWN_FIELDS = (
    "threat_refs",
    "req_name",
    "req_ref",
    "req_desc",
    "purpose",
    "pre_conditions",
    "exec_steps",
    "exp_results",
    "evidence_for",
)

TEST_COLUMNS = (
    "test_id",
    "section_nr",
    "section_title",
    "threat_refs",
    "test_name",
    "req_name",
    "req_ref",
    "req_desc",
    "purpose",
    "pre_conditions",
    "exec_steps",
    "exp_results",
    "evidence_form",
)

DIFF_FIELDS = (
    "section_nr",
    "section_title",
    "threat_refs",
    "test_name",
    "req_name",
    "req_ref",
    "req_desc",
    "purpose",
    "pre_conditions",
    "exec_steps",
    "exp_results",
    "evidence_for",
)

FIELD_LABELS = {
    "section_nr": "Section number",
    "section_title": "Section title",
    "threat_refs": "Threat reference",
    "test_name": "Test name",
    "req_name": "Requirement name",
    "req_ref": "Requirement reference",
    "req_desc": "Requirement description",
    "purpose": "Test purpose",
    "pre_conditions": "Pre-conditions",
    "exec_steps": "Execution steps",
    "exp_results": "Expected results",
    "evidence_for": "Evidence format",
}


def create_app():
    return Flask(__name__)


app = create_app()
app.config.update(
    DATABASE=str(DATABASE_PATH),
    SPEC_BUTLER_PATH=CONFIG.get("default", "Spec_Butler_Path", fallback=""),
    UPDATE_LOG=str(UPDATE_LOG_PATH),
)


def get_db():
    db = getattr(g, "_database", None)
    if db is None:
        db = g._database = sqlite3.connect(current_app.config["DATABASE"])
    return db


def _normalised(value):
    """Normalise text for matching across document revisions."""
    return re.sub(r"\s+", "", value or "").casefold()


def _match_rank(test_a, test_b):
    """Return a match score, or None when the two tests are not the same test.

    Test names are the strongest identity. Section titles are often shared by
    several consecutive tests (for example "Minimized kernel network
    functions"), so a title alone is only used when at least one side has no
    test name. Section numbers are a last resort.
    """
    name_a = _normalised(test_a.test_name)
    name_b = _normalised(test_b.test_name)

    if name_a and name_b:
        return 4 if name_a == name_b else None

    section_equal = bool(
        test_a.section_nr and test_a.section_nr == test_b.section_nr
    )
    title_a = _normalised(test_a.section_title)
    title_b = _normalised(test_b.section_title)

    if title_a and title_a == title_b:
        return 3 if section_equal else 2
    if section_equal:
        return 1
    return None


def _document_from_row(row):
    return SCAS_Document(
        row[0],
        row[1],
        row[2],
        row[3],
        f"{row[3]}.{row[4]}.{row[5]}",
        row[6] if len(row) > 6 else 0,
    )


def _get_document(con, doc_id, doc_num=None):
    row = con.execute(
        "SELECT doc_id, doc_number, nf_name, release, mid_v, min_v "
        "FROM doc WHERE doc_id=?",
        (doc_id,),
    ).fetchone()
    if row is None:
        return None
    if doc_num is not None and row[1] != doc_num:
        return None
    return _document_from_row(row)


def _load_documents(con, doc_number=None):
    where = ""
    params = ()
    if doc_number is not None:
        where = "WHERE d.doc_number = ?"
        params = (doc_number,)

    rows = con.execute(
        f"""
        SELECT d.doc_id, d.doc_number, d.nf_name, d.release, d.mid_v,
               d.min_v, COUNT(td.test_id)
        FROM doc d
        LEFT JOIN test_to_doc td ON td.doc_id = d.doc_id
        {where}
        GROUP BY d.doc_id
        ORDER BY d.doc_id
        """,
        params,
    ).fetchall()
    return [_document_from_row(row) for row in rows]


def _release_column(release):
    """Map releases to a matrix/edition column.

    3GPP's current version-controlled releases (17+) get their own column;
    anything else (including release 0 and old 1/4/5 values) goes to Other.
    """
    return release if release >= 17 else 0


def _release_label(release):
    return "Other" if release == 0 else f"Rel {release}"


SPEC_NUMBER_RE = re.compile(r"^33(\d{3})(.*)$")


def _spec_number_display(doc_number):
    match = SPEC_NUMBER_RE.match(doc_number or "")
    if match:
        return f"33.{match.group(1)}{match.group(2)}"
    return doc_number


@app.template_filter("spec_number")
def spec_number_filter(doc_number):
    return _spec_number_display(doc_number)


def _family_index(docs):
    families = {}
    for document in docs:
        family = families.setdefault(
            document.doc_number,
            {
                "doc_number": document.doc_number,
                "nf_name": document.nf_name,
                "documents": [],
                "release_cells": {},
                "ais_refinements": [],
            },
        )
        family["documents"].append(document)

    for family in families.values():
        family["documents"].sort(key=lambda document: document.doc_id)
        releases = {}
        for document in family["documents"]:
            releases.setdefault(_release_column(document.release), []).append(
                document
            )
        for release, release_docs in releases.items():
            release_docs.sort(key=lambda document: document.doc_id)
            family["release_cells"][release] = {
                "latest": release_docs[-1],
                "count": len(release_docs),
            }

    return families


AIS_FIELD_ORDER = (
    "test_name",
    "threat_refs",
    "req_name",
    "req_ref",
    "req_desc",
    "purpose",
    "pre_conditions",
    "exec_steps",
    "exp_results",
    "evidence_form",
    "evidence_for",
    "preamble",
)

AIS_FIELD_LABELS = {
    "test_name": "Test name",
    "threat_refs": "Threat reference",
    "req_name": "Requirement name",
    "req_ref": "Requirement reference",
    "req_desc": "Requirement description",
    "purpose": "Test purpose",
    "pre_conditions": "Pre-conditions",
    "exec_steps": "Execution steps",
    "exp_results": "Expected results",
    "evidence_form": "Evidence format",
    "evidence_for": "Evidence format",
    "preamble": "Preamble",
}


def _ais_doc_key(doc_number):
    """Normalise a doc number for AIS matching.

    The browser stores doc numbers without a dot (``33117``). The AIS
    extractor may store either that DB form or the dotted form
    (``33.117``; the prepared live DB uses the latter), so strip dots
    from both sides instead of comparing raw strings.
    """
    return (doc_number or "").replace(".", "").strip()


def _ais_table_exists(con, name):
    try:
        return (
            con.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                (name,),
            ).fetchone()
            is not None
        )
    except sqlite3.Error:
        return False


def _ais_latest_version(con):
    """Return (ais_version, sha256) of the latest ingested AIS, or (None, None)."""
    if not _ais_table_exists(con, "ais_doc"):
        # Fall back to whatever version the refinement table carries.
        if _ais_table_exists(con, "ais_refinement"):
            try:
                row = con.execute(
                    "SELECT ais_version, sha256 FROM ais_refinement "
                    "ORDER BY ais_version DESC LIMIT 1"
                ).fetchone()
            except sqlite3.Error:
                return None, None
            return (row[0], row[1]) if row else (None, None)
        return None, None
    try:
        columns = {
            row[1] for row in con.execute("PRAGMA table_info(ais_doc)").fetchall()
        }
        if "ingested_at" in columns:
            row = con.execute(
                "SELECT ais_version, sha256 FROM ais_doc "
                "ORDER BY ingested_at DESC, ais_version DESC LIMIT 1"
            ).fetchone()
        else:
            row = con.execute(
                "SELECT ais_version, sha256 FROM ais_doc "
                "ORDER BY ais_version DESC LIMIT 1"
            ).fetchone()
    except sqlite3.Error:
        return None, None
    return (row[0], row[1]) if row else (None, None)


def _ais_rows(con, table, columns, order_by=""):
    """Rows from an AIS table for the latest version; [] if table absent."""
    if not _ais_table_exists(con, table):
        return []
    version, sha256 = _ais_latest_version(con)
    sql = f"SELECT {columns} FROM {table}"
    params = []
    if version is not None:
        sql += " WHERE ais_version = ?"
        params.append(version)
        if sha256 is not None:
            # Only filter on sha256 when the table has the column (it does
            # per contract); guard keeps partial schemas from erroring.
            cols = {
                row[1]
                for row in con.execute(f"PRAGMA table_info({table})").fetchall()
            }
            if "sha256" in cols:
                sql += " AND sha256 = ?"
                params.append(sha256)
    if order_by:
        sql += f" ORDER BY {order_by}"
    try:
        return con.execute(sql, params).fetchall()
    except sqlite3.Error:
        return []


def _ais_by_doc_number(con):
    """Map normalised doc_number -> refinement dicts (latest AIS version)."""
    result = {}
    for row in _ais_rows(
        con,
        "ais_refinement",
        "refinement_id, doc_number, section_nr, occurrence, "
        "section_title, valid_as_of, test_name",
        order_by="refinement_id",
    ):
        refinement = {
            "refinement_id": row[0] or "",
            "doc_number": row[1] or "",
            "section_nr": row[2] or "",
            "occurrence": row[3],
            "section_title": row[4] or "",
            "valid_as_of": row[5] or "",
            "test_name": row[6] or "",
        }
        result.setdefault(_ais_doc_key(refinement["doc_number"]), []).append(
            refinement
        )
    return result


def _ais_refinements_for_doc(con, doc_number):
    return _ais_by_doc_number(con).get(_ais_doc_key(doc_number), [])


def _ais_links(con):
    """Map refinement_id -> linked doc_id (latest AIS version)."""
    return {
        row[0]: row[1]
        for row in _ais_rows(
            con, "ais_refinement_link", "refinement_id, doc_id"
        )
        if row[0]
    }


def _ais_refinements_with_links(con, doc_number):
    links = _ais_links(con)
    refinements = []
    for refinement in _ais_refinements_for_doc(con, doc_number):
        item = dict(refinement)
        item["link_doc_id"] = links.get(refinement["refinement_id"], "") or ""
        refinements.append(item)
    return refinements


def _parse_section_nr(section_nr):
    """Split '4.3.3.1.2(3)' into ('4.3.3.1.2', 3); plain values -> (value, None)."""
    match = re.match(r"^(.*)\((\d+)\)\s*$", section_nr or "")
    if match:
        return match.group(1).strip(), int(match.group(2))
    return (section_nr or "").strip(), None


def _ais_section_matches(refinement, section_nr):
    ref_base, ref_occ = _parse_section_nr(refinement.get("section_nr", ""))
    if refinement.get("occurrence") is not None:
        try:
            ref_occ = int(refinement["occurrence"])
        except (TypeError, ValueError):
            pass
    test_base, test_occ = _parse_section_nr(section_nr)
    if not ref_base or ref_base != test_base:
        return False
    if ref_occ is None and test_occ is None:
        return True
    if ref_occ is not None and test_occ is not None:
        return ref_occ == test_occ
    # One side carries no occurrence: it denotes the first occurrence.
    present = ref_occ if ref_occ is not None else test_occ
    return present == 1


def _ais_field_html(plain_text, spans):
    """Escape plain_text, wrapping span token subsequences in <del>/<ins>."""
    tokens = (plain_text or "").split()
    if not tokens:
        return ""
    kinds = [None] * len(tokens)
    for span in spans or []:
        needle = (span.get("text") or "").split()
        if not needle or len(needle) > len(tokens):
            continue
        candidates = []
        token_start = span.get("token_start")
        if isinstance(token_start, int) and 0 <= token_start <= len(tokens) - len(needle):
            candidates.append(token_start)
        candidates.extend(range(len(tokens) - len(needle) + 1))
        for start in candidates:
            end = start + len(needle)
            if tokens[start:end] == needle and all(
                kind is None for kind in kinds[start:end]
            ):
                kind = "ais-del" if span.get("kind") == "strike" else "ais-ins"
                for index in range(start, end):
                    kinds[index] = kind
                break

    parts = []
    index = 0
    while index < len(tokens):
        kind = kinds[index]
        end = index + 1
        while end < len(tokens) and kinds[end] == kind:
            end += 1
        text = html.escape(" ".join(tokens[index:end]))
        if kind == "ais-del":
            parts.append(f'<del class="ais-del">{text}</del>')
        elif kind == "ais-ins":
            parts.append(f'<ins class="ais-ins">{text}</ins>')
        else:
            parts.append(text)
        index = end
    return " ".join(parts)


def _attach_ais_refinements(con, tests, doc_num):
    """Populate test.ais_refinements for each test (empty when no AIS data)."""
    candidates = _ais_refinements_for_doc(con, doc_num)
    for test in tests:
        test.ais_refinements = []
    if not candidates:
        return

    fields_by_refinement = {}
    for row in _ais_rows(
        con,
        "ais_refinement_field",
        "refinement_id, field, plain_text",
    ):
        fields_by_refinement.setdefault(row[0] or "", {})[row[1] or ""] = row[2] or ""

    spans_by_refinement_field = {}
    for row in _ais_rows(
        con,
        "ais_refinement_span",
        "refinement_id, field, kind, text, token_start",
        order_by="seq_no, token_start",
    ):
        spans_by_refinement_field.setdefault((row[0] or "", row[1] or ""), []).append(
            {"kind": row[2] or "", "text": row[3] or "", "token_start": row[4]}
        )

    for test in tests:
        test_name_key = _normalised(getattr(test, "test_name", ""))
        matched = []
        if test_name_key:
            matched = [
                refinement
                for refinement in candidates
                if refinement["test_name"]
                and _normalised(refinement["test_name"]) == test_name_key
            ]
        if not matched:
            matched = [
                refinement
                for refinement in candidates
                if _ais_section_matches(refinement, test.section_nr)
            ]
        attached = []
        for refinement in matched:
            refinement_id = refinement["refinement_id"]
            field_map = fields_by_refinement.get(refinement_id, {})
            field_names = [name for name in AIS_FIELD_ORDER if name in field_map]
            field_names += [
                name for name in field_map if name not in AIS_FIELD_ORDER
            ]
            fields = []
            for field_name in field_names:
                plain_text = field_map.get(field_name) or ""
                spans = spans_by_refinement_field.get(
                    (refinement_id, field_name), []
                )
                if not plain_text and not spans:
                    continue
                fields.append(
                    {
                        "field": field_name,
                        "label": AIS_FIELD_LABELS.get(field_name, field_name),
                        "html": _ais_field_html(plain_text, spans),
                    }
                )
            attached.append(
                {
                    "refinement_id": refinement_id,
                    "valid_as_of": refinement["valid_as_of"],
                    "section_nr": refinement["section_nr"],
                    "test_name": refinement["test_name"],
                    "fields": fields,
                }
            )
        test.ais_refinements = attached


def _document_index(con, query=""):
    docs = _load_documents(con)
    query = (query or "").strip().casefold()
    if query:
        docs = [
            document
            for document in docs
            if query in document.nf_name.casefold()
            or query in document.doc_number.casefold()
        ]

    families = _family_index(docs)
    ais_by_doc = _ais_by_doc_number(con)
    for family in families.values():
        family["ais_refinements"] = [
            refinement["refinement_id"]
            for refinement in ais_by_doc.get(_ais_doc_key(family["doc_number"]), [])
        ]
    release_values = sorted(
        {_release_column(document.release) for document in docs},
        key=lambda release: (release == 0, release),
    )
    release_columns = [
        {"value": release, "label": _release_label(release)}
        for release in release_values
    ]
    family_list = sorted(
        families.values(),
        key=lambda family: (
            family["doc_number"].casefold(),
            family["nf_name"].casefold(),
        ),
    )
    return family_list, release_columns


def _load_raw_tests(con, doc_id):
    rows = con.execute(
        f"""
        SELECT {", ".join("t." + column for column in TEST_COLUMNS)}
        FROM test t
        INNER JOIN test_to_doc td ON td.test_id = t.test_id
        WHERE td.doc_id = ?
        ORDER BY t.section_nr
        """,
        (doc_id,),
    ).fetchall()
    return [dict(zip(TEST_COLUMNS, row)) for row in rows]


def _latest_update_log():
    update_log = []
    update_log_path = pathlib.Path(current_app.config["UPDATE_LOG"])
    try:
        with update_log_path.open("r") as log_file:
            update_log = log_file.readlines()
    except OSError:
        logging.warning("Could not open %s", update_log_path)
    return list(reversed(update_log[-100:]))


APP_NAME = "SCAS Browser"
APP_VERSION_FALLBACK = "1.0.0"


def _app_version():
    """Read the project version from pyproject.toml, with a static fallback."""
    pyproject_path = SCRIPT_PATH / "pyproject.toml"
    try:
        import tomllib
    except ImportError:
        return APP_VERSION_FALLBACK

    try:
        with pyproject_path.open("rb") as pyproject_file:
            pyproject = tomllib.load(pyproject_file)
    except (OSError, ValueError):
        return APP_VERSION_FALLBACK

    version = pyproject.get("project", {}).get("version")
    if isinstance(version, str) and version.strip():
        return version.strip()
    return APP_VERSION_FALLBACK


def _iso_mtime(path):
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return None
    return (
        datetime.fromtimestamp(mtime, timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _updated_at():
    """Return the newest known update time, preferring update.log."""
    updated_at = _iso_mtime(pathlib.Path(current_app.config["UPDATE_LOG"]))
    if updated_at is not None:
        return updated_at
    return _iso_mtime(pathlib.Path(current_app.config["DATABASE"]))


def _database_status():
    """Read counts from the configured database without modifying it."""
    database_path = pathlib.Path(current_app.config["DATABASE"])
    empty_counts = {"documents": 0, "tests": 0, "links": 0, "ais_refinements": 0}
    try:
        connection = sqlite3.connect(
            f"{database_path.resolve().as_uri()}?mode=ro",
            uri=True,
        )
    except (OSError, sqlite3.Error) as error:
        return False, f"database unavailable: {error}", empty_counts

    try:
        documents = connection.execute(
            "SELECT COUNT(*) FROM doc"
        ).fetchone()[0]
        tests = connection.execute(
            "SELECT COUNT(*) FROM test"
        ).fetchone()[0]
        links = connection.execute(
            "SELECT COUNT(*) FROM test_to_doc"
        ).fetchone()[0]
        ais_count = 0
        if connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='ais_refinement'"
        ).fetchone():
            ais_count = connection.execute(
                "SELECT COUNT(*) FROM ais_refinement"
            ).fetchone()[0]
    except sqlite3.Error as error:
        return False, f"database unreadable: {error}", empty_counts
    finally:
        connection.close()

    return True, "database readable", {
        "documents": documents,
        "tests": tests,
        "links": links,
        "ais_refinements": ais_count,
    }


def _safe_filename(value):
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", value).strip("_") or "export"


def _attachment_response(content, mimetype, filename):
    return Response(
        content,
        mimetype=mimetype,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _plain(value):
    value = re.sub(r"<[^>]+>", " ", value or "")
    return re.sub(r"\s+", " ", html.unescape(value)).strip()


def _document_export_response(export_format, document, tests):
    basename = _safe_filename(f"{document.nf_name}_{document.doc_id}")
    fields = [
        ("test_name", "Test name"),
        ("threat_refs", "Threat reference"),
        ("req_name", "Requirement name"),
        ("req_ref", "Requirement reference"),
        ("req_desc", "Requirement description"),
        ("purpose", "Test purpose"),
        ("pre_conditions", "Pre-conditions"),
        ("exec_steps", "Execution steps"),
        ("exp_results", "Expected results"),
        ("evidence_form", "Evidence format"),
    ]

    if export_format == "csv":
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(TEST_COLUMNS)
        for test in tests:
            writer.writerow([test.get(column, "") for column in TEST_COLUMNS])
        return _attachment_response(
            output.getvalue(), "text/csv", f"{basename}.csv"
        )

    if export_format == "json":
        payload = {
            "document": {
                "doc_id": document.doc_id,
                "doc_number": document.doc_number,
                "nf_name": document.nf_name,
                "version": document.version,
            },
            "tests": tests,
        }
        return _attachment_response(
            json.dumps(payload, indent=2, ensure_ascii=False),
            "application/json",
            f"{basename}.json",
        )

    lines = [
        f"# {document.nf_name} {document.doc_number} {document.version}",
        "",
    ]
    for test in tests:
        lines.append(f"## {test['section_nr']} {test['section_title']}")
        lines.append("")
        for column, label in fields:
            value = test.get(column, "")
            if value:
                lines.append(f"- **{label}:** {value}")
        lines.append("")
    return _attachment_response(
        "\n".join(lines), "text/markdown", f"{basename}.md"
    )


def _comparison_export_response(
    export_format, doc1, doc2, test_pairs, summary
):
    basename = _safe_filename(f"compare_{doc1.doc_id}_{doc2.doc_id}")
    rows = []
    for left, right, kind, changed_fields in test_pairs:
        test = left if left is not None and left.test_id else right
        rows.append(
            {
                "status": kind,
                "section_nr": _plain(test.section_nr),
                "section_title": _plain(test.section_title),
                "test_name": _plain(test.test_name),
                "changed_fields": ", ".join(changed_fields),
                "doc1_id": doc1.doc_id if left is not None and left.test_id else "",
                "doc2_id": doc2.doc_id if right is not None and right.test_id else "",
            }
        )

    if export_format == "csv":
        output = io.StringIO(newline="")
        writer = csv.DictWriter(output, fieldnames=list(rows[0]) if rows else [
            "status", "section_nr", "section_title", "test_name",
            "changed_fields", "doc1_id", "doc2_id",
        ])
        writer.writeheader()
        writer.writerows(rows)
        return _attachment_response(
            output.getvalue(), "text/csv", f"{basename}.csv"
        )

    if export_format == "json":
        payload = {
            "documents": {
                "left": {
                    "doc_id": doc1.doc_id,
                    "version": doc1.version,
                },
                "right": {
                    "doc_id": doc2.doc_id,
                    "version": doc2.version,
                },
            },
            "summary": summary,
            "changes": rows,
        }
        return _attachment_response(
            json.dumps(payload, indent=2, ensure_ascii=False),
            "application/json",
            f"{basename}.json",
        )

    lines = [
        f"# Comparison: {doc1.nf_name} {doc1.version} → {doc2.version}",
        "",
        (
            f"{summary['changed']} changed, {summary['added']} added, "
            f"{summary['removed']} removed, {summary['unchanged']} unchanged"
        ),
        "",
        "| Status | Section | Title | Changed fields |",
        "|---|---|---|---|",
    ]
    for row in rows:
        lines.append(
            f"| {row['status']} | {row['section_nr']} | "
            f"{row['section_title']} | {row['changed_fields']} |"
        )
    return _attachment_response(
        "\n".join(lines), "text/markdown", f"{basename}.md"
    )


EXPORT_FORMATS = {"csv", "json", "markdown"}


def get_diff(string1, string2, diff_count):
    # function from https://stackoverflow.com/questions/774316/python-difflib-highlighting-differences-inline
    """Unify operations between two compared strings.

    seqm is a difflib.SequenceMatcher instance whose a & b are strings.
    """
    rd1 = re.split("\n", string1)
    rd2 = re.split("\n", string2)
    seqm = difflib.SequenceMatcher(None, rd1, rd2)
    output = []
    for opcode, a0, a1, b0, b1 in seqm.get_opcodes():
        if opcode == "equal":
            output.append(seqm.b[b0:b1])
        elif opcode == "insert":
            output.append(
                [f"<div id='change_{diff_count}' class='diff-ins'><ins>"]
                + seqm.b[b0:b1]
                + ["</ins></div>"]
            )
            diff_count += 1
        elif opcode == "delete":
            output.append(
                [f"<div id='change_{diff_count}' class='diff-del'><del>"]
                + seqm.a[a0:a1]
                + ["</del></div>"]
            )
            diff_count += 1
        elif opcode == "replace":
            output.append(
                [f"<div id='change_{diff_count}' class='diff'>"]
                + seqm.b[b0:b1]
                + ["</div>"]
            )
            diff_count += 1
        else:
            raise RuntimeError(f"unexpected opcode unknown opcode {opcode}")

    flattened = []
    for chunk in output:
        flattened.extend(chunk)
    return "\n".join(flattened), diff_count


def _link_replacement(match, base_url):
    major = match.group("major")
    minor = match.group("minor")
    label = f"{major}.{minor}"
    if not base_url:
        return label
    return (
        f"<a target='_blank' rel='noopener noreferrer' "
        f"href='{base_url}?search_input={major}{minor}'>{label}</a>"
    )


def text_to_doc_link(text, base_url=None):
    """Link document references such as 33.116 to Spec Butler.

    Only text nodes are processed, so numbers inside HTML attributes or
    existing links are left alone.
    """
    if not text:
        return text or ""

    if base_url is None:
        base_url = current_app.config.get("SPEC_BUTLER_PATH", "")
    if not base_url:
        return text

    parts = HTML_TAG_RE.split(text)
    in_anchor = False
    for index, part in enumerate(parts):
        if part.startswith("<"):
            if ANCHOR_OPEN_RE.match(part):
                in_anchor = True
            elif ANCHOR_CLOSE_RE.match(part):
                in_anchor = False
            continue
        if in_anchor:
            continue
        parts[index] = SCAS_REF_RE.sub(
            lambda match: _link_replacement(match, base_url), part
        )
    return "".join(parts)


def _render_markdown(value):
    value = (value or "").replace("<!-- --", "")
    html = markdown.markdown(value)
    return text_to_doc_link(html)


def _load_family_tests(con, doc_num):
    rows = con.execute(
        """
        SELECT d.doc_id, t.test_id, t.section_nr, t.section_title, t.test_name
        FROM test t
        INNER JOIN test_to_doc td ON td.test_id = t.test_id
        INNER JOIN doc d ON d.doc_id = td.doc_id
        WHERE d.doc_number = ?
        ORDER BY d.doc_id, t.section_nr
        """,
        (doc_num,),
    ).fetchall()
    return [FamilyTest(*row) for row in rows]


def _build_version_chain(test, family, doc_id):
    best_by_doc = {}
    for candidate in family:
        rank = _match_rank(test, candidate)
        if rank is None:
            continue
        current = best_by_doc.get(candidate.doc_id)
        if current is None or rank > current[0]:
            best_by_doc[candidate.doc_id] = (rank, candidate.test_id)

    # Always include the document we are currently rendering.
    best_by_doc[doc_id] = (10**9, test.test_id)

    ordered = sorted(best_by_doc.items())
    chain = {}
    current_test_id = ordered[0][1][1]
    group = 0
    chain[group] = [ordered[0][0]]

    for inner_doc_id, (_, inner_test_id) in ordered[1:]:
        if inner_test_id == current_test_id:
            chain[group].append(inner_doc_id)
        else:
            group += 1
            current_test_id = inner_test_id
            chain[group] = [inner_doc_id]

    return chain


def tests_from_docid(doc_num, doc_id, family=None):
    tests = []
    with get_db() as con:
        if family is None:
            family = _load_family_tests(con, doc_num)

        rows = con.execute(
            f"""
            SELECT {", ".join("t." + column for column in TEST_COLUMNS)}
            FROM test t
            INNER JOIN test_to_doc td ON td.test_id = t.test_id
            WHERE td.doc_id = ?
            ORDER BY t.section_nr
            """,
            (doc_id,),
        ).fetchall()

        for row in rows:
            test = SCAS_Test(*(value or "" for value in row))
            test.section_nr_display = test.section_nr

            for field_name in MARKDOWN_FIELDS:
                setattr(
                    test,
                    field_name,
                    _render_markdown(getattr(test, field_name)),
                )

            test.same_version_docs = _build_version_chain(test, family, doc_id)
            tests.append(test)

        _attach_ais_refinements(con, tests, doc_num)

    return tests


def _pair_tests(tests1, tests2):
    """Pair tests one-to-one, preferring the strongest content match."""
    unmatched = list(tests2)
    pairs = []

    for test1 in tests1:
        best_test = None
        best_rank = -1
        for test2 in unmatched:
            rank = _match_rank(test1, test2)
            if rank is not None and rank > best_rank:
                best_test = test2
                best_rank = rank

        if best_test is None:
            pairs.append((test1, None))
        else:
            pairs.append((test1, best_test))
            unmatched.remove(best_test)

    pairs.extend((None, test2) for test2 in unmatched)
    return pairs


def _add_diff_anchors(diff_anchors, start, end, label):
    for diff_index in range(start, end):
        diff_anchors.append(
            {
                "index": diff_index,
                "id": f"change_{diff_index}",
                "label": label,
            }
        )


@app.route("/")
def index():
    query = request.args.get("q", "").strip()
    with get_db() as con:
        families, release_columns = _document_index(con, query)

    return render_template(
        "index.html",
        families=families,
        release_columns=release_columns,
        query=query,
    )


@app.route("/updates")
def updates():
    return render_template("updates.html", update_log=_latest_update_log())


@app.route("/search")
def search():
    query = request.args.get("q", "").strip()
    selected_release = request.args.get("release", "").strip()
    results = []

    with get_db() as con:
        releases = [
            row[0]
            for row in con.execute(
                "SELECT DISTINCT release FROM doc ORDER BY release"
            )
        ]

        if query:
            like = f"%{query}%"
            sql = """
                SELECT d.nf_name, d.doc_number, d.doc_id, d.release, d.mid_v,
                       d.min_v, t.section_nr, t.section_title, t.test_name
                FROM test t
                INNER JOIN test_to_doc td ON td.test_id = t.test_id
                INNER JOIN doc d ON d.doc_id = td.doc_id
                WHERE (
                    t.section_title LIKE ?
                    OR t.test_name LIKE ?
                    OR t.req_name LIKE ?
                    OR t.section_nr LIKE ?
                )
            """
            params = [like, like, like, like]
            if selected_release:
                try:
                    release_value = int(selected_release)
                except ValueError:
                    selected_release = ""
                else:
                    if release_value in releases:
                        sql += " AND d.release = ?"
                        params.append(release_value)
                    else:
                        selected_release = ""

            sql += " ORDER BY d.doc_number, d.doc_id, t.section_nr LIMIT 200"
            rows = con.execute(sql, params).fetchall()
            ais_by_doc = _ais_by_doc_number(con)
            for row in rows:
                results.append(
                    {
                        "nf_name": row[0],
                        "doc_number": row[1],
                        "doc_id": row[2],
                        "version": f"{row[3]}.{row[4]}.{row[5]}",
                        "section_nr": row[6],
                        "section_title": row[7],
                        "test_name": row[8],
                        "ais_refinements": [
                            refinement["refinement_id"]
                            for refinement in ais_by_doc.get(
                                _ais_doc_key(row[1]), []
                            )
                        ],
                    }
                )

    wants_json = request.args.get("format", "").lower() == "json" or (
        request.accept_mimetypes["application/json"] > 0
        and request.accept_mimetypes["application/json"]
        >= request.accept_mimetypes["text/html"]
    )
    if wants_json:
        payload = []
        for result in results:
            item = dict(result)
            item["url"] = f"/{result['doc_number']}/{result['doc_id']}#{result['section_nr']}"
            payload.append(item)
        return jsonify(
            {
                "query": query,
                "release": selected_release,
                "count": len(payload),
                "results": payload,
                "releases": releases,
            }
        )

    return render_template(
        "search.html",
        query=query,
        results=results,
        releases=releases,
        selected_release=selected_release,
    )


@app.route("/<doc_num>")
def doc(doc_num):
    with get_db() as con:
        docs = _load_documents(con, doc_num)
        ais_refinements = (
            _ais_refinements_with_links(con, doc_num) if docs else []
        )

    if not docs:
        abort(404)

    release_sections = []
    for release in sorted(
        {_release_column(document.release) for document in docs},
        key=lambda value: (value == 0, value),
    ):
        release_sections.append(
            {
                "release": release,
                "label": _release_label(release),
                "docs": sorted(
                    [
                        document
                        for document in docs
                        if _release_column(document.release) == release
                    ],
                    key=lambda document: document.doc_id,
                ),
            }
        )

    return render_template(
        "doc.html",
        docs=docs,
        release_sections=release_sections,
        ais_refinements=ais_refinements,
    )


@app.route("/<doc_num>/<doc_id>")
def scas_tests(doc_num, doc_id):
    with get_db() as con:
        document = _get_document(con, doc_id, doc_num)
        if document is None:
            abort(404)

        export_format = request.args.get("format", "").lower()
        if export_format in EXPORT_FORMATS:
            raw_tests = _load_raw_tests(con, doc_id)
            return _document_export_response(
                export_format, document, raw_tests
            )

    tests = tests_from_docid(doc_num, doc_id)
    sorted_tests = sorted(tests, key=lambda test: test.section_nr)

    return render_template(
        "tests.html",
        tests=sorted_tests,
        doc=document,
        spec_butler=current_app.config["SPEC_BUTLER_PATH"],
    )


@app.route("/<doc_num>/<doc_id1>/<doc_id2>")
def scas_tests_compare(doc_num, doc_id1, doc_id2):
    with get_db() as con:
        doc1 = _get_document(con, doc_id1, doc_num)
        doc2 = _get_document(con, doc_id2, doc_num)
        if doc1 is None or doc2 is None:
            logging.warning(
                "Invalid comparison request: %s <-> %s", doc_id1, doc_id2
            )
            abort(404)
        family = _load_family_tests(con, doc_num)
        family_docs = _load_documents(con, doc_num)

    tests1 = tests_from_docid(doc_num, doc_id1, family)
    tests2 = tests_from_docid(doc_num, doc_id2, family)

    diff_count = 0
    diff_anchors = []
    test_pairs = []
    summary = {"changed": 0, "added": 0, "removed": 0, "unchanged": 0}

    for test1, test2 in _pair_tests(tests1, tests2):
        if test1 is not None and test2 is not None:
            changed_fields = [
                FIELD_LABELS[field_name]
                for field_name in DIFF_FIELDS
                if getattr(test1, field_name) != getattr(test2, field_name)
            ]
            if test1.test_id != test2.test_id:
                summary["changed"] += 1
                for field_name in DIFF_FIELDS:
                    before = diff_count
                    if field_name == "section_nr":
                        value, diff_count = get_diff(
                            test1.section_nr,
                            test2.section_nr,
                            diff_count,
                        )
                        test2.section_nr_display = value
                    else:
                        value, diff_count = get_diff(
                            getattr(test1, field_name),
                            getattr(test2, field_name),
                            diff_count,
                        )
                        setattr(test2, field_name, value)

                    if diff_count > before:
                        label = (
                            f"{test1.section_nr} "
                            f"{test1.section_title}: "
                            f"{FIELD_LABELS[field_name]}"
                        )
                        _add_diff_anchors(
                            diff_anchors, before, diff_count, label
                        )
                kind = "changed"
            else:
                summary["unchanged"] += 1
                kind = "unchanged"
            test_pairs.append((test1, test2, kind, changed_fields))
            continue

        if test1 is not None:
            summary["removed"] += 1
            title = test1.section_title
            test1.section_title = (
                f"<div id='change_{diff_count}' class='diff-del'>"
                f"{title}</div>"
            )
            _add_diff_anchors(
                diff_anchors,
                diff_count,
                diff_count + 1,
                f"{test1.section_nr} {title}: only in {doc1.version}",
            )
            diff_count += 1
            test_pairs.append(
                (
                    test1,
                    SCAS_Test.empty(
                        test1.section_nr,
                        "Does not exist in this document version<br>"
                        "BEWARE: This could be caused by a parsing error. "
                        "Please check original document!",
                    ),
                    "removed",
                    [],
                )
            )
            continue

        summary["added"] += 1
        title = test2.section_title
        test2.section_title = (
            f"<div id='change_{diff_count}' class='diff-ins'>"
            f"{title}</div>"
        )
        _add_diff_anchors(
            diff_anchors,
            diff_count,
            diff_count + 1,
            f"{test2.section_nr} {title}: only in {doc2.version}",
        )
        diff_count += 1
        test_pairs.append(
            (
                SCAS_Test.empty(
                    test2.section_nr,
                    "Does not exist in this document version<br>"
                    "BEWARE: This could be caused by a parsing error. "
                    "Please check original document!",
                ),
                test2,
                "added",
                [],
            )
        )

    sorted_pairs = sorted(test_pairs, key=lambda pair: pair[1].section_nr)
    changed_pairs = [
        pair for pair in sorted_pairs if pair[2] != "unchanged"
    ]

    only_changed = request.args.get("only_changed", "").lower() in {
        "1",
        "true",
        "yes",
    }
    ais_only = request.args.get("ais_only", "").lower() in {
        "1",
        "true",
        "yes",
    }
    visible_pairs = changed_pairs if only_changed else sorted_pairs
    if ais_only:
        visible_pairs = [
            pair
            for pair in visible_pairs
            if getattr(pair[0], "ais_refinements", None)
            or getattr(pair[1], "ais_refinements", None)
        ]

    export_format = request.args.get("format", "").lower()
    if export_format in EXPORT_FORMATS:
        return _comparison_export_response(
            export_format, doc1, doc2, changed_pairs, summary
        )

    return render_template(
        "tests_compare.html",
        test_pairs=visible_pairs,
        summary=summary,
        only_changed=only_changed,
        ais_only=ais_only,
        diff_count=diff_count,
        diff_anchors=diff_anchors,
        doc1=doc1,
        doc2=doc2,
        family_docs=family_docs,
        spec_butler=current_app.config["SPEC_BUTLER_PATH"],
    )


@app.route("/compare/<doc_num>")
def compare_picker(doc_num):
    doc_id1 = request.args.get("doc_id1", "")
    doc_id2 = request.args.get("doc_id2", "")
    with get_db() as con:
        valid_doc_ids = {
            document.doc_id for document in _load_documents(con, doc_num)
        }
    if doc_id1 not in valid_doc_ids or doc_id2 not in valid_doc_ids:
        abort(400)
    return redirect(
        url_for(
            "scas_tests_compare",
            doc_num=doc_num,
            doc_id1=doc_id1,
            doc_id2=doc_id2,
        )
    )


@app.route("/healthz")
def healthz():
    with get_db() as con:
        con.execute("SELECT 1 FROM doc LIMIT 1").fetchone()
    return {"status": "ok"}


@app.route("/api/status")
def api_status():
    ok, detail, counts = _database_status()
    return {
        "name": APP_NAME,
        "version": _app_version(),
        "health": {"ok": ok, "detail": detail},
        "data": {"updated_at": _updated_at(), "counts": counts},
        "capabilities": [],
        "links": {
            "home": "/",
            "updates": "/updates",
            "search": "/search",
        },
    }


@app.route("/favicon.svg")
def favicon():
    return send_from_directory(
        current_app.static_folder,
        "favicon.svg",
        mimetype="image/svg+xml",
    )


@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, "_database", None)
    if db is not None:
        db.close()


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", "5000")),
        debug=os.environ.get("FLASK_DEBUG") == "1",
    )
