# SCAS Browser

SCAS Browser is a web viewer for the 3GPP/GSMA **Security Assurance
Specification (SCAS)** documents. It is made for security testers and auditors
who need to read SCAS test cases, follow a test through later document
revisions, and compare two editions side by side.

The application is read-only. It does not edit documents or test cases; it
renders the content of the generated `scas.db` database.

## Using SCAS Browser

### Home page

The home page shows a release matrix: one row per document family and one
column per SCAS release. Each cell links to the latest edition in that release
and shows how many editions exist when there is more than one.

Use the filter box to narrow the matrix by network function or spec number.
On narrow screens, the matrix becomes a native `<details>` accordion.

### Document editions

Selecting a document family shows its editions grouped by release, with test
counts and direct links to open an edition or compare it with the previous one.

### Test cases

An edition page lists every test case in that document. Each case contains:

- Section number and title
- Version history links, so you can open the same test in other editions
- Test name, threat references, requirement details, purpose
- Pre-conditions, execution steps, expected results, and evidence format
- A **PDFs** link to the matching documents in Spec Butler

Document references such as `33.116` are linked directly to Spec Butler.
Editions can be exported as CSV, JSON, or Markdown for offline review.

### Comparing editions

From a test case, use the compare icon next to another version. The comparison
page shows both editions side by side:

- Changed content is highlighted and scrolled toward the middle of the view.
- A change panel lists every difference as a link, so you can jump directly to
  it.
- Previous/next buttons in the panel scroll smoothly through the changes in
  order.
- Summary chips show how many tests were changed, added, removed, or unchanged.
- A toggle hides unchanged test cases.
- Version selectors switch either side of the comparison.
- Comparisons can be exported as CSV, JSON, or Markdown.
- A swap button opens the same comparison with the two editions reversed.

The UI works without JavaScript. The change panel is a native HTML disclosure
widget, and every navigation action is a normal link or form submission.

### Search

The **Search tests** page searches test names, section titles, requirement
names, and section numbers. Results can be limited to a specific release.

### Updates

The **Updates** page shows the latest 100 entries from the ingestion log.

### AIS N2 refinements

If the database contains the AIS tables produced by
`scas_doc_processor/ais_extractor.py` (`ais_doc`, `ais_refinement`,
`ais_refinement_field`, `ais_refinement_span`, `ais_refinement_link`), the
browser shows AIS N2 refinements for the latest ingested AIS version:

- The home matrix, mobile accordion, and search results show an
  `AIS N2 ×N` badge next to refined families (tooltip lists the refinement
  IDs; the badge links to the document page).
- The document page lists each refinement (ID, section, test name, valid-as-of,
  and a link to the linked test in the linked edition when one is recorded).
- Test pages show a badge and an expandable `AIS N2 refinement R_…` box per
  refined test, with struck-through (`<del>`) and underlined (`<ins>`)
  passages highlighted from the AIS spans. Tests are matched to refinements
  by normalised test name first, then by section number (including `(n)`
  occurrence suffixes), not by test ID.
- The comparison page has a **Show AIS N2 only** toggle (`?ais_only=1`),
  analogous to **Show only changed**; export formats are unchanged.

Older databases without the AIS tables work unchanged: no badges or AIS
sections are shown, and `/api/status` reports `"ais_refinements": 0` in
`data.counts`.

### Status API

`GET /api/status` returns a machine-readable manifest for monitoring and
integration:

```json
{
  "name": "SCAS Browser",
  "version": "1.0.0",
  "health": {"ok": true, "detail": "database readable"},
  "data": {
    "updated_at": "2026-12-10T12:00:00Z",
    "counts": {"documents": 42, "tests": 900, "links": 1200, "ais_refinements": 21}
  },
  "capabilities": [],
  "links": {"home": "/", "updates": "/updates", "search": "/search"}
}
```

Counts come from the configured database (`doc`, `test`, and `test_to_doc`)
opened read-only. `updated_at` is the `update.log` modification time, falling
back to the database modification time. If the database is missing or
unreadable, the endpoint still returns HTTP 200 with `health.ok` set to
`false`, a detail message, and zero counts. The application exposes no
mutating capabilities, so `capabilities` is always empty.

## How the data is built

The application reads three database tables:

| Table | Purpose |
|---|---|
| `doc` | One row per document edition (`doc_id`, `doc_number`, `nf_name`, release data) |
| `test` | One row per individual SCAS test case |
| `test_to_doc` | Maps tests to the editions in which they occur |

Example: `33511-h00` is the gNB SCAS document, edition 17.0.0.

The database and `update.log` are produced by an external ingestion pipeline.
`updater.py` in this repository orchestrates that pipeline:

1. `spec_downloader.py` downloads the requested 3GPP specifications.
2. `zip2database.py` converts the downloaded archives to Markdown and rebuilds
   `scas.db`.
3. The resulting database is validated, and the latest update log is copied
   into this application directory.

## Configuration

Runtime configuration lives in `scas_browser.ini`:

```ini
[default]
Spec_Butler_Path = http://butler.temislab.de
```

`Spec_Butler_Path` is the base URL used for PDF and document-reference links.
All application paths are resolved relative to the repository directory, not
to the current working directory.

The following generated files are used:

- `scas.db` — SCAS documents and test cases
- `update.log` — optional ingestion log shown on the Updates page
- `scas.db.bak` — previous database kept by the updater after a successful run

## Development

### Requirements

- Python 3.14 (the version provided by `shell.nix`)
- Flask 3.1.3
- Markdown 3.11.4
- Gunicorn 27.0.1 for production deployment

### Local setup

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt
```

### Run the development server

```bash
flask --app scas_browser run
```

Open <http://127.0.0.1:5000>.

The application can also be started directly:

```bash
python scas_browser.py
```

Set `PORT` to use a different port and `FLASK_DEBUG=1` to enable Flask debug
mode.

### Run the tests

```bash
pytest
```

The tests use a temporary SQLite database and do not modify `scas.db`.

### Project layout

```text
scas_browser.py          Flask application, queries, matching, and diff logic
updater.py               Ingestion orchestration
wsgi.py                  Gunicorn entry point
scas_browser.ini         Runtime configuration
scas.db                  Generated SCAS data
templates/               Jinja templates
static/                  Static assets
tests/                   Application tests
pytest.ini               Pytest configuration
conf/                    Example systemd and nginx configuration
shell.nix                Nix development shell
```

### Data refresh

Run the updater with the paths of the two external tools:

```bash
python updater.py \
  --downloader-path /path/to/spec_downloader \
  --processor-path /path/to/zip2database
```

The older underscore spellings (`--downloader_path`, `--processor_path`) are
still accepted.

Expected external files:

- `<downloader-path>/spec_downloader.py`
- `<downloader-path>/scas_list.txt`
- `<processor-path>/zip2database.py`
- `<processor-path>/update.log` (after processing)

The updater:

- backs up the existing `scas.db` before rebuilding
- stops at the first failed command
- validates the rebuilt database and its required tables
- restores the previous database if the update fails
- copies `update.log` only after a successful update

## Deployment

Example configuration files are provided in `conf/`:

- `conf/etc/systemd/system/scas_browser.service`
- `conf/etc/nginx/sites-available/scas_browser.conf`

Typical deployment:

1. Copy the application to `/var/www/scas_browser`.
2. Install the Python dependencies, including Gunicorn.
3. Adjust the systemd `User`, `Group`, and `WorkingDirectory` if needed.
4. Install and start the service:

   ```bash
   sudo systemctl enable --now scas_browser.service
   ```

5. Enable the nginx site and reload nginx:

   ```bash
   sudo ln -s /etc/nginx/sites-available/scas_browser.conf \
     /etc/nginx/sites-enabled/scas_browser.conf
   sudo nginx -t
   sudo systemctl reload nginx
   ```

Gunicorn listens on `/var/www/scas_browser/scas_browser.sock`; nginx proxies
HTTP requests to that socket. The service is configured to restart
automatically after a failure.

For monitoring, `/healthz` returns `{"status": "ok"}` when the database is
readable. `/api/status` provides a richer manifest with version, data counts,
and update time.

## Notes and limitations

- The application has no authentication. Deploy it only on an internal
  network.
- The content comes from parsed specification documents. If a test looks
  missing, check the original document first; parsing errors are possible.
- Version matching uses test names as the primary identity, with section title
  and section number as fallbacks when a test name is missing. Renamed or
  heavily rewritten tests may appear as removed and added instead of changed.
- `scas.db` is generated data and should not be edited by hand.
