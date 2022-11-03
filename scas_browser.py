import logging
import re
import sqlite3
from dataclasses import dataclass
from os import path, walk
from threading import Thread
import pathlib

import markdown
from flask import Flask, g, render_template

SCRIPT_PATH = pathlib.Path(__file__).parent.resolve()
logging.basicConfig(filename=f'{SCRIPT_PATH}/scas_browser.log', level=logging.INFO, format='%(asctime)s %(message)s')

@dataclass
class SCAS_Document:
    doc_id: str
    doc_number: str
    nf_name: str
    release: int
    version: str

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
    same_version_docs = {}

def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect("scas.db")
    return db

def create_app():
    return Flask(__name__)

app = create_app()

@app.route('/', methods=['GET', 'POST'])
def index():
    docs = {}
    with get_db() as con:
        for row in con.execute("SELECT * FROM doc ORDER BY doc_id"):
            doc = SCAS_Document(row[0], row[1], row[2], row[3], f"{row[3]}.{row[4]}.{row[5]}")
            if doc.doc_number not in docs:
                docs[doc.doc_number] = []
            docs[doc.doc_number].append(doc)
    return render_template('index.html', docs=docs)

@app.route('/<doc_num>')
def doc(doc_num):
    docs = []
    with get_db() as con:
        for row in con.execute("SELECT * FROM doc WHERE doc_number=? ORDER BY doc_id", (doc_num,)):
            docs.append(SCAS_Document(row[0], row[1], row[2], row[3], f"{row[3]}.{row[4]}.{row[5]}"))
    return render_template('doc.html', docs=docs)

@app.route('/<doc_num>/<doc_id>')
def scas_tests(doc_num, doc_id):
    tests = []
    with get_db() as con:
        for row in con.execute("SELECT * FROM test INNER JOIN test_to_doc USING(test_id) WHERE doc_id==? ORDER BY section_nr", (doc_id,)):
            as_list = list(row)
            for idx, item in enumerate(as_list):
                # we convert to html here
                if idx in [0,1,2,4]:
                    continue
                html = markdown.markdown(item)
                p = re.compile(r"(?P<major>\d{2}).(?P<minor>\d{3})")
                html = p.sub(
                    r"<a target='_blank' href='http://10.31.3.1:5000?search_input=\g<major>\g<minor>'>\g<major>.\g<minor></a>",\
                    html)
                as_list[idx] = html
            
            test = SCAS_Test(*tuple(as_list)[0:-1])

            all_versions = []
            for diff_test_doc_id in con.execute("SELECT test_to_doc.doc_id, test_to_doc.test_id FROM doc, test INNER JOIN test_to_doc USING(test_id) WHERE test_to_doc.doc_id LIKE ? AND (test.section_title=? OR test.test_name=? AND test.test_name != '') GROUP BY test_to_doc.doc_id ORDER BY test_to_doc.doc_id", (doc_num+"%", test.section_title, test.test_name, )):
                all_versions.append(diff_test_doc_id)

            (current_doc_id, current_test_id) = all_versions[0]

            test.same_version_docs = {}

            test.same_version_docs[0] = [current_doc_id]

            same_version_id = 0
            for version in all_versions[1:]:
                (inner_doc_id, test_id) = version

                if test_id == current_test_id:
                    test.same_version_docs[same_version_id].append(inner_doc_id)
                else:
                    same_version_id += 1
                    current_test_id = test_id
                    if same_version_id not in test.same_version_docs:
                        test.same_version_docs[same_version_id] = []
                    test.same_version_docs[same_version_id].append(inner_doc_id)
            
            tests.append(test)
    
    with get_db() as con:
        row = con.execute("SELECT * FROM doc WHERE doc_id=?", (doc_id,)).fetchone()
        doc = SCAS_Document(row[0], row[1], row[2], row[3], f"{row[3]}.{row[4]}.{row[5]}")

    return render_template("tests.html", tests=tests, doc=doc)

@app.route('/favicon.svg')
def favicon():
    return send_from_directory(os.path.join(app.root_path, 'static'),
                               'favicon.svg', mimetype='image/vnd.microsoft.icon')

@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()

if __name__ == "__main__":
    app.debug = True
    app.run(host='0.0.0.0', port=5001)
