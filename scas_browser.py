import configparser
import difflib
import logging
import pathlib
import re
import sqlite3
from dataclasses import dataclass

import markdown
from flask import Flask, abort, g, render_template

SCRIPT_PATH = pathlib.Path(__file__).parent.resolve()

logging.basicConfig(filename='/tmp/scas_browser.log',level=logging.INFO, format='%(asctime)s %(message)s')

CONFIG = configparser.ConfigParser()
CONFIG.read("scas_browser.ini")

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

    def empty(section_nr = "", section_title=""):
        return SCAS_Test("", section_nr, section_title, "", "", "", "", "", "", "", "", "", "")

    def same_test(self, otherTest):
        # this may be dangerous, since there are changes in the titles or test names...
        # if self.test_name is not None and self.test_name != "" and \
        #     otherTest.test_name is not None and otherTest.test_name != "":
        #     if self.test_name.replace(" ", "") == otherTest.test_name.replace(" ", ""): # this is horrible but someone introduced false whitespaces to test_names
        #         return True
        return self.section_nr == otherTest.section_nr and self.section_title == otherTest.section_title

def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect("scas.db")
    return db


def create_app():
    return Flask(__name__)


app = create_app()

def get_diff(string1, string2, diff_count):
    # function from https://stackoverflow.com/questions/774316/python-difflib-highlighting-differences-inline
    """Unify operations between two compared strings
seqm is a difflib.SequenceMatcher instance whose a & b are strings"""
    rd1 = re.split("\n", string1)
    rd2 = re.split("\n", string2)
    seqm = difflib.SequenceMatcher(None, rd1, rd2)
    output = []
    for opcode, a0, a1, b0, b1 in seqm.get_opcodes():
        if opcode == 'equal':
            output.append(seqm.b[b0:b1])
        elif opcode == 'insert':
            output.append([f"<div id='change_{diff_count}' class='diff-ins'><ins>"] + seqm.b[b0:b1] + ["</ins></div>"])
            diff_count += 1
        elif opcode == 'delete':
            output.append([f"<div id='change_{diff_count}' class='diff-del'><del>"] + seqm.a[a0:a1] + ["</del></div>"])
            diff_count += 1
        elif opcode == 'replace':
            output.append([f"<div id='change_{diff_count}' class='diff'>"] + seqm.b[b0:b1] + ["</div>"])
            diff_count += 1
        else:
            raise RuntimeError( f"unexpected opcode unknown opcode {opcode}" )
    return ' '.join([item for sublist in output for item in sublist]), diff_count

def text_to_doc_link(text):
    # TODO: this gets called a lot and should be compiled only once
    p = re.compile(r"(?P<major>\d{2}).(?P<minor>\d{3})")
    return p.sub(r"<a target='_blank' href='{CONFIG['default']['Spec_Butler_Path']}?search_input=\g<major>\g<minor>'>\g<major>.\g<minor></a>", text)

def tests_from_docid(doc_num, doc_id):
    tests = []
    with get_db() as con:
            for row in con.execute("SELECT * FROM test INNER JOIN test_to_doc USING(test_id) WHERE doc_id==? ORDER BY section_nr", (doc_id,)):
                as_list = list(row)
                for idx, item in enumerate(as_list):
                    # we convert to html here
                    if idx in [0, 1, 2, 4]:
                        continue
                    html = markdown.markdown(item)
                    as_list[idx] = text_to_doc_link(html)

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
                        test.same_version_docs[same_version_id].append(
                            inner_doc_id)
                    else:
                        same_version_id += 1
                        current_test_id = test_id
                        if same_version_id not in test.same_version_docs:
                            test.same_version_docs[same_version_id] = []
                        test.same_version_docs[same_version_id].append(
                            inner_doc_id)

                tests.append(test)
    return tests


@app.route('/', methods=['GET', 'POST'])
def index():
    docs = {}
    with get_db() as con:
        for row in con.execute("SELECT * FROM doc ORDER BY doc_id"):
            doc = SCAS_Document(row[0], row[1], row[2],
                                row[3], f"{row[3]}.{row[4]}.{row[5]}")
            if doc.doc_number not in docs:
                docs[doc.doc_number] = []
            docs[doc.doc_number].append(doc)
    
    update_log = []
    try:
        f = open("update.log", "r")
    except OSError:
        logging.warning("Could not open update.log")
    else:
        with f:
            for line in f:
                update_log.append(line)

    last_n = 0
    if len(update_log) >= 100:
        last_n = 100
    else:
        last_n = len(update_log)

    #update_log.reverse()
    last_100_update_log = update_log[-last_n:]
    last_100_update_log.reverse()

    return render_template('index.html', docs=docs, update_log=last_100_update_log)


@app.route('/<doc_num>')
def doc(doc_num):
    docs = []
    with get_db() as con:
        for row in con.execute("SELECT * FROM doc WHERE doc_number=? ORDER BY doc_id", (doc_num,)):
            docs.append(SCAS_Document(
                row[0], row[1], row[2], row[3], f"{row[3]}.{row[4]}.{row[5]}"))
    return render_template('doc.html', docs=docs)


@app.route('/<doc_num>/<doc_id>')
def scas_tests(doc_num, doc_id):
    tests=tests_from_docid(doc_num, doc_id)

    with get_db() as con:
        row=con.execute("SELECT * FROM doc WHERE doc_id=?",
                        (doc_id,)).fetchone()
        doc=SCAS_Document(row[0], row[1], row[2], row[3],
                          f"{row[3]}.{row[4]}.{row[5]}")

    sorted_tests = sorted(
        tests,
        key=lambda t: ([int(_) for _ in t.section_nr.split(".")], t.section_title)
    )

    return render_template("tests.html", tests=sorted_tests, doc=doc, spec_butler=CONFIG['default']['Spec_Butler_Path'])


@app.route('/<doc_num>/<doc_id1>/<doc_id2>')
def scas_tests_compare(doc_num, doc_id1, doc_id2):
    if not re.match(r"\d{5}", doc_id1) or not re.match(r"\d{5}", doc_id2):
        logging.warning(f"Invalid comparison request: {doc_id1} <-> {doc_id2}")
        abort(400)

    test_pairs = []
    tests1 = tests_from_docid(doc_num, doc_id1)
    tests2 = tests_from_docid(doc_num, doc_id2)

    with get_db() as con:
        row = con.execute("SELECT * FROM doc WHERE doc_id=?",(doc_id1,)).fetchone()
        doc1 = SCAS_Document(row[0], row[1], row[2],row[3], f"{row[3]}.{row[4]}.{row[5]}")
        row = con.execute("SELECT * FROM doc WHERE doc_id=?",(doc_id2,)).fetchone()
        doc2 = SCAS_Document(row[0], row[1], row[2],row[3], f"{row[3]}.{row[4]}.{row[5]}")

    diff_count = 0

    # found all test in doc1 that match tests in doc2
    for test1 in tests1:
        matching_test = None
        for test2 in tests2:
            if  test1.same_test(test2):
                matching_test = test2
        if matching_test:
            if test1.test_id != matching_test.test_id:
                matching_test.section_nr, diff_count = get_diff(test1.section_nr, matching_test.section_nr, diff_count)
                matching_test.section_title, diff_count = get_diff(test1.section_title, matching_test.section_title, diff_count)
                matching_test.threat_refs, diff_count = get_diff(test1.threat_refs, matching_test.threat_refs, diff_count)
                matching_test.test_name, diff_count = get_diff(test1.test_name, matching_test.test_name, diff_count)
                matching_test.req_name, diff_count = get_diff(test1.req_name, matching_test.req_name, diff_count)
                matching_test.req_ref, diff_count = get_diff(test1.req_ref, matching_test.req_ref, diff_count)
                matching_test.req_desc, diff_count = get_diff(test1.req_desc, matching_test.req_desc, diff_count)
                matching_test.purpose, diff_count = get_diff(test1.purpose, matching_test.purpose, diff_count)
                matching_test.pre_conditions, diff_count = get_diff(test1.pre_conditions, matching_test.pre_conditions, diff_count)
                matching_test.exec_steps, diff_count = get_diff(test1.exec_steps, matching_test.exec_steps, diff_count)
                matching_test.exp_results, diff_count = get_diff(test1.exp_results, matching_test.exp_results, diff_count)
                matching_test.evidence_for, diff_count = get_diff(test1.evidence_for, matching_test.evidence_for, diff_count)
            test_pairs.append((test1, matching_test))
        else:
            test1.section_title = f"<div id='change_{diff_count}'>{test1.section_title}</div>"
            diff_count += 1
            test_pairs.append((test1, SCAS_Test.empty(test1.section_nr, "Does not exist in this document version<br>BEWARE: This could be caused by a parsing error. Please check original document!")))

    # here we collect all tests that are only present in doc2
    for test2 in tests2:
        matching_test=None
        for test_pair in test_pairs:
            if test2.same_test(test_pair[1]):
                matching_test=test_pair[1]

        if not matching_test:
            test2.section_title = f"<div id='change_{diff_count}'>{test2.section_title}</div>"
            test_pairs.append((SCAS_Test.empty(test2.section_nr, "Does not exist in this document version<br>BEWARE: This could be caused by a parsing error. Please check original document!"), test2))
            diff_count += 1

    sorted_pairs = sorted(
        test_pairs,
        key=lambda t: ([int(re.sub(r"<.*?>", "", _)) for _ in t[1].section_nr.split(".")], t[1].section_title)
    )

    return render_template("tests_compare.html", test_pairs=sorted_pairs, diff_count=diff_count,doc1=doc1, doc2=doc2, spec_butler=CONFIG['default']['Spec_Butler_Path'])


@ app.route('/favicon.svg')
def favicon():
    return send_from_directory(os.path.join(app.root_path, 'static'),
                               'favicon.svg', mimetype='image/vnd.microsoft.icon')

@ app.teardown_appcontext
def close_connection(exception):
    db=getattr(g, '_database', None)
    if db is not None:
        db.close()

if __name__ == "__main__":
    app.debug=True
    app.run(host='0.0.0.0', port=80)
