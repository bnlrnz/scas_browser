#!/usr/bin/env python3

import argparse
import logging
import pathlib
import shutil
import sqlite3
import subprocess
import sys

SCRIPT_PATH = pathlib.Path(__file__).resolve().parent
DATABASE_PATH = SCRIPT_PATH / "scas.db"
DATABASE_BACKUP_PATH = SCRIPT_PATH / "scas.db.bak"
UPDATE_LOG_PATH = SCRIPT_PATH / "update.log"

REQUIRED_TABLES = {"doc", "test", "test_to_doc"}


def run(command, cwd):
    logging.info("Running: %s", " ".join(str(part) for part in command))
    subprocess.run(command, cwd=cwd, check=True)


def validate_database(path):
    if not path.is_file():
        raise RuntimeError(f"database was not created: {path}")

    con = sqlite3.connect(path)
    try:
        tables = {
            row[0]
            for row in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        missing = REQUIRED_TABLES - tables
        if missing:
            raise RuntimeError(
                f"database is missing tables: {', '.join(sorted(missing))}"
            )

        result = con.execute("PRAGMA integrity_check").fetchone()
        if not result or result[0] != "ok":
            raise RuntimeError(f"database integrity check failed: {result}")
    finally:
        con.close()


def main(args):
    downloader_path = pathlib.Path(args.downloader_path).resolve()
    processor_path = pathlib.Path(args.processor_path).resolve()

    downloader = downloader_path / "spec_downloader.py"
    scas_list = downloader_path / "scas_list.txt"
    processor = processor_path / "zip2database.py"
    processor_log = processor_path / "update.log"

    for required in (downloader, scas_list, processor):
        if not required.exists():
            logging.error("Required file does not exist: %s", required)
            return 1

    if DATABASE_PATH.exists():
        shutil.copy2(DATABASE_PATH, DATABASE_BACKUP_PATH)
        logging.info("Backed up database to %s", DATABASE_BACKUP_PATH)

    try:
        run(
            [
                str(downloader),
                "-l",
                str(scas_list),
                "--latest",
                "-o",
                str(SCRIPT_PATH),
            ],
            cwd=downloader_path,
        )
        run(
            [str(processor), "-f", str(SCRIPT_PATH)],
            cwd=SCRIPT_PATH,
        )
        validate_database(DATABASE_PATH)

        if processor_log.exists():
            shutil.copy2(processor_log, UPDATE_LOG_PATH)
        else:
            logging.warning("Processor log does not exist: %s", processor_log)

    except (OSError, subprocess.CalledProcessError, RuntimeError) as error:
        logging.error("Update failed: %s", error)
        if DATABASE_BACKUP_PATH.exists():
            shutil.copy2(DATABASE_BACKUP_PATH, DATABASE_PATH)
            logging.info("Restored database from %s", DATABASE_BACKUP_PATH)
        return 1

    logging.info("Update completed successfully")
    return 0


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )

    parser = argparse.ArgumentParser()
    parser.add_argument(
        "-d",
        "--downloader-path",
        "--downloader_path",
        dest="downloader_path",
        required=True,
    )
    parser.add_argument(
        "-p",
        "--processor-path",
        "--processor_path",
        dest="processor_path",
        required=True,
    )
    args = parser.parse_args()
    sys.exit(main(args))
