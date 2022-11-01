#!/usr/bin/python3

import subprocess
import argparse
import pathlib

SCRIPT_PATH = pathlib.Path(__file__).parent.resolve()

def main(args):
    dl_path = pathlib.Path(args.downloader_path)
    proc_path = pathlib.Path(args.processor_path)
    subprocess.call(f"{(dl_path / 'spec_downloader.py').resolve()} -l scas_list.txt --latest".split())
    subprocess.call(f"{(proc_path / 'zip2database.py').resolve()} -f {dl_path.resolve()}".split())
    subprocess.call(f"cp {(proc_path / 'scas.db').resolve()} {SCRIPT_PATH}".split())
    subprocess.call(f"cp {(proc_path / 'update.log').resolve()} {SCRIPT_PATH}".split())
    
if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('-d', '--downloader_path', type=str, required=True)
    parser.add_argument('-p', '--processor_path', type=str, required=True)
    args = parser.parse_args()
    main(args)