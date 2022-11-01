#!/usr/bin/python3

import subprocess
import argparse
import pathlib

SCRIPT_PATH = pathlib.Path(__file__).parent.resolve()

def main(args):
    subprocess.call(f"{args.downloader_path}/spec_downloader.py -l scas_list.txt --latest")
    subprocess.call(f"{args.processor_path}/zip2database.py -f {args.downloader_path}")
    subprocess.call(f"cp {args.processor_path}/scas.db {SCRIPT_PATH}/")
    subprocess.call(f"cp {args.processor_path}/udpate.log {SCRIPT_PATH}/")
    
if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('-d', '--downloader_path', type=str, required=True)
    parser.add_argument('-p', '--processor_path', type=str, required=True)
    args = parser.parse_args()
    main(args)