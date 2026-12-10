"""Reuse the Cisco LAB comparator; no raw configuration is persisted or printed."""
import argparse
from contextlib import redirect_stdout
import csv
from pathlib import Path
import runpy
import sys

OUT=Path(__file__).resolve().parent
ROOT=OUT.parent
sys.path.insert(0,str(ROOT/'routeur'))


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('directory',nargs='?',type=Path,default=Path.home()/'Downloads')
    args=parser.parse_args()
    module=runpy.run_path(str(ROOT/'routeur/docs/phase_show_evidence/compare_labs.py'))
    with (OUT/'cisco_comparison.csv').open('w',encoding='utf-8-sig',newline='') as detail:
        with (OUT/'cisco_comparison.log').open('w',encoding='utf-8') as log,redirect_stdout(log):
            status=module['compare'](args.directory,detail)
    assert status==0,'Cisco baseline difference: inspect the existing comparator output'
    with (OUT/'cisco_comparison.csv').open(encoding='utf-8-sig') as source:
        count=sum(1 for _ in csv.DictReader(source))
    print('Cisco comparison:',count,'verdict/applicability pairs; no difference')


if __name__=='__main__':main()
