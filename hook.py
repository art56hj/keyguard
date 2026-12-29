"""Invoke via pre-commit; fails closed if secrets are found or scan truncated."""
import argparse,json
from scanner import git_scan
def main():
    p=argparse.ArgumentParser();p.add_argument("--history",action="store_true");p.add_argument("--repo",default=".");args=p.parse_args()
    try:r=git_scan(args.repo,args.history)
    except ValueError as e:print(str(e));return 2
    print(json.dumps(r,indent=2))
    return 1 if r["exposed_secret_candidates"] or r["truncated"] else 0
if __name__=="__main__":raise SystemExit(main())
