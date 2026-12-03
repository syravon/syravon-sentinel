import argparse,json
from .scanner import scan
def main():
    p=argparse.ArgumentParser(prog="sentinel",description="Syravon Sentinel passive assessment CLI")
    sub=p.add_subparsers(dest="command",required=True)
    s=sub.add_parser("scan");s.add_argument("url");s.add_argument("--allow-host",required=True)
    s.add_argument("--output",default="sentinel-report.json")
    a=p.parse_args()
    if a.command=="scan":
        result=scan(a.url,[a.allow_host])
        with open(a.output,"w") as f:json.dump(result,f,indent=2)
        print(f"Report saved to {a.output}")
        print(f"Status: {result['status_code']} | Findings: {len(result['findings'])}")
if __name__=="__main__":main()
