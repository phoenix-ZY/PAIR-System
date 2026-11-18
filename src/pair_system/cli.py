import argparse
import json

def main():
    parser=argparse.ArgumentParser(description='PAIR-System development pipeline')
    sub=parser.add_subparsers(dest='command',required=True)
    p=sub.add_parser('evaluate',help='Reproduce a single-host program-held-out baseline')
    p.add_argument('--features',required=True);p.add_argument('--audit',required=True)
    p.add_argument('--output',required=True);p.add_argument('--host',choices=['SPR','ICX','SKX'],default='SPR')
    args=parser.parse_args()
    if args.command=='evaluate':
        from .evaluate import evaluate
        print(json.dumps(evaluate(args.features,args.audit,args.output,args.host),indent=2))

if __name__=='__main__':main()
