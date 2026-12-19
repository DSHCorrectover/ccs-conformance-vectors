#!/usr/bin/env python3
"""血缘隔离审计（程序化固化版）: 22.9万母体 vs ccs20k 20k 训练件, 交集必须=0"""
import json, gzip, hashlib, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]  # my-project 根
ccs=[json.loads(l) for l in open(ROOT/'data-factory/zenodo-frozen-21405255/ccs20k.jsonl')]
ccs_ids={d['trace_id'] for d in ccs}
ccs_content={hashlib.sha256(json.dumps(d,sort_keys=True,ensure_ascii=False).encode()).hexdigest() for d in ccs}
real=[]
with gzip.open(ROOT/'data-factory/zenodo-frozen-21405255/atlas-servers.jsonl.gz','rt') as f:
    for l in f: real.append(json.loads(l))
real_ids={d.get('server_id') or d.get('slug') or hashlib.sha256(json.dumps(d,sort_keys=True,ensure_ascii=False).encode()).hexdigest() for d in real}
real_content={hashlib.sha256(json.dumps(d,sort_keys=True,ensure_ascii=False).encode()).hexdigest() for d in real}
id_overlap=ccs_ids & real_ids; content_overlap=ccs_content & real_content
print(f'母体={len(real)} 训练件={len(ccs)} ID交集={len(id_overlap)} 内容交集={len(content_overlap)}')
ok = len(id_overlap)==0 and len(content_overlap)==0
print('BLOODLINE:', 'PASS (0 重叠, 训练件与母体无血缘)' if ok else 'FAIL')
sys.exit(0 if ok else 1)
