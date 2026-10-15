#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Michel Tomas
"""Keyed full-1 socket oracle/P4 campaign; metadata-only evidence, scratch service."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import random
import statistics
import sys
import time

from caviar_redact import Client, CaviarError, expected_identity
from binding_artifacts import FILES
from campaign_inputs import materialize, generate
from serve_harness import ServeHarness
from fast_profile_oracle import fast_oracle

ROOT = Path(__file__).resolve().parents[1]


def run(args):
    if sys.implementation.name != 'cpython' or sys.version_info[:2] != (3,14):
        raise ValueError('canonical CPython 3.14 required')
    package=Path(sys.modules['caviar_redact'].__file__).resolve().parent
    if not args.source_probe and not package.is_relative_to(ROOT/'tmp/delivery-work/installed'):
        raise ValueError('installed binding required')
    pins=json.loads((ROOT/'docs/UPSTREAM.json').read_text())
    reference=ROOT/'tmp/fixtures/redact-v7-reference.py'
    raw=(ROOT/pins['corpus_fixture']).read_bytes()
    assert hashlib.sha256(raw).hexdigest()==pins['corpus_sha256']
    assert hashlib.sha256(reference.read_bytes()).hexdigest()==pins['reference_sha256']
    spec=importlib.util.spec_from_file_location('caviar_socket_oracle',reference)
    module=importlib.util.module_from_spec(spec)
    sys.modules[spec.name]=module
    spec.loader.exec_module(module)
    key=bytes(range(32))  # synthetic campaign key, never a managed credential
    oracle=module.Redactor(key=key) if args.profile=="full-1" else fast_oracle(module,key)
    cases=0
    result={'scope':'source-probe' if args.source_probe else 'installed','transport':'egress-socket-1','profile':args.profile,
            'python':platform.python_version(),'identity':dict(expected_identity()),'reference_sha256':pins['reference_sha256'],
            'corpus_sha256':pins['corpus_sha256'],'artifact_hashes':{n:hashlib.sha256((package/n).read_bytes()).hexdigest() for n in FILES},
            'fast_oracle_sha256':hashlib.sha256((ROOT/'scripts/fast_profile_oracle.py').read_bytes()).hexdigest(),
            'generator_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'samples_per_row':args.samples,
            'warmups':1,'mismatches':[],'p4_rows':[],'load_before':list(os.getloadavg())}
    with ServeHarness(key=key) as service, Client.from_socket(service.socket_path, rule_profile=args.profile) as client:
        started=time.monotonic()
        client.health()
        result['cold_ready_ms']=(time.monotonic()-started)*1000
        assert result['cold_ready_ms']<=2000,'cold ready over hard bound'
        for line in raw.splitlines():
            seed=json.loads(line)
            text=materialize(seed)
            modes=[('text',text)]+([('value',json.loads(text))] if seed.get('structured') else [])
            for mode,value in modes:
                expected=oracle.string(value) if mode=='text' else oracle.json_value(value)
                call=client.string if mode=='text' else client.value
                label={'id':seed['id'],'mode':mode,'keyed':True}
                actual=call(value)
                cases+=1
                if actual!=expected:
                    result['mismatches'].append(label)
                    break
                if seed['tier']=='perf' and args.samples:
                    if call(value)!=expected:
                        raise ValueError('socket warmup mismatch; values withheld')
                    samples=[]
                    for _ in range(args.samples):
                        before=time.perf_counter_ns()
                        output=call(value)
                        samples.append((time.perf_counter_ns()-before)/1e6)
                        if output!=expected:
                            raise ValueError('socket timed mismatch; values withheld')
                    median=statistics.median(samples)
                    result['p4_rows'].append(dict(label,samples_ms=samples,median_ms=median,
                                                 max_ms=seed['max_ms'],ratio=median/seed['max_ms']))
            if result['mismatches']:
                break
        if args.differential and not result['mismatches']:
            rng=random.Random(0xCA6106)
            corpus_inputs=[row['input'] for line in raw.splitlines() for row in (json.loads(line),)
                           if row['tier']=='rules' and 'input' in row and len(row['input'].encode())<=65536-4096]
            assert corpus_inputs
            stream=hashlib.sha256()
            comparisons=0
            for i in range(10000):
                text=generate(rng,i,corpus_inputs)
                value={'ordinary':[text,None,i],'nested':{'token':text}}
                stream.update(json.dumps([i,text,value],ensure_ascii=True,separators=(',',':')).encode()+b'\n')
                for mode,data in (('text',text),('value',value)):
                    try:
                        expected=oracle.string(data) if mode=='text' else oracle.json_value(data)
                    except module.RedactDepthError:
                        expected='core_failure'
                    try:
                        actual=client.string(data) if mode=='text' else client.value(data)
                    except CaviarError as error:
                        actual=error.code
                    comparisons+=1
                    if actual!=expected:
                        result['mismatches'].append({'case':i,'mode':mode,'keyed':True})
                        break
                if result['mismatches']:
                    break
            result['differential']={'seed':0xCA6106,'cases':comparisons//2,'comparisons':comparisons,'input_sha256':stream.hexdigest()}
    result.update(cases=cases,load_after=list(os.getloadavg()))
    result['over_budget']=[{k:row[k] for k in ('id','mode','ratio')} for row in result['p4_rows'] if row['ratio']>1]
    result['worst_ratio']=max((row['ratio'] for row in result['p4_rows']),default=None)
    Path(args.output).write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({k:result[k] for k in ('scope','cases','mismatches','cold_ready_ms','worst_ratio','over_budget')}))
    assert cases==pins['corpus_counts']['parity_cases']//2 and not result['mismatches'] and not result['over_budget']
    if args.differential:
        assert result['differential']['comparisons']==20000
    if args.samples:
        assert len(result['p4_rows'])==pins['corpus_counts']['p4_rows']//2

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--differential',action='store_true')
    parser.add_argument('--profile',choices=('full-1','fast-1'),default='full-1')
    parser.add_argument('--source-probe',action='store_true')
    parser.add_argument('--samples',type=int,choices=(0,30),default=30)
    parser.add_argument('--output',required=True)
    run(parser.parse_args())
