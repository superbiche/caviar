# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Michel Tomas
"""Real packaged server + socket client, never a workstation unit or live store."""
import hashlib
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile

from caviar_redact import Client, Pool, IncidentWriter
from scripts.serve_harness import ServeHarness


class RealServeTests(unittest.TestCase):
    def test_real_activation_health_redaction_and_reuse(self):
        with ServeHarness() as harness, Client.from_socket(harness.socket_path) as client:
            began=time.monotonic()
            self.assertEqual(client.health()["rules"],"redact-v7")
            self.assertLess(time.monotonic()-began,2)
            generation=client.generation
            value=hashlib.sha256(b"caviar-real-socket-witness").hexdigest()[:40]
            text="Authorization: Bearer "+value
            result,hits=client.string(text)
            self.assertNotEqual(result,text)
            self.assertEqual(len(hits),1)
            self.assertEqual(client.generation,generation)
            self.assertEqual(client.string(result),(result,[]))
            with tempfile.TemporaryDirectory() as root, IncidentWriter(consumer="test",instance="real",trust_domain="scratch",directory=Path(root)/"sink") as writer:
                outcome=client.filter_or_original(text,writer=writer,store_source="scratch",subject="record",exposure="local_only")
                self.assertEqual(outcome.status,"redacted")
                self.assertEqual(len(outcome.incidents),1)
                self.assertEqual(outcome.incidents[0].status,"queued")

    def test_real_profiles_are_separate_and_findings_follow_subset(self):
        from caviar_redact import expected_rule_profile
        with ServeHarness(key=bytes(range(32))) as harness:
            with Client.from_socket(harness.socket_path) as full, Client.from_socket(harness.socket_path, rule_profile="fast-1") as fast:
                fast.health()
                self.assertNotEqual(expected_rule_profile("full-1"), expected_rule_profile("fast-1"))
                generic="Authorization: Bearer "+hashlib.sha256(b"fast-profile-omission").hexdigest()
                self.assertNotEqual(full.string(generic)[0],generic)
                self.assertEqual(fast.string(generic),(generic,[]))
                shaped="lbx1"+"_"+hashlib.sha256(b"fast-profile-retained").hexdigest()
                self.assertEqual(full.string(shaped),fast.string(shaped))
                payload={"password":"ordinaryidentifier","secret":123456789,"nested":{"default":shaped}}
                result,hits=fast.value(payload)
                self.assertEqual(result["password"],payload["password"])
                self.assertEqual(result["secret"],payload["secret"])
                self.assertEqual(hits,[{"rule":"liaison-letterbox-token","count":1}])
                with tempfile.TemporaryDirectory() as root, IncidentWriter(consumer="test",instance="profiles",trust_domain="scratch",directory=Path(root)/"sink") as writer:
                    original=writer.emit
                    records=[]
                    def record(**metadata): records.append(metadata); return original(**metadata)
                    writer.emit=record
                    outcome=fast.filter_or_original(shaped,writer=writer)
                    self.assertEqual(outcome.status,"redacted")
                    self.assertEqual(records[0]["rule_profile"],expected_rule_profile("fast-1"))

    def test_fast_assignment_observation_and_structural_boundary(self):
        import hmac
        from caviar_redact import expected_rule_profile
        from caviar_redact.incidents import Delivery
        class Capture:
            def __init__(self): self.records = []
            def emit(self, **metadata):
                self.records.append(metadata)
                return Delivery("00000000-0000-4000-8000-000000000001", "queued")
        material = bytes(range(32))
        body = hashlib.sha256(b"caviar-fast-assignment-socket-witness").hexdigest()
        text = "CAVIAR_API_TOKEN=" + body
        writer = Capture()
        with ServeHarness(key=material) as harness, Client.from_socket(harness.socket_path, rule_profile="fast-1") as fast:
            outcome = fast.filter_or_original(text, writer=writer, exposure="local_only")
            self.assertEqual(outcome.status, "redacted")
            self.assertTrue(outcome.content != text, "assignment must be rewritten")
            self.assertEqual(outcome.hits, [{"rule": "env-secret-assignment", "count": 1}])
            self.assertEqual(len(writer.records), 1)
            event = writer.records[0]
            self.assertEqual(event["rule"], "env-secret-assignment")
            self.assertEqual(event["fingerprint"], "hmac-sha256:v1:" + hmac.new(material, body.encode(), hashlib.sha256).hexdigest())
            self.assertEqual(event["rule_profile"], expected_rule_profile("fast-1"))
            self.assertEqual(event["priority"], 2)
            kept, hits = fast.value({"token": body})
            self.assertTrue(kept["token"] == body, "structural receiver must remain omitted")
            self.assertEqual(hits, [])

    def test_two_independent_socket_clients(self):
        with ServeHarness() as harness:
            def call(i):
                with Client.from_socket(harness.socket_path) as client:
                    result,hits=client.string("ordinary sentence "+str(i))
                    return result,hits
            with ThreadPoolExecutor(max_workers=2) as pool:
                results=list(pool.map(call,range(4)))
            self.assertEqual(len(results),4)
            self.assertTrue(all(not hits for _,hits in results))

    def test_python_socket_pool(self):
        with ServeHarness() as harness, Pool.from_socket(harness.socket_path, size=2) as pool:
            with ThreadPoolExecutor(max_workers=2) as executor:
                results = list(executor.map(pool.string, ["ordinary pooled sentence"] * 4))
            self.assertEqual(results, [("ordinary pooled sentence", [])] * 4)

    def test_node_socket_client_and_pool(self):
        import subprocess
        root = Path(__file__).resolve().parents[1]
        with ServeHarness(key=bytes(range(32))) as harness:
            run = subprocess.run(["node", str(root / "node/test/socket.mjs"), harness.socket_path],
                                 cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 timeout=10)
        self.assertEqual(run.returncode, 0, "Node socket vectors failed; see bounded child output")
        self.assertIn(b"socket vectors: PASS", run.stdout)

    def test_python_and_node_writers_share_one_spool(self):
        import json
        import os
        import subprocess
        root=Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory(prefix="caviar-shared-",dir="/tmp") as work:
            sink=Path(work)/"sink"
            code="""
import {pathToFileURL} from 'node:url';
import {setTimeout as delay} from 'node:timers/promises';
const {IncidentWriter}=await import(pathToFileURL(process.env.CAVIAR_NODE_PACKAGE+'/lib/index.js'));
const writer=new IncidentWriter({consumer:'test',instance:'node-interop',trustDomain:'scratch',directory:process.env.CAVIAR_TEST_SPOOL});
const receipt=writer.emit({kind:'redaction_failed',failureClass:1,priority:1,code:'unavailable'});
const until=performance.now()+2000;
while(writer.health.written+writer.health.failed<1 && performance.now()<until) await delay(5);
await writer.close();
if(writer.health.written!==1 || receipt.status!=='queued') process.exitCode=1;
"""
            with IncidentWriter(consumer="test",instance="python-interop",trust_domain="scratch",directory=sink) as writer:
                proc=subprocess.Popen(["node","--input-type=module","-e",code],cwd=root,
                    env=dict(os.environ,CAVIAR_NODE_PACKAGE=str(root/"node"),CAVIAR_TEST_SPOOL=str(sink)),
                    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                try:
                    receipt=writer.emit(kind="redaction_failed",failure_class=1,priority=1,code="unavailable")
                    self.assertEqual(proc.wait(timeout=5),0,"Node shared-spool helper failed")
                    until=time.monotonic()+1
                    while writer.health["written"]+writer.health["failed"]<1 and time.monotonic()<until:time.sleep(.005)
                    self.assertEqual(writer.health,{"written":1,"failed":0})
                finally:
                    if proc.poll() is None:proc.kill()
                    proc.wait()
            lines=[json.loads(line) for line in (sink/"events.open.jsonl").read_bytes().splitlines()]
            self.assertEqual(len(lines),2)
            self.assertEqual({line["data"]["instance"] for line in lines},{"python-interop","node-interop"})
            self.assertIn(receipt.event_id,{line["id"] for line in lines})
            self.assertEqual({file.name for file in sink.iterdir()},{".append.lock","events.open.jsonl"})

    def test_executed_then_reply_dropped_is_not_replayed(self):
        import socket
        import threading
        from caviar_redact.client import _decode, _encode
        from caviar_redact import CaviarError
        import struct
        def receive(peer):
            def read(n):
                parts = bytearray()
                while len(parts) < n:
                    data = peer.recv(n-len(parts))
                    if not data:
                        raise RuntimeError("scratch peer disconnected")
                    parts.extend(data)
                return bytes(parts)
            size = struct.unpack(">Q", read(8))[0]
            if not 0 < size <= 8 << 20:
                raise RuntimeError("scratch frame bound")
            return _decode(read(size))
        with ServeHarness() as harness, tempfile.TemporaryDirectory(prefix="caviar-drop-", dir="/tmp") as root:
            path = str(Path(root)/"proxy.sock")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(path)
            Path(path).chmod(0o600)
            listener.listen(1)
            receipt = []
            def proxy():
                with listener, listener.accept()[0] as caller, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as upstream:
                    caller.settimeout(3)
                    upstream.settimeout(3)
                    upstream.connect(harness.socket_path)
                    upstream.sendall(_encode(receive(caller)))
                    caller.sendall(_encode(receive(upstream)))
                    request = receive(caller)
                    upstream.sendall(_encode(request))
                    result = receive(upstream)
                    receipt.append((request["id"], result["kind"], sum(h["count"] for h in result["hits"])))
                    # The server executed; deliberately drop its complete reply before client sees it.
            worker = threading.Thread(target=proxy, daemon=True)
            worker.start()
            with Client.from_socket(path, timeout=2) as client:
                witness = "Authorization: Bearer "+hashlib.sha256(b"caviar-drop-reply-witness").hexdigest()[:40]
                with self.assertRaises(CaviarError) as caught:
                    client.string(witness)
                self.assertEqual(caught.exception.code, "worker_failure")
            worker.join(3)
            self.assertFalse(worker.is_alive())
            self.assertEqual(receipt, [("1", "result", 1)])

    def test_21_process_route_burst(self):
        # Concurrent independent clients model the observed harness population, not live routes.
        with ServeHarness() as harness:
            def operation(i):
                with Client.from_socket(harness.socket_path, timeout=3) as client:
                    start = time.monotonic()
                    client.health()
                    result = client.string("ordinary burst sentence "+str(i))
                    return result, time.monotonic()-start
            with ThreadPoolExecutor(max_workers=21) as pool:
                output=list(pool.map(operation, range(21)))
            self.assertTrue(all(result == ("ordinary burst sentence "+str(i), []) for i,(result,_) in enumerate(output)))
            self.assertLess(max(elapsed for _,elapsed in output), 3)

    def test_deadline_kills_only_stalled_scratch_worker_then_replaces(self):
        import os
        import signal
        from caviar_redact import CaviarError
        with ServeHarness() as harness, Client.from_socket(harness.socket_path, timeout=.2) as client:
            client.health()
            parent=harness.process.pid
            def children():
                return sorted({int(pid) for path in Path(f"/proc/{parent}/task").glob("*/children")
                               for pid in path.read_text().split()})
            pids=children()
            self.assertEqual(len(pids),2)
            handles=[]
            try:
                for pid in pids:
                    self.assertEqual(os.readlink(f"/proc/{pid}/exe"),harness.binary)
                    handle=os.pidfd_open(pid)
                    handles.append(handle)
                    signal.pidfd_send_signal(handle,signal.SIGSTOP)
                with self.assertRaises(CaviarError) as caught:
                    client.string("ordinary stalled call")
                self.assertEqual(caught.exception.code,"deadline")
            finally:
                for handle in handles:
                    try:
                        signal.pidfd_send_signal(handle,signal.SIGCONT)
                    except ProcessLookupError:
                        pass
                    os.close(handle)
            for _ in range(2):
                cutoff=time.monotonic()+3
                while True:
                    try:
                        actual=client.string("ordinary after replacement")
                        break
                    except CaviarError as error:
                        if error.code!="unavailable" or time.monotonic()>=cutoff:raise
                        time.sleep(.01) # known pre-execution refusal, never replay a submitted call
                self.assertEqual(actual,("ordinary after replacement",[]))
            cutoff=time.monotonic()+3
            while time.monotonic()<cutoff:
                current=children()
                if len(current)==2 and len(set(pids)-set(current))==1:break
                time.sleep(.01) # replacement is supervisor-owned, not filter-triggered
            self.assertEqual(len(current),2)
            self.assertEqual(len(set(pids)-set(current)),1)

    def test_exact_fingerprint_bytes_across_text_and_value(self):
        import hmac
        import json
        from caviar_redact.incidents import Delivery
        class Capture:
            def __init__(self):
                self.records=[]
            def emit(self,**data):
                self.records.append(data)
                return Delivery("scratch-vector","queued")
        key=bytes(range(32))
        escaped='F1x9"Q7\\z4suffix'
        numeric=123456789012345678901234567890
        encoded=json.dumps(escaped,separators=(',',':'))
        cases=[("text",'{"password":'+str(numeric)+'}',str(numeric)),
               ("value",{"password":numeric},str(numeric)),
               ("text",'{"password":'+encoded+'}',encoded[1:-1]),
               ("value",{"password":escaped},escaped),
               ("value",{"password":1.23456789e-9},"1.23456789e-09")]
        with ServeHarness(key=key) as harness, Client.from_socket(harness.socket_path) as client:
            for mode,value,bytes_to_hash in cases:
                writer=Capture()
                outcome=client.filter_or_original(value,mode=mode,writer=writer)
                self.assertEqual(outcome.status,"redacted")
                self.assertEqual(len(writer.records),1)
                expected="hmac-sha256:v1:"+hmac.new(key,bytes_to_hash.encode(),hashlib.sha256).hexdigest()
                self.assertEqual(writer.records[0]["fingerprint"],expected)
                self.assertNotIn("value",writer.records[0])

    def test_all_disconnected_workers_recover_without_filter_trigger(self):
        import os,signal,socket,struct,uuid
        from caviar_redact import expected_identity,expected_rule_profile,CaviarError
        from caviar_redact.client import _encode,_decode
        def receive(peer):
            def exact(n):
                b=bytearray()
                while len(b)<n:
                    part=peer.recv(n-len(b))
                    if not part:raise RuntimeError('scratch EOF')
                    b.extend(part)
                return bytes(b)
            n=struct.unpack('>Q',exact(8))[0]
            if n>16384:raise RuntimeError('scratch control bound')
            return _decode(exact(n))
        for workers in (1,2):
            with self.subTest(workers=workers),ServeHarness(workers=workers) as harness:
                with Client.from_socket(harness.socket_path) as c:c.health()
                def children():
                    return sorted({int(p) for q in Path(f'/proc/{harness.process.pid}/task').glob('*/children') for p in q.read_text().split()})
                pids=children();self.assertEqual(len(pids),workers);handles=[];peers=[]
                try:
                    for pid in pids:
                        self.assertEqual(os.readlink(f'/proc/{pid}/exe'),harness.binary)
                        h=os.pidfd_open(pid);handles.append(h);signal.pidfd_send_signal(h,signal.SIGSTOP)
                    for _ in range(workers):
                        peer=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);peer.settimeout(3);peer.connect(harness.socket_path);peers.append(peer)
                        cid=uuid.uuid4().hex
                        peer.sendall(_encode({'kind':'init','profile':'egress-socket-1','connection':cid,'identity':dict(expected_identity()),'rule_profile':dict(expected_rule_profile())}))
                        ready=receive(peer)
                        peer.sendall(_encode({'kind':'filter','connection':cid,'generation':ready['generation'],'id':'1','budget_ms':3000,'mode':'text','text':'ordinary '*10000}))
                    time.sleep(.03)
                    for peer in peers:peer.close()
                    cutoff=time.monotonic()+3
                    # No filter or health call triggers replacement: supervision owns it.
                    while time.monotonic()<cutoff:
                        current=children()
                        if len(current)==workers and not(set(current)&set(pids)):break
                        time.sleep(.01)
                    self.assertEqual(len(children()),workers)
                    self.assertFalse(set(children())&set(pids),'all lost workers must respawn independently')
                    with Client.from_socket(harness.socket_path) as c:
                        cutoff=time.monotonic()+3
                        while True:
                            try:
                                self.assertEqual(c.string('ordinary after all disconnects'),('ordinary after all disconnects',[]));break
                            except CaviarError as error:
                                if error.code!='unavailable' or time.monotonic()>=cutoff:raise
                                time.sleep(.01)
                finally:
                    for peer in peers:peer.close()
                    for h in handles:
                        try:signal.pidfd_send_signal(h,signal.SIGCONT)
                        except ProcessLookupError:pass
                        os.close(h)

    def test_near_cap_html_and_unicode_do_not_poison_worker(self):
        from caviar_redact import CaviarError,max_value_bytes
        with ServeHarness(workers=1) as harness,Client.from_socket(harness.socket_path,timeout=8) as c:
            c.health()
            for token in ('<>&','\u2028\u2029'):
                text=token*(max_value_bytes()//len(token.encode())-128)
                actual,hits=c.string(text)
                self.assertTrue(actual==text,'benign near-cap content changed');self.assertEqual(hits,[])
                self.assertEqual(c.string('ordinary after near cap'),('ordinary after near cap',[]))
            from caviar_redact.incidents import Delivery
            class Capture:
                def emit(self,**metadata):return Delivery(None,'queued')
            result=c.filter_or_original('x'*(2<<20),writer=Capture())
            self.assertEqual(result.error,'request_too_large')
            self.assertEqual(c.string('ordinary after local cap refusal'),('ordinary after local cap refusal',[]))
