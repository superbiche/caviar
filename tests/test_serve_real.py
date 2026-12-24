# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Michel Tomas
"""Real packaged server + socket client, never a workstation unit or live store."""
import hashlib
import time
import unittest
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile

from caviar_redact import CaviarError, Client, Pool, IncidentWriter
from scripts.serve_harness import ServeHarness


@contextmanager
def ready_service():
    """A harness whose service answers, however slowly the host starts it.

    A health call fails while the socket does not listen yet and when a cold
    start outlasts its 3 s cap. The service exits when its start outlasts its own
    2 s limit: like a deployment, start it again. The guard stops a hung test."""
    guard=time.monotonic()+60
    while True:
        with ServeHarness() as harness:
            ready=False
            while not ready and harness.process.poll() is None:
                try:
                    with Client.from_socket(harness.socket_path) as client:client.health()
                    ready=True
                except CaviarError as error:
                    if error.code!="unavailable" or time.monotonic()>=guard:raise
                    time.sleep(.01)
            if ready:
                yield harness
                return
        if time.monotonic()>=guard:raise RuntimeError("scratch service does not start")


class RealServeTests(unittest.TestCase):
    def test_real_activation_health_redaction_and_reuse(self):
        with ServeHarness() as harness, Client.from_socket(harness.socket_path) as client:
            began=time.monotonic()
            self.assertEqual(client.health()["rules"],"redact-v10")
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

    def test_real_policy_burst_emits_one_final_marker_before_63_observations(self):
        from caviar_redact import Delivery
        class Capture:
            def __init__(self):self.records=[]
            def emit(self,**metadata):
                self.records.append(metadata)
                return Delivery(None,"queued")
        text=" ".join("lbx1"+"_"+hashlib.sha256(("policy-burst-"+str(i)).encode()).hexdigest() for i in range(70))
        with ServeHarness() as harness:
            for profile in ("full-1","fast-1"):
                writer=Capture()
                with Client.from_socket(harness.socket_path,rule_profile=profile) as client:
                    result=client.filter_or_original(text,writer=writer)
                self.assertEqual(result.status,"redacted")
                self.assertEqual(len(writer.records),64)
                self.assertEqual(writer.records[0]["kind"],"metadata_incomplete")
                self.assertEqual(writer.records[0]["count"],7)
                self.assertEqual(writer.records[0]["findings_omitted"],7)
                self.assertTrue(all(r["kind"]=="secret_observed" for r in writer.records[1:]))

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
            # The Node sink reaps its append helper after 100 ms and reports that
            # record failed, never retried, whether or not it reached the spool
            # (docs/INCIDENTS.md). A loaded host makes that common (#2512), so the
            # Node side emits until one record is reported written, and prints the
            # ids it emitted. A failure reported sooner than 100 ms after emit was
            # called cannot be the reap (its timer starts when the helper spawns,
            # after emit posted the record): it is a helper error and fails the
            # test. An emit
            # refused because its 10 ms metadata snapshot ran late is presented
            # again. Its guard and the waits below only stop a hung test.
            code="""
import {pathToFileURL} from 'node:url';
import {setTimeout as delay} from 'node:timers/promises';
const {IncidentWriter}=await import(pathToFileURL(process.env.CAVIAR_NODE_PACKAGE+'/lib/index.js'));
const writer=new IncidentWriter({consumer:'test',instance:'node-interop',trustDomain:'scratch',directory:process.env.CAVIAR_TEST_SPOOL});
const emitted=[];let written=null,failedEarly=null;
for(const guard=performance.now()+60000;written===null&&failedEarly===null&&performance.now()<guard;){
  const before=writer.health.written,settled=writer.health.written+writer.health.failed+1;
  const presented=performance.now();
  const receipt=writer.emit({kind:'redaction_failed',failureClass:1,priority:1,code:'unavailable'});
  if(receipt.status!=='queued'){await delay(5);continue;}
  emitted.push(receipt.eventId);
  while(writer.health.written+writer.health.failed<settled&&performance.now()<guard)await delay(5);
  if(writer.health.written>before)written=receipt.eventId;
  else if(writer.health.written+writer.health.failed>=settled&&performance.now()-presented<100)failedEarly=receipt.eventId;
}
await writer.close();
console.log(JSON.stringify({written,emitted,failedEarly}));
if(written===null)process.exitCode=1;
"""
            with IncidentWriter(consumer="test",instance="python-interop",trust_domain="scratch",directory=sink) as writer:
                proc=subprocess.Popen(["node","--input-type=module","-e",code],cwd=root,
                    env=dict(os.environ,CAVIAR_NODE_PACKAGE=str(root/"node"),CAVIAR_TEST_SPOOL=str(sink)),
                    stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
                try:
                    receipt=writer.emit(kind="redaction_failed",failure_class=1,priority=1,code="unavailable")
                    output,_=proc.communicate(timeout=90)
                    self.assertEqual(proc.returncode,0,"Node shared-spool helper failed")
                    guard=time.monotonic()+60
                    while writer.health["written"]+writer.health["failed"]<1 and time.monotonic()<guard:time.sleep(.005)
                    self.assertEqual(writer.health,{"written":1,"failed":0})
                finally:
                    if proc.poll() is None:proc.kill()
                    proc.wait()
            node=json.loads(output)
            lines=[json.loads(line) for line in (sink/"events.open.jsonl").read_bytes().splitlines()]
            ids=[line["id"] for line in lines]
            # Each record at most once; the Python one and the Node one reported
            # written are there. A reaped Node attempt may have left its record.
            self.assertEqual(len(ids),len(set(ids)))
            self.assertIn(receipt.event_id,ids)
            self.assertIn(node["written"],ids)
            self.assertLessEqual(set(ids),{receipt.event_id,*node["emitted"]})
            self.assertEqual({line["data"]["instance"] for line in lines},{"python-interop","node-interop"})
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
        # Only the stalled call has a short deadline. The guards below stop a hung
        # test; no other step is timed, since a loaded host delays them all (#2394).
        with ready_service() as harness, Client.from_socket(harness.socket_path) as client:
            client.string("ordinary before the stall")
            parent=harness.process.pid
            def children():
                return sorted({int(pid) for path in Path(f"/proc/{parent}/task").glob("*/children")
                               for pid in path.read_text().split()})
            def stopped(pid):
                return all(path.read_text().rpartition(")")[2].split()[0]=="T"
                           for path in Path(f"/proc/{pid}/task").glob("*/stat"))
            pids=children()
            self.assertEqual(len(pids),2)
            handles=[]
            try:
                for pid in pids:
                    self.assertEqual(os.readlink(f"/proc/{pid}/exe"),harness.binary)
                    handle=os.pidfd_open(pid)
                    handles.append(handle)
                    signal.pidfd_send_signal(handle,signal.SIGSTOP)
                # A stop takes effect when the worker is next scheduled. Until
                # then it can still answer, and the call would rightly succeed.
                guard=time.monotonic()+60
                while not all(map(stopped,pids)) and time.monotonic()<guard:time.sleep(.001)
                self.assertTrue(all(map(stopped,pids)),"workers did not stop")
                began=time.monotonic()
                with self.assertRaises(CaviarError) as caught:
                    client.string("ordinary stalled call",deadline=began+2)
                self.assertEqual(caught.exception.code,"deadline")
                # The server reports its own 5 s execution cap with the same code.
                self.assertLess(time.monotonic()-began,5,"the call's deadline did not end it")
                # The server's budget starts when it reads the request, so it can
                # end after the client's. Resumed before that, the worker would
                # answer in time and rightly be kept.
                guard=time.monotonic()+60
                while not set(pids)-set(children()) and time.monotonic()<guard:time.sleep(.001)
                self.assertEqual(len(set(pids)-set(children())),1,"not exactly one stalled worker killed")
            finally:
                for handle in handles:
                    try:
                        signal.pidfd_send_signal(handle,signal.SIGCONT)
                    except ProcessLookupError:
                        pass
                    os.close(handle)
            for _ in range(2):
                # A resumed live sibling is already available: no caller retry.
                actual=client.string("ordinary after replacement")
                self.assertEqual(actual,("ordinary after replacement",[]))
            guard=time.monotonic()+60
            while time.monotonic()<guard:
                current=children()
                if len(current)==2 and len(set(pids)-set(current))==1:break
                time.sleep(.01) # replacement is supervisor-owned, not filter-triggered
            self.assertEqual(len(current),2)
            self.assertEqual(len(set(pids)-set(current)),1)

    def test_recovery_window_is_bounded_and_live_sibling_never_refuses(self):
        import os,signal
        for count in (1,2):
            with self.subTest(workers=count),ServeHarness(workers=count) as harness:
                with Client.from_socket(harness.socket_path) as c:c.health()
                parent=harness.process.pid
                children=lambda: sorted({int(pid) for path in Path(f"/proc/{parent}/task").glob("*/children") for pid in path.read_text().split()})
                old=children();self.assertEqual(len(old),count)
                self.assertEqual(os.readlink(f"/proc/{old[0]}/exe"),harness.binary)
                handle=os.pidfd_open(old[0])
                try:
                    signal.pidfd_send_signal(handle,signal.SIGKILL)
                    reaped_by=time.monotonic()+.2
                    while Path(f"/proc/{old[0]}").exists() and time.monotonic()<reaped_by:time.sleep(.001)
                    self.assertFalse(Path(f"/proc/{old[0]}").exists(),"killed child did not reap")
                    # Observe a known dead slot, not a kill racing an executing
                    # request. This remains inside the 25 ms minimum backoff.
                    time.sleep(.005)
                    # Tight sequential calls reproduce F5; do not retry refusals.
                    started=time.monotonic()
                    with Client.from_socket(harness.socket_path,timeout=1) as client:
                        for _ in range(32):
                            self.assertEqual(client.string("ordinary bounded recovery"),("ordinary bounded recovery",[]))
                    self.assertLess(time.monotonic()-started,.75)
                    cutoff=time.monotonic()+1.25
                    while time.monotonic()<cutoff:
                        current=children()
                        if len(current)==count and old[0] not in current:break
                        time.sleep(.005)
                    self.assertEqual(len(current),count)
                    self.assertNotIn(old[0],current)
                finally:os.close(handle)

    def test_persistent_start_failure_is_visible_and_exits_for_restart(self):
        import os,shutil,signal
        from caviar_redact import CaviarError,server_binary
        with tempfile.TemporaryDirectory(prefix="caviar-fail-start-",dir="/tmp") as root:
            binary=Path(root)/"worker";shutil.copy2(server_binary(),binary);binary.chmod(0o700)
            with ServeHarness(binary=str(binary),workers=1) as harness:
                with Client.from_socket(harness.socket_path) as client:client.health()
                pids={int(pid) for path in Path(f"/proc/{harness.process.pid}/task").glob("*/children") for pid in path.read_text().split()}
                self.assertEqual(len(pids),1);pid=pids.pop();handle=os.pidfd_open(pid)
                try:
                    binary.chmod(0o600)
                    signal.pidfd_send_signal(handle,signal.SIGKILL)
                    cutoff=time.monotonic()+.4;degraded=False
                    while time.monotonic()<cutoff:
                        with Client.from_socket(harness.socket_path) as client:
                            try:client.health()
                            except CaviarError as error:
                                if error.code!="unavailable":raise
                                degraded=True;break
                        time.sleep(.005)
                    self.assertTrue(degraded,"total loss was not visible to health probe")
                    self.assertNotEqual(harness.process.wait(timeout=4),0,"failed starts did not force restart")
                    self.assertFalse(Path(f"/proc/{pid}").exists(),"old child not reaped")
                finally:
                    binary.chmod(0o700);os.close(handle)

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
                        # Admission waits within its own bound; no caller retry hides refusals.
                        self.assertEqual(c.string('ordinary after all disconnects'),('ordinary after all disconnects',[]))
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
