"""Bounded two-node transfer. Both peers authenticate before reading volume data."""
import argparse
import array
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import ssl
import struct
import time

from .block_cutover import _require_block, _size_fd, _digest_fd
from .cutover_api import _live_claim, _names, _token, k8s_subdomain
from .nfs4_binding import receipt_digest
from .quantity import quantity_bytes
from .static_volume import required_hostname

CONTRACT = "k8ator.remote-block.v1"
FILE_CONTRACT = "k8ator.remote-files.v1"
DEVICE = "/dev/k8ator-data"
CHUNK = 1024 * 1024
TARGET = "k8ator.example/stream-target"
FRAME = struct.Struct("!QI32s")
END = struct.Struct("!Q32s")
DELTA_PROTOCOL = "checksums-v2"
WINDOW = 8


def demand(ok, message):
    if not ok:
        raise ValueError(message)


def dedicated_path(path):
    return bool(re.fullmatch(r"/var/lib/k8ator-local/[a-z0-9][a-z0-9._-]{0,125}", path))


def binding(kube, token, request, *, files=False):
    _token(token)
    ns, run = _names(request, {"namespace","runId","sourceClaim","destinationClaim","sourceUid","destinationUid","blockGeometry","transferProtocol"})
    namespace = kube("GET","/api/v1/namespaces/"+ns,None,token)["metadata"]
    demand(namespace.get("uid") and namespace.get("name")==ns and not namespace.get("deletionTimestamp"), "Unstable namespace")
    if files:
        demand(not {"transferProtocol", "blockGeometry"}.intersection(request), "Unexpected block options for a file transfer")
    result = {"contract":FILE_CONTRACT if files else CONTRACT,"runId":run,"namespace":ns,"namespaceUid":namespace["uid"]}
    if "transferProtocol" in request:
        demand(request["transferProtocol"] == DELTA_PROTOCOL, "Unsupported block transport protocol")
        result["transferProtocol"] = DELTA_PROTOCOL
    if request.get("blockGeometry", "exact") != "exact":
        demand(request["blockGeometry"] == "zero-tail", "Unsupported block geometry")
        result["blockGeometry"] = "zero-tail"
    for side in ("source","destination"):
        name = request[side+"Claim"]
        demand(k8s_subdomain(name), "Invalid claim name")
        claim = _live_claim(kube,token,ns,name)
        if side+"Uid" in request:
            demand(request[side+"Uid"]==claim["uid"],"The selected " + side + " PVC UID changed")
        obj = kube("GET",f"/api/v1/namespaces/{ns}/persistentvolumeclaims/{name}",None,token)
        demand(obj["metadata"]["uid"]==claim["uid"] and not obj["metadata"].get("deletionTimestamp"),"Claim changed during capture")
        if side=="destination":
            demand(obj["metadata"].get("annotations",{}).get(TARGET)==run, "Destination is not dedicated to this transfer run")
        pv = kube("GET","/api/v1/persistentvolumes/"+claim["pv"],None,token)
        demand(pv["metadata"]["uid"]==claim["pvUid"] and pv["spec"]["claimRef"]["uid"]==claim["uid"],
               "PV changed during capture")
        node,problem = required_hostname(pv)
        demand(not problem and node and pv["spec"].get("local",{}).get("path"),"Remote transfer requires node-pinned local PVs")
        if files:
            spec = pv["spec"]
            demand(dedicated_path(spec["local"]["path"]) and spec.get("persistentVolumeReclaimPolicy") == "Retain"
                   and not spec.get("storageClassName") and not obj["spec"].get("storageClassName")
                   and not spec.get("mountOptions") and spec["local"].get("fsType", "ext4") in ("ext4","xfs"),
                   "Use dedicated, retained, classless local ext4 or XFS directories")
        demand(claim["volumeMode"]==claim["pvMode"]==("Filesystem" if files else "Block") and claim["accessModes"]==["ReadWriteOnce"]
               and claim["pvAccessModes"]==["ReadWriteOnce"], "Expected RWO claims in the selected volume mode")
        size=quantity_bytes(claim["pvCapacity"])
        demand(size>0 and size==quantity_bytes(claim["pvcCapacity"]) and 0<quantity_bytes(claim["request"])<=size,"Invalid bound volume capacity")
        result[side]={"claim":name,"claimUid":claim["uid"],"pv":claim["pv"],"pvUid":claim["pvUid"],"node":node,"bytes":size,
                      "localPath":pv["spec"]["local"]["path"]}
    a,b=result["source"],result["destination"]
    demand(a["node"]!=b["node"] and a["pvUid"]!=b["pvUid"] and a["claimUid"]!=b["claimUid"],
           "Expected distinct node-local bindings")
    if result.get("blockGeometry") == "zero-tail":
        demand(a["bytes"] < b["bytes"], "The zero-tail policy needs a larger target")
    else:
        demand(a["bytes"] == b["bytes"], "Exact geometry requires equal capacities")
    return result


def check_worker(plan, side, mode):
    from .__main__ import _caller_kube
    from .inventory import CREDENTIALS
    token=(CREDENTIALS/"token").read_text().strip()
    req={k:plan[k] for k in ("namespace","runId")}
    req.update({k:plan[k] for k in ("blockGeometry","transferProtocol") if k in plan})
    req.update({s+"Claim":plan[s]["claim"] for s in ("source","destination")})
    files = plan.get("contract") == FILE_CONTRACT
    live = binding(_caller_kube, token, req, files=True) if files else binding(_caller_kube, token, req)
    if files and plan.get("fileOwners") is True:
        live["fileOwners"] = True
    demand(live==plan,"Remote transfer PVC, PV or namespace changed")
    root="/api/v1/namespaces/"+plan["namespace"]+"/pods"
    pod=_caller_kube("GET",root+"/"+os.environ["POD_NAME"],None,token)
    uid=os.environ["POD_UID"]
    demand(pod["metadata"]["uid"]==uid and not pod["metadata"].get("deletionTimestamp")
           and pod["spec"]["nodeName"]==plan[side]["node"], "Remote worker Pod identity or node changed")
    containers=pod["spec"].get("containers",[])
    if files:
        from .remote_files import check_mount, disjoint
        selected = {plan[s]["pv"] for s in ("source","destination")}
        volumes = _caller_kube("GET","/api/v1/persistentvolumes",None,token)
        demand(not volumes.get("metadata", {}).get("continue") and
               all(p["metadata"]["name"] in selected or disjoint(plan,p) for p in volumes["items"]),
               "Another PV may reference a selected local directory")
        check_mount(pod["spec"], "data", mode != "copy")
        if plan.get("fileOwners") is True:
            from .fidelity import file_access
            security = containers[0].get("securityContext", {})
            demand(all(security.get(k) == v for k,v in file_access(writing=mode=="copy").items()),
                   "Unexpected owner worker permissions")
    else:
        demand(len(containers)==1 and containers[0].get("volumeDevices")==[{"name":"data","devicePath":DEVICE}],
               "Expected exactly one bound raw device")
    vol=next(v for v in pod["spec"]["volumes"] if v["name"]=="data")["persistentVolumeClaim"]
    demand(vol["claimName"]==plan[side]["claim"] and bool(vol.get("readOnly"))==(mode!="copy"),"Device binding or read-only intent changed")
    if files or side=="destination":
        listing=_caller_kube("GET",root,None,token)
        for other in listing["items"]:
            if other["metadata"]["uid"]==uid or other.get("status",{}).get("phase") in ("Succeeded","Failed"):
                continue
            demand(not any(v.get("persistentVolumeClaim",{}).get("claimName")==vol["claimName"] for v in other["spec"].get("volumes",[])),
                   "A second Pod consumes the remote transfer volume")


def device_info(fd, expected):
    """Identify a whole device across nodes, where major and minor numbers are local."""
    rdev=_require_block(fd)
    size=_size_fd(fd)
    demand(size==expected,"Live block geometry differs from the bound capacities")
    sysdir=Path("/sys/dev/block")/f"{os.major(rdev)}:{os.minor(rdev)}"
    demand(not (sysdir/"partition").exists() and not list((sysdir/"slaves").iterdir()),
           "Remote profile requires a whole non-layered device")
    ids=(sysdir/"wwid", sysdir/"device"/"wwid")
    wwid=next((p.read_text().strip().lower() for p in ids if p.is_file()),"")
    demand(bool(re.fullmatch(r"(?:naa\.|eui\.)[0-9a-f]{16,32}|uuid\.[0-9a-f-]{36}",wwid)),"Durable hardware WWID is unavailable")
    sector=array.array("I",[0]);fcntl.ioctl(fd,0x1268,sector,True)
    demand(sector[0] in (512,1024,2048,4096) and size%sector[0]==0,"Unsupported logical sector geometry")
    return {"bytes":size,"wwid":wwid,"sector":sector[0]}


def exact(stream, length):
    data=bytearray()
    while len(data)<length:
        part=stream.read(length-len(data))
        if not part:
            raise ValueError("Peer closed before completing the bounded transfer")
        data.extend(part)
    return bytes(data)


def header_out(stream, body, *, limit=8192):
    data=json.dumps(body,sort_keys=True,separators=(",",":")).encode()
    demand(len(data)<=limit,"Peer header exceeds its limit")
    stream.write(struct.pack("!I",len(data))+data)
    stream.flush()


def header_in(stream, *, limit=8192):
    length=struct.unpack("!I",exact(stream,4))[0]
    demand(0<length<=limit,"Invalid peer header length")
    return json.loads(exact(stream,length))


def send_frames(stream, fd, size, validate):
    digest=hashlib.sha256()
    for offset in range(0,size,CHUNK):
        n=min(CHUNK,size-offset); data=os.pread(fd,n,offset)
        demand(len(data)==n,"Short source block read")
        stream.write(FRAME.pack(offset,n,hashlib.sha256(data).digest()));stream.write(data);digest.update(data)
    validate()
    stream.write(END.pack(size,digest.digest()));stream.flush()


def receive_frames(stream, fd, size, writer):
    digest=hashlib.sha256(); changed=0;written=0
    # Derive each legal range from the bound capacity. Even an authenticated peer cannot
    # choose an arbitrary destination offset or skip a chunk.
    for offset in range(0,size,CHUNK):
        expected=min(CHUNK,size-offset)
        pos,n,checksum=FRAME.unpack(exact(stream,FRAME.size))
        demand(pos==offset and n==expected,"Peer supplied an invalid block range")
        data=exact(stream,n)
        demand(hashlib.sha256(data).digest()==checksum,"Peer block checksum failed")
        digest.update(data)
        old=os.pread(fd,n,offset);demand(len(old)==n,"Short destination block read")
        if old!=data:
            changed+=n
            if writer is not None:
                writer(offset,data);written+=n
    total,checksum=END.unpack(exact(stream,END.size))
    demand(total==size and checksum==digest.digest(),"Peer full-device checksum failed")
    return {"bytesCompared":size,"bytesDifferent":changed,"bytesWritten":written,"sourceSha256":digest.hexdigest()}


def read_range(fd, offset, size):
    data = os.pread(fd, size, offset)
    demand(len(data) == size, "Short block read")
    return data


def send_delta(stream, fd, size, validate):
    """Retain one window so every requested payload is exactly the data just hashed."""
    digest = hashlib.sha256()
    for start in range(0, size, WINDOW * CHUNK):
        blocks = []
        for offset in range(start, min(size, start + WINDOW * CHUNK), CHUNK):
            data = read_range(fd, offset, min(CHUNK, size - offset))
            blocks.append(data)
            digest.update(data)
            stream.write(hashlib.sha256(data).digest())
        stream.flush()
        wanted = exact(stream, 1)[0]
        demand(wanted < 1 << len(blocks), "Requested extent exceeds the advertised window")
        for index, data in enumerate(blocks):
            if wanted & (1 << index):
                stream.write(data)
        stream.flush()
    validate()
    stream.write(END.pack(size, digest.digest()))
    stream.flush()


def receive_delta(stream, fd, size, writer):
    changed = written = 0
    for start in range(0, size, WINDOW * CHUNK):
        offsets = range(start, min(size, start + WINDOW * CHUNK), CHUNK)
        checksums = [exact(stream, 32) for _ in offsets]
        # The reply has one bit per chunk. A verification pass sends zero even on a
        # mismatch, preserving frame alignment without requesting any payload.
        mask = 0
        for index, offset in enumerate(offsets):
            length = min(CHUNK, size - offset)
            if hashlib.sha256(read_range(fd, offset, length)).digest() != checksums[index]:
                changed += length
                if writer is not None:
                    mask |= 1 << index
        stream.write(bytes([mask]))
        stream.flush()
        for index, offset in enumerate(offsets):
            if mask & (1 << index):
                data = exact(stream, min(CHUNK, size - offset))
                demand(hashlib.sha256(data).digest() == checksums[index], "Changed payload checksum failed")
                writer(offset, data)
                written += len(data)
    total, source_digest = END.unpack(exact(stream, END.size))
    demand(total == size, "Source device size changed during transfer")
    return {"bytesCompared": size, "bytesDifferent": changed, "bytesWritten": written,
            "payloadBytes": written, "sourceSha256": source_digest.hex()}


def inspect_tail(fd, start, end, writer=None):
    """Check the destination extent outside the source digest and optionally zero it."""
    zeros = bytes(CHUNK)
    changed = 0
    for offset in range(start, end, CHUNK):
        length = min(CHUNK, end - offset)
        if read_range(fd, offset, length) != zeros[:length]:
            changed += length
            if writer is not None:
                writer(offset, zeros[:length])
    return changed


def check_guard(plan, operator, expected=None):
    from .block_cutover import kubernetes_client
    from .guard_probe import prove_enforcement
    from .handoff_guard import verify_guard
    from .remote_block_setup import target_guard
    api = kubernetes_client()
    policies = target_guard(plan,operator)
    observed = verify_guard(api.get,policies,expected)
    prove_enforcement(api,policies,plan["namespace"])
    return observed


def tls_context(directory, server):
    context=ssl.create_default_context(ssl.Purpose.CLIENT_AUTH if server else ssl.Purpose.SERVER_AUTH,cafile=directory/"ca.crt")
    context.minimum_version=ssl.TLSVersion.TLSv1_3
    context.verify_mode=ssl.CERT_REQUIRED
    context.load_cert_chain(directory/"tls.crt",directory/"tls.key")
    return context


def serve(plan, directory, port):
    check_worker(plan,"source","serve")
    generation=receipt_digest(plan)
    ctx=tls_context(directory,True)
    with socket.create_server(("0.0.0.0",port),backlog=4) as listener:
        while True:
            sock,_=listener.accept()
            try:
                with sock:
                    sock.settimeout(30)
                    with ctx.wrap_socket(sock,server_side=True) as channel, channel.makefile("rwb") as stream:
                        peer=channel.getpeercert()
                        demand(("DNS","sink-"+generation[:24]) in peer.get("subjectAltName",()),"Unexpected destination certificate")
                        demand(header_in(stream)=={"generation":generation},"Peer requested another generation")
                        check_worker(plan,"source","serve")
                        if plan["contract"] == FILE_CONTRACT:
                            from .remote_files import send_tree
                            channel.settimeout(300)
                            send_tree(stream, plan, lambda: check_worker(plan,"source","serve"))
                            continue
                        with open(DEVICE,"rb",buffering=0) as dev:
                            info=device_info(dev.fileno(),plan["source"]["bytes"])
                            header_out(stream,{"generation":generation,"device":info})
                            send = send_delta if plan.get("transferProtocol") == DELTA_PROTOCOL else send_frames
                            send(stream, dev.fileno(), info["bytes"], lambda: check_worker(plan, "source", "serve"))
            except (OSError,ValueError,KeyError,TypeError) as error:
                print("Remote source session closed:",type(error).__name__,flush=True)


def pull(plan,directory,host,port,mode,operator):
    generation=receipt_digest(plan);side="destination"
    initial_guard=check_guard(plan,operator)
    check_worker(plan,side,mode)
    if plan["contract"] == FILE_CONTRACT:
        from .remote_files import pull_tree
        def validate():
            check_guard(plan, operator, initial_guard)
            check_worker(plan, side, mode)
        return pull_tree(plan, directory, host, port, mode, initial_guard, validate)
    with contextlib.ExitStack() as stack:
        dev=stack.enter_context(open(DEVICE,"rb",buffering=0));fd=dev.fileno()
        local=device_info(fd,plan[side]["bytes"])
        ctx=tls_context(directory,False)
        sock=stack.enter_context(socket.create_connection((host,port),timeout=30))
        channel=stack.enter_context(ctx.wrap_socket(sock,server_hostname="source-"+generation[:24]))
        stream=stack.enter_context(channel.makefile("rwb"));header_out(stream,{"generation":generation})
        head=header_in(stream);remote=head["device"]
        demand(head["generation"]==generation and remote["bytes"]==plan["source"]["bytes"] and local["bytes"]==plan["destination"]["bytes"] and local["sector"]==remote["sector"]
               and local["wwid"]!=remote["wwid"],"Source and destination geometry or device identity is unsafe")
        writable=None
        last_check=0.0
        def write_at(offset,data):
            nonlocal writable,last_check
            if time.monotonic()-last_check>=2 or writable is None:
                check_guard(plan,operator,initial_guard)
                check_worker(plan,side,mode)
                last_check=time.monotonic()
            # Delay the writable open until the first difference. The path may have been
            # remapped since comparison began, so recheck both device identities.
            if writable is None:
                writable=stack.enter_context(open(DEVICE,"r+b",buffering=0))
                demand(device_info(writable.fileno(),local["bytes"])==local and os.fstat(writable.fileno()).st_rdev==os.fstat(fd).st_rdev,
                       "Destination device changed before write")
            demand(os.pwrite(writable.fileno(),data,offset)==len(data),"Short destination write")
        source_bytes = plan["source"]["bytes"]
        target_bytes = plan["destination"]["bytes"]
        demand(target_bytes > source_bytes if plan.get("blockGeometry") == "zero-tail" else target_bytes == source_bytes,
               "Unqualified source and destination geometry")
        writer = write_at if mode == "copy" else None
        receive = receive_delta if plan.get("transferProtocol") == DELTA_PROTOCOL else receive_frames
        result = receive(stream, fd, source_bytes, writer)
        if source_bytes < target_bytes:
            changed = inspect_tail(fd, source_bytes, target_bytes, writer)
            result["bytesDifferent"] += changed
            result["bytesWritten"] += changed if writer is not None else 0
            result["zeroTailBytes"] = target_bytes - source_bytes
        if writable:
            os.fsync(writable.fileno())
        # Neither the peer's digest nor the number of changed chunks proves what landed.
        # Read the source-sized prefix and any extra tail through a new descriptor.
        with open(DEVICE,"rb",buffering=0) as fresh:
            demand(device_info(fresh.fileno(),local["bytes"])==local,"Destination changed before readback")
            result["destinationSha256"] = _digest_fd(fresh.fileno(), source_bytes)
            tail_matches = inspect_tail(fresh.fileno(), source_bytes, target_bytes) == 0
    check_worker(plan,side,mode)
    check_guard(plan,operator,initial_guard)
    return {**result,"matched":tail_matches and result["sourceSha256"]==result["destinationSha256"],"generation":generation,
            "guardUids":initial_guard,"mode":mode,"source":remote,"destination":local,"cutoverEligible":False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode",choices=("serve","copy","verify"));p.add_argument("--binding",type=Path,required=True)
    p.add_argument("--tls",type=Path,default=Path("/tls"));p.add_argument("--port",type=int,default=8443);p.add_argument("--service")
    p.add_argument("--operator-file",type=Path,required=True)
    args=p.parse_args();plan=json.loads(args.binding.read_text())
    if args.mode=="serve":
        serve(plan,args.tls,args.port)
    else:
        if not args.service:p.error("a source Service is required")
        report=pull(plan,args.tls,args.service,args.port,args.mode,args.operator_file.read_text().strip())
        print(json.dumps(report,sort_keys=True),flush=True)
        return 0 if report["matched"] else 2
    return 0


if __name__=="__main__":
    raise SystemExit(main())
