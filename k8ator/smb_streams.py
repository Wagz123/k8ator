"""Create one new SMB file and verify its complete data-stream set over independent signed, encrypted sessions."""
import argparse
import contextlib
import hashlib
import json
import re
import struct
from pathlib import Path

from .smb_bounded import MAX_CHUNK, transfer_stream
from .smbprotocol_adapter import DescriptorClient,TransportPolicy

CONTRACT="k8ator.smb-streams.v1"
SECURITY_CONTRACT = "k8ator.smb-streams-base-security.v1"
READ=0x0001|0x0080
WRITE=0x0002|0x0100|0x0080
ATTRIBUTES=0x01|0x02|0x20|0x80


def require(ok,message):
    if not ok:
        raise ValueError(message)


def leaf(name):
    require(isinstance(name,str) and 0<len(name)<=255 and not re.search(r'[\\/:*?"<>|\x00-\x1f]',name)
            and name not in (".","..") and name==name.rstrip(" ."),"Expected a single ordinary file at the configured share root")
    return name


def share_name(credentials):
    host,share=credentials["host"],credentials["share"]
    require(host and share and not any(c in host+share for c in ("/","\\","\x00")),"Invalid SMB server or share")
    return "\\\\"+host+"\\"+share


@contextlib.contextmanager
def session(credentials, *, previous=None):
    unc=share_name(credentials)
    policy=TransportPolicy(require_signing=True,require_encryption=True,auth_protocol=credentials.get("authProtocol","negotiate"))
    client=DescriptorClient(credentials["host"],credentials.get("port",445),credentials["username"],credentials["password"],policy,previous=previous)
    try:
        yield client,unc
    finally:
        if client.close():
            raise ValueError("SMB session did not close cleanly")


@contextlib.contextmanager
def handle(endpoint,name,access,*,new=False):
    from smbprotocol.open import CreateDisposition,ShareAccess
    client,unc=endpoint
    # Deny rename and delete while the object is being copied. Separate ADS handles need write sharing.
    opened=client._open(unc,name,access,directory=False,
                        disposition=CreateDisposition.FILE_CREATE if new else CreateDisposition.FILE_OPEN,
                        share_access=ShareAccess.FILE_SHARE_READ|ShareAccess.FILE_SHARE_WRITE,reparse=True)
    try:
        yield opened
    finally:
        opened.close()


def query(opened,cls,*,raw=False):
    from smbprotocol.open import SMB2QueryInfoRequest,SMB2QueryInfoResponse
    q=SMB2QueryInfoRequest();q["info_type"]=cls.INFO_TYPE;q["file_info_class"]=cls.INFO_CLASS
    q["output_buffer_length"]=65535;q["file_id"]=opened.file_id
    conn=opened.connection
    sent=conn.send(q,opened.tree_connect.session.session_id,opened.tree_connect.tree_connect_id)
    packet=SMB2QueryInfoResponse();packet.unpack(conn.receive(sent)["data"].get_value())
    return packet["buffer"].get_value() if raw else packet.parse_buffer(cls)


def metadata(opened):
    """Inventory each stream once and cross-check the default stream against file size."""
    from smbprotocol.file_info import FileBasicInformation,FileStandardInformation,FileStreamInformation
    standard=query(opened,FileStandardInformation)
    basic=query(opened,FileBasicInformation,raw=True)
    require(len(basic)>=36,"Incomplete SMB basic information")
    creation,_,modified,_,attrs=struct.unpack_from("<QQQQI",basic)
    require(not standard["directory"].get_value() and not standard["delete_pending"].get_value()
            and standard["number_of_links"].get_value()==1,"Expected an ordinary single-link SMB file")
    require(not attrs & ~ATTRIBUTES,"Unsupported SMB file attributes, reparse data or sparse allocation")
    streams={};folded=set()
    for stream in query(opened,FileStreamInformation):
        name=stream["stream_name"].get_value()
        require(name=="::$DATA" or (name.startswith(":") and name.endswith(":$DATA") and leaf(name[1:-6])),
                "Unsupported SMB stream type")
        require(name.casefold() not in folded,"Repeated or case-ambiguous SMB stream")
        folded.add(name.casefold());streams[name]=stream["stream_size"].get_value()
    require("::$DATA" in streams and streams["::$DATA"]==standard["end_of_file"].get_value(),"Incomplete default stream inventory")
    return {"attributes":attrs,"creationTime":creation,
            "lastWriteTime":modified,"streams":streams}


def write_metadata(opened,meta):
    from smbprotocol.open import SMB2SetInfoRequest
    from smbprotocol.file_info import FileBasicInformation
    q=SMB2SetInfoRequest();q["info_type"]=FileBasicInformation.INFO_TYPE;q["file_info_class"]=FileBasicInformation.INFO_CLASS
    q["file_id"]=opened.file_id
    q["buffer"]=struct.pack("<QQQQII",meta["creationTime"],0,meta["lastWriteTime"],0,meta["attributes"],0)
    conn=opened.connection
    conn.receive(conn.send(q,opened.tree_connect.session.session_id,opened.tree_connect.tree_connect_id))


def flush(opened):
    # smbprotocol raises on a failed FLUSH and returns an acknowledgement object on success.
    opened.flush()
    return True


def read_at(opened,offset,count):
    from smbprotocol.exceptions import EndOfFile
    try:
        return opened.read(offset,count)
    except EndOfFile:
        return b""


def contents(endpoint,path):
    with handle(endpoint,path,READ) as main:
        before=metadata(main);proof={}
        for stream,size in sorted(before["streams"].items()):
            cm=contextlib.nullcontext(main) if stream=="::$DATA" else handle(endpoint,path+stream,READ)
            with cm as fd:
                h=hashlib.sha256();offset=0
                while offset<size:
                    chunk=read_at(fd,offset,min(MAX_CHUNK,size-offset))
                    require(0<len(chunk)<=size-offset,"Short or invalid SMB stream")
                    h.update(chunk);offset+=len(chunk)
                require(not read_at(fd,offset,1),"Stream grew during verification")
                proof[stream]=h.hexdigest()
        require(metadata(main)==before,"SMB stream layout or metadata changed while reading")
        return {"metadata":before,"digests":proof}


def copy_open_file(left, right, src, dst, *, security, progress=None):
    """Copy one validated relative path with exclusive creation, never replace."""
    from .smb_file_security import read_base, apply_base
    for path in (src, dst):
        for part in path.split("\\"):
            leaf(part)
    from .smb_resume import MAIN, Prefix
    reopening = progress is not None and progress.disconnected
    if reopening:
        progress.disconnected = False
    security_proof = None
    with handle(left,src,READ) as source:
        original=metadata(source)
        if security:
            descriptor, security_proof = read_base(left,src)
        # Hold a deny-delete handle continuously from creation through the final time update.
        # The data handles close before applying the exact server timestamps.
        with contextlib.ExitStack() as pins:
            with handle(right, dst, WRITE, new=not reopening) as target:
                attributes = pins.enter_context(handle(right,dst,0x0100))
                sizes = {}
                if progress is not None:
                    require(security and src == dst, "Expected a protected same-path copy")
                    sizes = progress.pin(source, target, original, security_proof, read_base(right, dst)[1])
                    if reopening:
                        progress.verified = progress.verify(left, right, src, sizes)
                streams = original["streams"]
                # Recovery validates a prefix of this sequence in
                # smb_replacement.restore_file. Changing the order would invalidate
                # partial-file checkpoints.
                for stream in [MAIN, *sorted(streams.keys() - {MAIN})]:
                    sc = contextlib.nullcontext(source) if stream == MAIN else handle(left, src+stream, READ)
                    dc = contextlib.nullcontext(target) if stream == MAIN else handle(
                        right, dst+stream, WRITE, new=stream not in sizes)
                    with sc as sf, dc as df:
                        # The transfer helper counts from zero within the remaining range.
                        # Translate both reads and writes by the number of bytes already
                        # verified.
                        start = sizes.get(stream, 0)
                        remaining = streams[stream] - start
                        if progress is not None:
                            prefix = progress.streams.setdefault(stream, Prefix())
                            require(prefix.count == start, "Changed SMB resume position")
                            report = transfer_stream(lambda off, n: progress.call(read_at, sf, start+off, n),
                                                     lambda off, data: progress.write(prefix, df, start+off, data),
                                                     lambda _: progress.call(flush, df), lambda: None,
                                                     remaining, MAX_CHUNK)
                        else:
                            report = transfer_stream(lambda off, n: read_at(sf, start+off, n),
                                                     lambda off, data: df.write(data, start+off),
                                                     lambda _: flush(df), lambda: None, remaining, MAX_CHUNK)
                        require(report["finished"],"SMB stream staging failed: "+str(report.get("reason")))
                require(metadata(source)==original,"Source changed while staging")
            if security:
                require(read_base(left,src)[1] == security_proof, "Source SMB descriptor changed during staging")
                apply_base(right,dst,descriptor,security_proof)
            write_metadata(attributes,original)
    return original, security_proof


def stage(cfg,src,dst,*,security=False):
    from .smb_file_security import read_base
    src,dst=leaf(src),leaf(dst)
    with session(cfg["source"]) as left,session(cfg["destination"]) as right:
        original, security_proof = copy_open_file(left, right, src, dst, security=security)
    # New sessions and handles after all data and attribute handles have closed.
    with session(cfg["source"]) as left,session(cfg["destination"]) as right:
        a,b=contents(left,src),contents(right,dst)
        if security:
            require(read_base(left,src)[1] == read_base(right,dst)[1] == security_proof,
                    "Independent SMB descriptor readback differs")
    require(a["metadata"]==original and a==b,"Fresh SMB staged content, streams or DOS metadata differ")
    return {"contract":SECURITY_CONTRACT if security else CONTRACT,
            **({"baseSecurity":security_proof} if security else {}),"source":{"share":share_name(cfg["source"]),"file":src},
            "destination":{"share":share_name(cfg["destination"]),"file":dst},"proof":a,"cutoverEligible":False}


def verify(cfg,receipt):
    """Check both endpoints against the saved stream and security proofs."""
    from .smb_file_security import read_base
    security = receipt.get("contract") == SECURITY_CONTRACT
    require(receipt.get("contract") in (CONTRACT,SECURITY_CONTRACT) and security == ("baseSecurity" in receipt),
            "Expected an intact SMB stream or base-security receipt")
    if security:
        require(isinstance(receipt["baseSecurity"],dict) and set(receipt["baseSecurity"])=={"owner","group","dacl","sacl"},
                "Incomplete SMB base-security proof")
    results={}
    for side in ("source","destination"):
        expected=receipt[side]
        require(expected["share"]==share_name(cfg[side]),"SMB endpoint differs from stage")
        with session(cfg[side]) as ep:
            filename=leaf(expected["file"])
            results[side]=contents(ep,filename)==receipt["proof"]
            if security:
                results[side]=results[side] and read_base(ep,filename)[1]==receipt["baseSecurity"]
    return {"contract":receipt["contract"],"matches":results,"matched":all(results.values()),"cutoverEligible":False}


def main():
    from .smb_kubernetes import require_data_pod
    require_data_pod()
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--credentials",required=True,type=Path)
    cmd=parser.add_subparsers(dest="mode",required=True)
    stage_cmd=cmd.add_parser("stage");stage_cmd.add_argument("--source",required=True);stage_cmd.add_argument("--new-destination",required=True)
    stage_cmd.add_argument("--base-security",action="store_true",help="Copy and read back exact owner, group, DACL and SACL on the newly created file")
    verify_cmd=cmd.add_parser("verify");verify_cmd.add_argument("receipt",type=Path)
    args=parser.parse_args();cfg=json.loads(args.credentials.read_text())
    row=stage(cfg,args.source,args.new_destination,security=args.base_security) if args.mode=="stage" else verify(cfg,json.loads(args.receipt.read_text()))
    print(json.dumps(row,indent=2))
    return 0 if row.get("matched",True) else 2


if __name__=="__main__":
    raise SystemExit(main())
