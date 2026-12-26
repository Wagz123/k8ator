"""Compare independently queried native SMB descriptor families on two existing objects."""
import argparse
import hashlib
import json
from pathlib import Path, PureWindowsPath

from .smb_native import OWNER, GROUP, DACL, SACL, LABEL, ATTRIBUTE, SCOPE, classify_security
from .smbprotocol_adapter import DescriptorClient, TransportPolicy

FAMILIES=(("owner",OWNER),("group",GROUP),("dacl",DACL),("sacl",SACL),("label",LABEL),("attribute",ATTRIBUTE),("scope",SCOPE))
READ_CONTROL=0x00020000
ACCESS_SYSTEM_SECURITY=0x01000000
CONTROL={"owner":0x0001,"group":0x0002,"dacl":0x150c,"sacl":0x6a30}


def fingerprint(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def assess(client, share, path, directory):
    """Query each family separately so a denied audit read cannot hide readable ownership."""
    result={}
    for name,mask in FAMILIES:
        access=READ_CONTROL if name in ("owner","group","dacl") else READ_CONTROL | ACCESS_SYSTEM_SECURITY
        row=client.query(share,path,mask,access,directory=directory)
        if row["kind"]!="verified":
            result[name]={"assessment":row["kind"],"ntstatus":row["ntstatus"]}
            continue
        desc=classify_security(mask,row["ntstatus"],row["raw"])
        family=desc["families"][name]
        report={"assessment":family["assessment"]}
        if name in ("owner","group") and family.get("sid"):
            report["sid"]=family["sid"]
        aces=family.get("aces")
        if isinstance(aces,list):
            report.update(aceCount=len(aces),orderedAceDigest=fingerprint(aces))
        if family.get("digest"):
            report["aclDigest"]=family["digest"]
        if desc.get("control") is not None and name in CONTROL:
            report["control"]=int(desc["control"],16) & CONTROL[name]
        if name=="sacl" and desc.get("rm_control") is not None:
            report["resourceManagerControl"]=desc["rm_control"]
        result[name]=report
    return result


def compare(source,destination):
    rows={}
    for name,_ in FAMILIES:
        a,b=source[name],destination[name]
        unresolved={"not_assessed","not_proven","denied","unknown","unreadable","unverified","unsupported","incomplete"}
        # Two servers can omit the same extended family without either proving it can
        # report that family. Keep coincident omissions out of the matched set.
        if name in ("label","attribute","scope") and a["assessment"]==b["assessment"]=="absent":
            status="unverified"
        elif a["assessment"] in unresolved or b["assessment"] in unresolved:
            status="unverified"
        elif a!=b:
            status="different"
        elif a["assessment"] in {"present","empty","null","absent"}:
            status="match"
        else:
            status="unverified"
        rows[name]={"status":status,"source":a,"destination":b}
    return {"contract":"k8ator.smb-security-comparison.v1","families":rows,"cutoverEligible":False,
            "different":[n for n,v in rows.items() if v["status"]=="different"],
            "unverified":[n for n,v in rows.items() if v["status"]=="unverified"]}


def read_side(credentials,path,directory):
    win=PureWindowsPath(path)
    if win.is_absolute() or win.drive or win.root or ".." in win.parts or ":" in path or not path:
        raise ValueError("Expected a relative SMB object path within the configured share")
    host=credentials["host"];share=credentials["share"]
    if not host or not share or any(c in host+share for c in ("/","\\","\x00")):
        raise ValueError("Expected a named server and share")
    policy=TransportPolicy(require_signing=True,require_encryption=True,auth_protocol=credentials.get("authProtocol","negotiate"))
    client=DescriptorClient(host,credentials.get("port",445),credentials["username"],credentials["password"],policy)
    try:
        observation=assess(client,"\\\\"+host+"\\"+share,str(win),directory)
    finally:
        errors=client.close()
    if errors:
        raise ValueError("SMB session did not close cleanly")
    return observation


def main():
    from .smb_kubernetes import require_data_pod
    require_data_pod()
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--credentials",type=Path,required=True)
    parser.add_argument("--source-path",required=True)
    parser.add_argument("--destination-path",required=True)
    parser.add_argument("--directory",action="store_true")
    args=parser.parse_args()
    cfg=json.loads(args.credentials.read_text())
    left=read_side(cfg["source"],args.source_path,args.directory)
    right=read_side(cfg["destination"],args.destination_path,args.directory)
    print(json.dumps(compare(left,right),indent=2))


if __name__=="__main__":
    main()
