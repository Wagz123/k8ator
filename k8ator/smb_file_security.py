"""Copy and independently assess the four base Windows descriptor families for a newly created file."""
from .smb_native import DACL, GROUP, OWNER, SACL, SE_DACL_PROTECTED, SE_SACL_PROTECTED, parse_descriptor
from .smb_pair import ACCESS_SYSTEM_SECURITY, CONTROL, READ_CONTROL

MASK = OWNER | GROUP | DACL | SACL
WRITE_DAC = 0x00040000
WRITE_OWNER = 0x00080000


def parse_base(data):
    parsed = parse_descriptor(data)
    if parsed["status"] != "complete" or not parsed["owner"] or not parsed["group"]:
        raise ValueError("SMB base descriptor is incomplete or lacks an owner or group SID")
    return parsed


def base_proof(data):
    """Compare ordered ACEs and each family's control bits independently of wire offsets."""
    parsed = parse_base(data)
    result = {}
    for name in ("owner", "group", "dacl", "sacl"):
        one = {"control":parsed["control"] & CONTROL[name]}
        if name in ("owner","group"):
            one["sid"] = parsed[name]
        else:
            acl = parsed[name]
            one["present"] = parsed[name+"_present"]
            one["acl"] = None if acl is None else {"revision":acl["revision"], "count":acl["ace_count"],
                                                   "orderedAceSha256":acl["ordered_digest"]}
        if name == "sacl":
            one["resourceManagerControl"] = parsed["rm_control"]
        result[name] = one
    return result


def read_base(endpoint, filename, *, directory=False):
    client, share = endpoint
    reply = client.query(share, filename, MASK, READ_CONTROL | ACCESS_SYSTEM_SECURITY, directory=directory)
    if reply["kind"] != "verified":
        raise ValueError("Cannot read the four SMB security families: "+reply["ntstatus"])
    return reply["raw"], base_proof(reply["raw"])


def apply_base(endpoint, filename, source_bytes, expected, *, directory=False):
    original, current = read_base(endpoint, filename, directory=directory)
    mask = access = 0
    for name, bit, right in (("owner",OWNER,WRITE_OWNER), ("group",GROUP,WRITE_OWNER),
                              ("dacl",DACL,WRITE_DAC), ("sacl",SACL,ACCESS_SYSTEM_SECURITY)):
        if current[name] != expected[name]:
            mask |= bit
            access |= right
    # Specify an inheritance transition only when the protection bit actually changes.
    for name, bit, protect, unprotect in (("dacl",SE_DACL_PROTECTED,0x80000000,0x20000000),
                                          ("sacl",SE_SACL_PROTECTED,0x40000000,0x10000000)):
        if (current[name]["control"] ^ expected[name]["control"]) & bit:
            mask |= protect if expected[name]["control"] & bit else unprotect
    if mask:
        client, share = endpoint
        access |= READ_CONTROL
        reply = client.set_security(share, filename, mask, access, source_bytes, directory=directory)
        # Some SMB servers require a WRITE_DAC handle to store audit entries
        # even when the permissions already match. Only retry a clean denial
        # against an unchanged descriptor. The selected fields stay identical.
        if (mask & SACL and not access & WRITE_DAC and reply["kind"] == "denied"
                and reply["ntstatus"] in ("0xc0000022", "STATUS_ACCESS_DENIED")
                and not reply.get("close_error")):
            if read_base(endpoint, filename, directory=directory)[0] != original:
                raise ValueError("SMB security changed after the server refused audit access")
            reply = client.set_security(share, filename, mask, access | WRITE_DAC,
                                        source_bytes, directory=directory)
        if reply["kind"] != "acknowledged":
            raise ValueError("SMB server refused the selected security families: "+reply["ntstatus"])
    # One update can affect other families through inheritance. Read all four back, even
    # when the server acknowledged only a single requested change.
    if read_base(endpoint, filename, directory=directory)[1] != expected:
        raise ValueError("SMB owner, group, DACL or SACL differs after setting the descriptor")
