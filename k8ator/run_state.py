"""Durable atomic receipts in the coordinator state volume."""
import json
import os


# The coordinator owns one fixed scratch name per receipt. Syncing the parent after
# replacement makes the directory entry durable across a coordinator crash.
def save(path, data):
    temp = path.with_name(path.name + ".new")
    with temp.open("w") as f:
        json.dump(data, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(temp, path)
    fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
