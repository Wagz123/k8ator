"""Durably publish one private checkpoint under the owning worker lease."""
import json
import os
import tempfile
from pathlib import Path


# Create the temporary file beside the receipt so replacement stays on one filesystem.
# Flush the directory as well as the contents before acknowledging the checkpoint.
def publish_json(path, body):
    fd, name = tempfile.mkstemp(prefix=".checkpoint-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(body, stream, separators=(",", ":"), sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        Path(name).unlink(missing_ok=True)
