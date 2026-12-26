"""Recoverable, UID-guarded claim swap shared by private single-pair executors."""
import uuid
from .block_cutover import CutoverError, _meta, _missing, delete_options
from .group_cutover import GroupEngine, _rebuilt_shape_problems
from .handoff_guard import BASE, RESOURCE_TYPES, verify_guard
from .nfs4_binding import receipt_digest


# Reuse the group's binding and journal checks, but keep the single-pair executor's native
# proof and admission guard intact across every transition.
class GuardedPair(GroupEngine):
    # Native receipts and fences have a separate, UID-only replay protocol.
    named_prebinding = False

    @property
    def journal_namespace(self):
        return self.actor_namespace

    def before_write(self):
        super().before_write()
        self.verify_fence()

    def audit_bindings(self):
        name = self.binding["source"]["claim"]
        member = self.journal["members"][name]
        audit = self.restart_audit(name, member)
        if not audit["ok"]:
            raise CutoverError(audit["reasons"])
        src = self.binding["source"]
        source_ref = self.pv(src["pv"])["spec"].get("claimRef") or {}
        if (source_ref.get("namespace"),source_ref.get("name"),source_ref.get("uid")) != (self.namespace,name,src["claimUid"]):
            raise CutoverError(["the retained source PV lost its original claimRef"])
        if self.pvc(self.binding["destination"]["claim"]) is not None:
            raise CutoverError(["the staging name is unexpectedly occupied"])
        return audit

    def rebuild_intent(self, member, destination_pv):
        previous = member.get("rebuiltIntent")
        if previous:
            return previous
        intent = super().rebuild_intent(member, destination_pv)
        intent["metadata"]["annotations"]["k8ator.example/handoff-creation-id"] = uuid.uuid4().hex
        return intent

    def reconcile_request(self, member):
        # The API server may commit a request after the worker loses its response.
        intent = member.get("intent")
        if intent not in ("delete-source", "create-rebuilt") or member.get("rebuiltUid"):
            return
        if self.journal.get("nativeStage") != receipt_digest(self.stage) or not self.journal.get("frozenReadback"):
            raise CutoverError(["cannot resume a partial native request without its verified generation"])
        self.assert_writer()
        self.assert_locks()
        self.verify_fence()
        if member.get("prebind") and intent == "create-rebuilt":
            name = member["sourceClaim"]
            claim = self.pvc(name)
            self._check_prebind(member, claim)
            if claim is not None and not self._adopt_lost_create(name, claim):
                raise CutoverError(["Cannot prove the interrupted replacement claim"])
            return
        src, dst = self.binding["source"], self.binding["destination"]
        for side in (src, dst):
            ref = self.pv(side["pv"])["spec"]["claimRef"]
            if (ref.get("namespace"),ref.get("name"),ref.get("uid")) != (self.namespace,side["claim"],side["claimUid"]):
                raise CutoverError(["the retained pre-swap reservation changed during interruption"])
        dest = self.pvc(dst["claim"])
        if not dest or _meta(dest).get("uid") != dst["claimUid"] or _meta(dest).get("deletionTimestamp"):
            raise CutoverError(["staging claim changed during the interrupted request"])
        claim = self.pvc(src["claim"])
        if intent == "delete-source":
            if claim and (_meta(claim).get("uid") != src["claimUid"] or not _meta(claim).get("deletionTimestamp")):
                if _meta(claim).get("uid") == src["claimUid"]:
                    return
                raise CutoverError(["unexpected replacement at the original claim name"])
            if claim:
                deadline = self.now() + self.adopt_wait
                while claim and self.now() < deadline:
                    self.sleep(1)
                    claim = self.pvc(src["claim"])
                if claim:
                    raise CutoverError(["the original PVC has not completed deletion"])
            member["step"] = "source-released"
        else:
            if claim is None:
                return
            expected = member.get("rebuiltIntent") or {}
            marker = "k8ator.example/handoff-creation-id"
            if not expected.get("metadata", {}).get("annotations", {}).get(marker) or _meta(claim).get("deletionTimestamp"):
                raise CutoverError(["missing durable rebuild identity or terminating replacement"])
            reasons = _rebuilt_shape_problems(claim, expected, self.plan["runId"])
            if reasons:
                raise CutoverError(reasons)
            member.update(rebuiltUid=_meta(claim)["uid"],step="rebuilt-created")
        self._note_audit("recover-api-request", intent=intent, step=member["step"])
        self.journal = self.save_journal(self.journal)

    def release_guards(self, audit):
        stamp = self.journal["guardUids"]
        if self.journal["phase"] != "releasing":
            verify_guard(self.api.get, self.guard, stamp)
            self.journal.update(phase="releasing",destinationWritten=True)
            self.journal = self.save_journal(self.journal)
        self.remove_guards_and_locks(stamp)
        self.journal["phase"] = "complete"
        self.journal = self.save_journal(self.journal)
        return {"phase":"complete","sourceRetained":True,"binding":audit}

    def remove_guards_and_locks(self, stamp):
        # Release the Pod binding last. A retry accepts an absent object only past durable release intent.
        self.release_all_locks()
        for obj in sorted(self.guard, key=lambda d:(d["metadata"]["name"].endswith("-pod"), d["kind"]=="ValidatingAdmissionPolicy")):
            self.assert_writer()
            kind,name = obj["kind"],obj["metadata"]["name"]
            path = f"{BASE}/{RESOURCE_TYPES[kind]}/{name}"
            try:
                live = self.api.get(path)
            except CutoverError as error:
                if _missing(error):
                    continue
                raise
            meta = _meta(live)
            if meta.get("uid") != stamp[kind+"/"+name]:
                raise CutoverError(["refusing to release a replacement admission object"])
            self.api.delete(path,delete_options(meta["uid"],meta["resourceVersion"]))
