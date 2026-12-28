"""Systematic 2-phase relay outbox fault-injection model checker."""

import errno
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

from child_runtime import child_environment

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))
import anchor  # noqa: E402
import conversation_service  # noqa: E402
import delivery  # noqa: E402
import handoff_session as relay  # noqa: E402
import private_store  # noqa: E402
import relay_core  # noqa: E402


MD = "\n\n".join(f"## {i}. Section {i}\nModel checker body {i}." for i in range(1, 6))
MD_REFRESH = "\n\n".join(f"## {i}. Section {i}\nRefreshed body {i}." for i in range(1, 6))
MD_FORK = "\n\n".join(f"## {i}. Section {i}\nForked body {i}." for i in range(1, 6))
CLOCK = 1_770_000_000


class FaultHost:
    """Stateful loopback ConversationService double with step-indexed fault injection."""

    def __init__(self, *, active_target=False):
        self.active_target = active_target
        self.targets = []
        self.create_count = 0
        self.rpc_calls = 0
        self.fault_at_step = None
        self.fault_kind = None
        self.etag_seq = 1

    def source_conv(self):
        return {
            "id": "source",
            "etag": f'"etag-{self.etag_seq}"',
            "metadata": {"projectId": "p"},
            "annotations": {"title": "Fixture", "tags": []},
        }

    def rpc(self, method, body, **kwargs):
        self.rpc_calls += 1
        step = self.rpc_calls
        if self.fault_at_step == step:
            kind = self.fault_kind
            if kind == "SERVICE_OFFLINE":
                raise relay.ConversationServiceError("SERVICE_OFFLINE")
            if kind == "CREATE_UNKNOWN_BEFORE":
                raise relay.ConversationServiceError("CREATE_UNKNOWN")
            if kind == "STALE_METADATA":
                raise relay.ConversationServiceError("STALE_METADATA", http_status=412)
            if kind == "CREATE_UNKNOWN_AFTER" and method == "CreateConversation":
                self._create_target(body)
                raise relay.ConversationServiceError("CREATE_UNKNOWN")
            raise relay.ConversationServiceError("TRANSPORT_UNKNOWN")

        if method == "GetConversation":
            cid = body["conversationId"]
            for row in [self.source_conv()] + self.targets:
                if row["id"] == cid:
                    return {"conversation": row}
            raise relay.ConversationServiceError("NOT_FOUND", http_status=404)
        if method == "ListConversations":
            return {"conversations": list(self.targets)}
        if method == "CreateConversation":
            return {"conversation": self._create_target(body)}
        if method == "UpdateConversation":
            self.etag_seq += 1
            return {"conversation": self.source_conv()}
        raise AssertionError("Unexpected RPC method: " + method)

    def _create_target(self, body):
        self.create_count += 1
        cid = f"target-{len(self.targets) + 1}"
        state = {
            "runState": "RUN_STATE_IDLE",
            "updateTime": "2026-01-01T00:00:00Z",
        }
        if self.active_target:
            state["summary"] = "Target already active"
        record = {
            "id": cid,
            "metadata": {"projectId": body["projectId"], "tags": list(body["tags"])},
            "state": state,
        }
        self.targets.append(record)
        return record


class WriteFaultInjector:
    """Step-indexed atomic_write_private fault injector across anchor and private_store."""

    def __init__(self):
        self.real_write = private_store.atomic_write_private
        self.calls = 0
        self.fault_at_step = None
        self.err_no = errno.ENOSPC

    def __call__(self, path, text, *, exclusive=False):
        self.calls += 1
        if self.fault_at_step == self.calls:
            raise OSError(self.err_no, os.strerror(self.err_no))
        return self.real_write(path, text, exclusive=exclusive)


class FaultInjectionModelTests(unittest.TestCase):
    def _sandbox(self, *, active_target=False):
        tmp = tempfile.TemporaryDirectory(prefix="cg-fault-model-")
        folder = Path(tmp.name).resolve()
        ws = folder / "workspace"
        ws.mkdir()
        store = folder / "store"
        host = FaultHost(active_target=active_target)
        writer = WriteFaultInjector()
        env = {
            **child_environment(folder),
            "COMPACTION_GUARD_STATE_DIR": str(folder / "state"),
            "COMPACTION_GUARD_ANCHOR_ROOT": str(store),
            "COMPACTION_GUARD_DISABLE_GC": "1",
        }
        return tmp, folder, ws, store, host, writer, env

    def _assert_store_invariants(self, ws, store, host, *, max_children=1, check_cid=None):
        self.assertLessEqual(len(host.targets), max_children)
        if not store.exists():
            return
        # 1. All JSON files under .operations, .bindings, .relays must parse cleanly.
        for sub in (".operations", ".bindings", ".relays"):
            sub_dir = store / sub
            if not sub_dir.exists():
                continue
            for p in sub_dir.rglob("*.json"):
                text = private_store.read_private_text(str(p), 65536)
                obj = json.loads(text)
                self.assertIsInstance(obj, dict, str(p))
                digest = obj.get("digest")
                if digest and obj.get("phase") not in ("abandoned", "conflict"):
                    snap = anchor.read_reference(digest, root=str(store))
                    self.assertTrue(snap["ok"], (str(p), snap))

        # 2. Every published snapshot in .snapshots resolves cleanly via read_reference.
        snap_dir = store / ".snapshots"
        if snap_dir.exists():
            for p in snap_dir.glob("*.md"):
                digest = p.stem
                snap = anchor.read_reference(digest, root=str(store))
                self.assertTrue(snap["ok"], (digest, snap))
                if check_cid:
                    binding = anchor.load_binding(check_cid, root=str(store))
                    if binding and binding.get("digest") == digest:
                        scoped = delivery.read_scoped_reference(digest, str(ws), check_cid)
                        self.assertTrue(scoped["ok"], (digest, scoped))

    def _run_with_env(self, env, host, writer):
        stack = mock.patch.dict(os.environ, env, clear=True)
        p_rpc1 = mock.patch.object(relay, "call_conversation_service", side_effect=host.rpc)
        p_rpc2 = mock.patch.object(conversation_service, "call_conversation_service", side_effect=host.rpc)
        p_wr1 = mock.patch.object(private_store, "atomic_write_private", side_effect=writer)
        p_wr2 = mock.patch.object(anchor, "atomic_write_private", side_effect=writer)
        return stack, p_rpc1, p_rpc2, p_wr1, p_wr2

    def _baseline_counts(self, mode, *, do_refresh=False, active_target=False):
        tmp, _, ws, store, host, writer, env = self._sandbox(active_target=active_target)
        try:
            patches = self._run_with_env(env, host, writer)
            with patches[0], patches[1], patches[2], patches[3], patches[4]:
                res = relay.execute_relay(
                    workspace_path=str(ws),
                    anchor_markdown=MD,
                    mode=mode,
                    continue_prompt="Run next step." if mode == "continue" else "",
                    source_cid="source",
                    project_id="p",
                    now_epoch=CLOCK,
                )
                self.assertTrue(res["ok"], res)
                if not do_refresh:
                    return writer.calls, host.rpc_calls
                writer.calls = 0
                host.rpc_calls = 0
                ref = relay.execute_relay(
                    workspace_path=str(ws),
                    anchor_markdown=MD_REFRESH,
                    mode="idle",
                    refresh=True,
                    source_cid="source",
                    project_id="p",
                    now_epoch=CLOCK + 10,
                )
                self.assertTrue(ref["ok"], ref)
                return writer.calls, host.rpc_calls
        finally:
            tmp.cleanup()

    def test_exhaustive_fault_and_recovery_model(self):
        transitions = 0

        # Part 1: Initial relay (idle & continue) write-fault and rpc-fault sweep.
        for mode in ("idle", "continue"):
            instruction = "Run next step." if mode == "continue" else ""
            kw, kr = self._baseline_counts(mode)
            self.assertGreaterEqual(kw, 4)
            self.assertGreaterEqual(kr, 3)

            # Sweep every write boundary with ENOSPC and EIO, testing recover + status + interleaved + abandon.
            for err_no in (errno.ENOSPC, errno.EIO):
                for step in range(1, kw + 1):
                    # Sub-strategy A: recover -> idempotent status & recover/relay convergence
                    tmp, _, ws, store, host, writer, env = self._sandbox()
                    try:
                        writer.fault_at_step = step
                        writer.err_no = err_no
                        patches = self._run_with_env(env, host, writer)
                        with patches[0], patches[1], patches[2], patches[3], patches[4]:
                            failed = relay.execute_relay(
                                workspace_path=str(ws),
                                anchor_markdown=MD,
                                mode=mode,
                                continue_prompt=instruction,
                                source_cid="source",
                                project_id="p",
                                now_epoch=CLOCK,
                            )
                            transitions += 1
                            writer.fault_at_step = None
                            self._assert_store_invariants(ws, store, host, max_children=1)

                            st1 = relay.execute_status(str(ws), "source", detail=True)
                            st2 = relay.execute_status(str(ws), "source", detail=True)
                            self.assertEqual(st1.get("operation"), st2.get("operation"))
                            transitions += 2

                            op = st1.get("operation")
                            # Interleave refresh before recovery; must fail unless already bound, and never spawn a 2nd child.
                            interleaved_ref = relay.execute_relay(
                                workspace_path=str(ws),
                                anchor_markdown=MD_REFRESH,
                                refresh=True,
                                source_cid="source",
                                project_id="p",
                                now_epoch=CLOCK + 1,
                            )
                            if not op or op["phase"] != "bound":
                                self.assertFalse(interleaved_ref["ok"], (step, op, interleaved_ref))
                            else:
                                self.assertTrue(interleaved_ref["ok"], interleaved_ref)
                                self.assertEqual(interleaved_ref["conversation_id"], "target-1")
                            transitions += 1
                            rec = relay.manage_operation(
                                "recover",
                                str(ws),
                                "source",
                                instruction=instruction,
                            )
                            transitions += 1
                            if op and op["phase"] == "writing":
                                # Either writing already committed snapshot HEAD and recovered, or stayed PENDING_DRAFT.
                                if not rec["ok"]:
                                    self.assertEqual(rec["error_code"], "PENDING_DRAFT")
                                    rec = relay.execute_relay(
                                        workspace_path=str(ws),
                                        anchor_markdown=MD,
                                        mode=mode,
                                        continue_prompt=instruction,
                                        source_cid="source",
                                        project_id="p",
                                        now_epoch=CLOCK + 2,
                                    )
                                    transitions += 1
                                    self.assertTrue(rec["ok"], rec)
                            elif op:
                                self.assertTrue(rec["ok"], (step, failed, rec))
                            else:
                                # Failed before .operations journal existed; retry succeeds cleanly.
                                self.assertEqual(rec["error_code"], "NO_PENDING_CREATE")
                                rec = relay.execute_relay(
                                    workspace_path=str(ws),
                                    anchor_markdown=MD,
                                    mode=mode,
                                    continue_prompt=instruction,
                                    source_cid="source",
                                    project_id="p",
                                    now_epoch=CLOCK + 2,
                                )
                                transitions += 1
                                self.assertTrue(rec["ok"], rec)

                            # Idempotent replay & recover after convergence
                            again_rec = relay.manage_operation(
                                "recover", str(ws), "source", instruction=instruction
                            )
                            again_rel = relay.execute_relay(
                                workspace_path=str(ws),
                                anchor_markdown=MD,
                                mode=mode,
                                continue_prompt=instruction,
                                source_cid="source",
                                project_id="p",
                                now_epoch=CLOCK + 3,
                            )
                            self.assertTrue(again_rec["ok"])
                            self.assertTrue(again_rel["ok"])
                            self.assertEqual(again_rec["conversation_id"], "target-1")
                            self.assertEqual(again_rel["conversation_id"], "target-1")
                            self.assertEqual(len(host.targets), 1)
                            transitions += 2
                            self._assert_store_invariants(ws, store, host, max_children=1, check_cid="target-1")
                    finally:
                        tmp.cleanup()

                    # Sub-strategy B: abandon-draft / force-new when pre-dispatch
                    tmp, _, ws, store, host, writer, env = self._sandbox()
                    try:
                        writer.fault_at_step = step
                        writer.err_no = err_no
                        patches = self._run_with_env(env, host, writer)
                        with patches[0], patches[1], patches[2], patches[3], patches[4]:
                            relay.execute_relay(
                                workspace_path=str(ws),
                                anchor_markdown=MD,
                                mode=mode,
                                continue_prompt=instruction,
                                source_cid="source",
                                project_id="p",
                                now_epoch=CLOCK,
                            )
                            writer.fault_at_step = None
                            st = relay.execute_status(str(ws), "source", detail=True)
                            op = st.get("operation")
                            if op and relay_core.may_abandon(op["phase"]):
                                ab1 = relay.manage_operation(
                                    "abandon-draft",
                                    str(ws),
                                    "source",
                                    operation_id=op["operation_id"],
                                )
                                ab2 = relay.manage_operation(
                                    "abandon-draft",
                                    str(ws),
                                    "source",
                                    operation_id=op["operation_id"],
                                )
                                self.assertTrue(ab1["ok"], ab1)
                                self.assertTrue(ab2["ok"], ab2)
                                transitions += 2
                                fork = relay.execute_relay(
                                    workspace_path=str(ws),
                                    anchor_markdown=MD_FORK,
                                    force_new=True,
                                    source_cid="source",
                                    project_id="p",
                                    now_epoch=CLOCK + 4,
                                )
                                self.assertTrue(fork["ok"], fork)
                                transitions += 1
                            elif op and op["phase"] == "dispatching":
                                ab = relay.manage_operation(
                                    "abandon-draft",
                                    str(ws),
                                    "source",
                                    operation_id=op["operation_id"],
                                )
                                self.assertEqual(ab["error_code"], "DRAFT_NOT_ABANDONABLE")
                                fn = relay.execute_relay(
                                    workspace_path=str(ws),
                                    anchor_markdown=MD_FORK,
                                    force_new=True,
                                    source_cid="source",
                                    project_id="p",
                                    now_epoch=CLOCK + 4,
                                )
                                self.assertEqual(fn["error_code"], "PENDING_CREATE")
                                transitions += 2
                            self._assert_store_invariants(ws, store, host, max_children=1)
                    finally:
                        tmp.cleanup()

            # Sweep every RPC step with SERVICE_OFFLINE, CREATE_UNKNOWN_BEFORE, CREATE_UNKNOWN_AFTER, STALE_METADATA.
            for fault_kind in (
                "SERVICE_OFFLINE",
                "CREATE_UNKNOWN_BEFORE",
                "CREATE_UNKNOWN_AFTER",
                "STALE_METADATA",
            ):
                for r_step in range(1, kr + 1):
                    tmp, _, ws, store, host, writer, env = self._sandbox()
                    try:
                        host.fault_at_step = r_step
                        host.fault_kind = fault_kind
                        patches = self._run_with_env(env, host, writer)
                        with patches[0], patches[1], patches[2], patches[3], patches[4]:
                            res = relay.execute_relay(
                                workspace_path=str(ws),
                                anchor_markdown=MD,
                                mode=mode,
                                continue_prompt=instruction,
                                source_cid="source",
                                project_id="p",
                                now_epoch=CLOCK,
                            )
                            transitions += 1
                            host.fault_at_step = None
                            host.fault_kind = None
                            self._assert_store_invariants(ws, store, host, max_children=1)

                            st = relay.execute_status(str(ws), "source", detail=True)
                            transitions += 1
                            op = st.get("operation")
                            if res["ok"]:
                                # e.g. UpdateConversation fault is non-fatal after child created & bound.
                                self.assertEqual(len(host.targets), 1)
                                continue

                            # Interleave --force-new to verify safety under pending state.
                            if op and op["phase"] == "dispatching":
                                fn = relay.execute_relay(
                                    workspace_path=str(ws),
                                    anchor_markdown=MD_FORK,
                                    force_new=True,
                                    source_cid="source",
                                    project_id="p",
                                    now_epoch=CLOCK + 1,
                                )
                                self.assertEqual(fn["error_code"], "PENDING_CREATE")
                                transitions += 1

                            rec = relay.manage_operation(
                                "recover", str(ws), "source", instruction=instruction
                            )
                            transitions += 1
                            if len(host.targets) == 1:
                                # Server accepted CreateConversation; recover MUST reconcile to target-1 without a 2nd create.
                                self.assertTrue(rec["ok"], (fault_kind, r_step, rec))
                                self.assertEqual(rec["conversation_id"], "target-1")
                                self.assertEqual(host.create_count, 1)
                            elif op and op["phase"] == "dispatching":
                                # Create never succeeded on server; recover stays conservative CREATE_UNKNOWN.
                                self.assertEqual(rec["error_code"], "CREATE_UNKNOWN")
                                self.assertEqual(host.create_count, 0)
                            else:
                                self.assertTrue(rec["ok"], (fault_kind, r_step, rec))
                                self.assertEqual(len(host.targets), 1)
                            self._assert_store_invariants(ws, store, host, max_children=1)
                    finally:
                        tmp.cleanup()

        # Part 2: Refresh flow (both waiting target and active target) write + RPC fault sweep.
        for active_target in (False, True):
            krw, krr = self._baseline_counts("idle", do_refresh=True, active_target=active_target)
            for step in range(1, krw + 1):
                tmp, _, ws, store, host, writer, env = self._sandbox(active_target=active_target)
                try:
                    patches = self._run_with_env(env, host, writer)
                    with patches[0], patches[1], patches[2], patches[3], patches[4]:
                        first = relay.execute_relay(
                            workspace_path=str(ws),
                            anchor_markdown=MD,
                            source_cid="source",
                            project_id="p",
                            now_epoch=CLOCK,
                        )
                        self.assertTrue(first["ok"])
                        writer.calls = 0
                        writer.fault_at_step = step
                        writer.err_no = errno.ENOSPC
                        failed_ref = relay.execute_relay(
                            workspace_path=str(ws),
                            anchor_markdown=MD_REFRESH,
                            refresh=True,
                            source_cid="source",
                            project_id="p",
                            now_epoch=CLOCK + 10,
                        )
                        transitions += 1
                        writer.fault_at_step = None
                        self.assertFalse(failed_ref["ok"])
                        self._assert_store_invariants(ws, store, host, max_children=1)

                        # Interleave --force-new against pending refresh vs bound.
                        st = relay.execute_status(str(ws), "source", detail=True)
                        op = st.get("operation")
                        if op and op["phase"] in ("writing_refresh", "refreshing"):
                            fn = relay.execute_relay(
                                workspace_path=str(ws),
                                anchor_markdown=MD_FORK,
                                force_new=True,
                                source_cid="source",
                                project_id="p",
                                now_epoch=CLOCK + 10,
                            )
                            self.assertEqual(fn["error_code"], "PENDING_REFRESH")
                            transitions += 1
                        transitions += 1
                        # Replay exact refresh to converge
                        conv = relay.execute_relay(
                            workspace_path=str(ws),
                            anchor_markdown=MD_REFRESH,
                            refresh=True,
                            source_cid="source",
                            project_id="p",
                            now_epoch=CLOCK + 11,
                        )
                        self.assertTrue(conv["ok"], (active_target, step, st, conv))
                        self.assertEqual(conv["conversation_id"], "target-1")
                        self.assertEqual(len(host.targets), 1)
                        transitions += 1
                        # Idempotent recover & status
                        st_after = relay.execute_status(str(ws), "source", detail=True)
                        rec_after = relay.manage_operation("recover", str(ws), "source")
                        self.assertEqual(st_after["operation"]["phase"], "bound")
                        self.assertTrue(rec_after["ok"])
                        self.assertEqual(rec_after["conversation_id"], "target-1")
                        transitions += 2
                        self._assert_store_invariants(ws, store, host, max_children=1, check_cid="target-1")
                finally:
                    tmp.cleanup()

            for r_step in range(1, krr + 1):
                tmp, _, ws, store, host, writer, env = self._sandbox(active_target=active_target)
                try:
                    patches = self._run_with_env(env, host, writer)
                    with patches[0], patches[1], patches[2], patches[3], patches[4]:
                        first = relay.execute_relay(
                            workspace_path=str(ws),
                            anchor_markdown=MD,
                            source_cid="source",
                            project_id="p",
                            now_epoch=CLOCK,
                        )
                        self.assertTrue(first["ok"])
                        host.rpc_calls = 0
                        host.fault_at_step = r_step
                        host.fault_kind = "SERVICE_OFFLINE"
                        failed_ref = relay.execute_relay(
                            workspace_path=str(ws),
                            anchor_markdown=MD_REFRESH,
                            refresh=True,
                            source_cid="source",
                            project_id="p",
                            now_epoch=CLOCK + 10,
                        )
                        transitions += 1
                        host.fault_at_step = None
                        self.assertFalse(failed_ref["ok"])
                        conv = relay.execute_relay(
                            workspace_path=str(ws),
                            anchor_markdown=MD_REFRESH,
                            refresh=True,
                            source_cid="source",
                            project_id="p",
                            now_epoch=CLOCK + 11,
                        )
                        self.assertTrue(conv["ok"], conv)
                        self.assertEqual(len(host.targets), 1)
                        transitions += 1
                        self._assert_store_invariants(ws, store, host, max_children=1)
                finally:
                    tmp.cleanup()

        # Part 3: Chained faults inside manage_operation("recover") itself after offline prepared state.
        tmp0, _, ws0, store0, host0, writer0, env0 = self._sandbox()
        try:
            patches = self._run_with_env(env0, host0, writer0)
            with patches[0], patches[1], patches[2], patches[3], patches[4]:
                host0.fault_at_step = 2
                host0.fault_kind = "SERVICE_OFFLINE"
                offline = relay.execute_relay(
                    workspace_path=str(ws0),
                    anchor_markdown=MD,
                    source_cid="source",
                    project_id="p",
                    now_epoch=CLOCK,
                )
                self.assertEqual(offline["error_code"], "SERVICE_OFFLINE")
                host0.fault_at_step = None
                writer0.calls = 0
                rec_ok = relay.manage_operation("recover", str(ws0), "source")
                self.assertTrue(rec_ok["ok"])
                k_rec_writes = writer0.calls
        finally:
            tmp0.cleanup()

        for step in range(1, k_rec_writes + 1):
            tmp, _, ws, store, host, writer, env = self._sandbox()
            try:
                patches = self._run_with_env(env, host, writer)
                with patches[0], patches[1], patches[2], patches[3], patches[4]:
                    host.fault_at_step = 2
                    host.fault_kind = "SERVICE_OFFLINE"
                    offline = relay.execute_relay(
                        workspace_path=str(ws),
                        anchor_markdown=MD,
                        source_cid="source",
                        project_id="p",
                        now_epoch=CLOCK,
                    )
                    self.assertEqual(offline["error_code"], "SERVICE_OFFLINE")
                    host.fault_at_step = None
                    writer.calls = 0
                    writer.fault_at_step = step
                    writer.err_no = errno.EIO
                    rec_fail = relay.manage_operation("recover", str(ws), "source")
                    transitions += 1
                    self.assertFalse(rec_fail["ok"])
                    writer.fault_at_step = None
                    rec_done = relay.manage_operation("recover", str(ws), "source")
                    transitions += 1
                    if len(host.targets) == 1:
                        self.assertTrue(rec_done["ok"], (step, rec_done))
                        self.assertEqual(rec_done["conversation_id"], "target-1")
                    else:
                        self.assertEqual(rec_done["error_code"], "CREATE_UNKNOWN")
                    self.assertEqual(host.create_count, len(host.targets))
                    self._assert_store_invariants(ws, store, host, max_children=1)
            finally:
                tmp.cleanup()

        self.assertGreaterEqual(transitions, 400, f"Expected >=400 transitions, got {transitions}")


if __name__ == "__main__":
    unittest.main()
