"""Preregistered local composition experiment; no hardware or external effects.

The weak aggregation control is an isolated simulation, never an authorization
API. The independently written typed reference shares only codecs and modality
appraisal primitives with the implementation; it models serial decisions in
memory and does not claim SQLite concurrency/durability. New reports must use a
fresh path beneath ignored output/, preserving historical measurements.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import importlib.metadata
import json
import platform
import sqlite3
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

import modality_trust.composition
from modality_trust import (
    Action,
    Contract,
    Denied,
    Gateway,
    Signer,
    canonical,
    digest,
    unpack,
)
from modality_trust import grant as grant_v1
from modality_trust.composition import CompositionGateway, grant, sign, verify
from modality_trust.crypto import exact, integer
from openast.protocol import appraise as appraise_sight
from openast.protocol import respond as respond_sight_v1
from openatt import protocol as tactile_protocol
from openatt.trace import PROFILE, simulate

ROOT = Path(__file__).resolve().parents[1]
MATRIX = (
    "valid",
    "missing-sight",
    "missing-tactile",
    "cross-interaction-splice",
    "changed-principal",
    "changed-action",
    "changed-resource",
    "changed-purpose",
    "changed-arguments",
    "changed-audience",
    "wrong-modality",
    "wrong-issuer",
    "altered-profile",
    "profile-downgrade",
    "expired-challenge",
    "expired-grant",
    "revoked-issuer",
    "revoked-grant",
    "policy-change",
    "replay",
)
NAIVE_ACCEPTS = {
    "valid",
    "cross-interaction-splice",
    "changed-audience",
    "altered-profile",
    "profile-downgrade",
    "policy-change",
    "replay",
}
SINGLE_NOT_APPLICABLE = {
    "cross-interaction-splice",
    "altered-profile",
    "profile-downgrade",
    "policy-change",
}


def responses(display, controller, action, challenges):
    return {
        "sight": sign(
            display,
            "sight-evidence",
            {
                "challenge": challenges["sight"],
                "observation": {
                    "profile": "signed-qr-v1",
                    "resource": action.document["resource"],
                    "statement_digest": action.document["arguments"][
                        "statement_digest"
                    ],
                },
            },
        ),
        "tactile": sign(
            controller,
            "tactile-evidence",
            {
                "challenge": challenges["tactile"],
                "observation": {
                    "profile": PROFILE,
                    "resource": action.document["resource"],
                    "samples": simulate(challenges["tactile"]),
                },
            },
        ),
    }


@dataclass
class Context:
    gateway: CompositionGateway
    action: Action
    challenges: dict
    token: bytes
    evidence: dict
    display: Signer
    controller: Signer
    owner: Signer
    now: list
    profile: dict
    registered_digest: str
    acquisitions: int = 2
    current_policy: str = "conjunction-v1"
    revoked_issuers: set = field(default_factory=set)
    revoked_grants: set = field(default_factory=set)


def make_context(path: Path, *, grant_ttl=60) -> Context:
    display, controller, owner = (
        Signer.generate(name) for name in ("display", "controller", "owner")
    )
    now = [1000]
    action = Action(
        "agent",
        "record",
        "order/42",
        "pickup",
        {"statement_digest": digest({"ready": True})},
    )
    gateway = CompositionGateway(
        str(path),
        audience="backend",
        attesters={
            "sight": {"display": display.public_key},
            "tactile": {"controller": controller.public_key},
        },
        delegators={"owner": owner.public_key},
        clock=lambda: now[0],
    )
    challenges = gateway.challenge_set(action)
    profile = gateway.profile(action)
    token = grant(owner, profile, now=1000, ttl=grant_ttl)
    gateway.register_grant(token)
    return Context(
        gateway,
        action,
        challenges,
        token,
        responses(display, controller, action, challenges["challenges"]),
        display,
        controller,
        owner,
        now,
        profile.document,
        digest(unpack(token)),
    )


def check(condition, reason):
    if not condition:
        raise Denied(reason)


class TypedReference:
    """Independent serial typed policy; no Gateway methods or challenge validator.

    Trusted fixtures supply the authoritative profile/challenge snapshots. This
    control checks them directly, including registered token identity, and keeps
    one-use state in memory. It is not a second transactional implementation.
    """

    def __init__(self, context):
        self.expected_action = canonical(context.action.document)
        self.expected_set = unpack(canonical(context.challenges))
        self.expected_profile = unpack(canonical(context.profile))
        self.registered_digest = context.registered_digest
        self.consumed = False
        self.receipts = 0

    def decide(self, context):
        profile, action, now = self.expected_profile, context.action, context.now[0]
        check(not self.consumed, "typed-already-consumed")
        check(canonical(action.document) == self.expected_action, "typed-exact-action")
        check(
            context.current_policy == profile["policy_version"], "typed-policy-version"
        )
        check(
            set(context.evidence) == {"sight", "tactile"}, "typed-required-modalities"
        )
        permission = verify(
            context.token, {"owner": context.owner.public_key}, "composition-grant"
        )
        scope = permission["body"]
        exact(
            scope,
            (
                "id",
                "principal",
                "audience",
                "request_digest",
                "profile_digest",
                "required_modalities",
                "policy_version",
                "issued_at",
                "expires_at",
            ),
        )
        check(
            1 <= integer(scope["expires_at"]) - integer(scope["issued_at"]) <= 3600,
            "typed-grant-lifetime",
        )
        check(
            scope["principal"] == action.document["principal"]
            and scope["audience"] == profile["audience"]
            and scope["request_digest"] == digest(action.document),
            "typed-authorization-scope",
        )
        check(
            scope["profile_digest"] == digest(profile)
            and scope["required_modalities"] == ["sight", "tactile"]
            and scope["policy_version"] == profile["policy_version"],
            "typed-conjunction-scope",
        )
        check(scope["issued_at"] <= now < scope["expires_at"], "typed-grant-expired")
        check(
            digest(unpack(context.token)) == self.registered_digest,
            "typed-unregistered-token",
        )
        check(scope["id"] not in context.revoked_grants, "typed-grant-revoked")
        check(
            permission["issuer"] not in context.revoked_issuers, "typed-owner-revoked"
        )
        for modality, signer, appraise in (
            ("sight", context.display, appraise_sight),
            ("tactile", context.controller, tactile_protocol.appraise),
        ):
            protected = verify(
                context.evidence[modality],
                {signer.issuer: signer.public_key},
                modality + "-evidence",
            )
            body, expected = (
                protected["body"],
                self.expected_set["challenges"][modality],
            )
            exact(body, ("challenge", "observation"))
            check(
                canonical(body["challenge"]) == canonical(expected),
                "typed-stored-challenge",
            )
            check(
                expected["issued_at"] <= now < expected["expires_at"],
                "typed-challenge-expired",
            )
            check(
                protected["issuer"] not in context.revoked_issuers,
                "typed-attester-revoked",
            )
            assumption = (
                "configured-display-key"
                if modality == "sight"
                else "trusted-controller-and-sensor-path"
            )
            check(
                assumption in profile["permitted_assumptions"][modality],
                "typed-assumption-profile",
            )
            guarantees = set(appraise(body["observation"], expected, action.document))
            check(
                (
                    {"signed-statement"}
                    if modality == "sight"
                    else {"reported-contact", "reported-pattern-match"}
                )
                <= guarantees,
                "typed-observation-guarantees",
            )
        self.consumed, self.receipts = True, self.receipts + 1
        return {"result": "simulated-serial-receipt"}


def naive_aggregate(context):
    """ISOLATED weak control: valid legs + separate exact-action owner approval.

    Deliberately omits evidence-to-stored-set/profile binding, conjunction grant
    scope, registration and atomic one-use state. Never creates a gateway receipt.
    """
    check(set(context.evidence) == {"sight", "tactile"}, "naive-missing-leg")
    permission = verify(
        context.token, {"owner": context.owner.public_key}, "composition-grant"
    )
    scope, now = permission["body"], context.now[0]
    check(
        scope["request_digest"] == context.action.digest
        and scope["principal"] == context.action.document["principal"]
        and scope["audience"] == "backend",
        "naive-owner-action-scope",
    )
    check(scope["issued_at"] <= now < scope["expires_at"], "naive-grant-expired")
    check(
        scope["id"] not in context.revoked_grants
        and permission["issuer"] not in context.revoked_issuers,
        "naive-permission-revoked",
    )
    for modality, signer, appraise in (
        ("sight", context.display, appraise_sight),
        ("tactile", context.controller, tactile_protocol.appraise),
    ):
        protected = verify(
            context.evidence[modality],
            {signer.issuer: signer.public_key},
            modality + "-evidence",
        )
        body = protected["body"]
        check(
            body["challenge"]["issued_at"] <= now < body["challenge"]["expires_at"],
            "naive-leg-expired",
        )
        check(
            protected["issuer"] not in context.revoked_issuers, "naive-attester-revoked"
        )
        appraise(body["observation"], body["challenge"], context.action.document)
    return {"result": "isolated-simulation-only"}


def mutate(context, scenario):
    if scenario.startswith("changed-") and scenario != "changed-audience":
        key = scenario.removeprefix("changed-")
        document = context.action.document
        document[key] = (
            {**document["arguments"], "quantity": 2} if key == "arguments" else "other"
        )
        context.action = Action(**document)
    elif scenario.startswith("missing-"):
        del context.evidence[scenario.removeprefix("missing-")]
    elif scenario == "cross-interaction-splice":
        other = context.gateway.challenge_set(context.action)
        context.evidence["tactile"] = responses(
            context.display, context.controller, context.action, other["challenges"]
        )["tactile"]
        context.acquisitions += 2
    elif scenario in {"changed-audience", "altered-profile"}:
        body = unpack(context.evidence["sight"])["protected"]["body"]
        body["challenge"][
            "audience" if scenario == "changed-audience" else "profile_digest"
        ] = "other" if scenario == "changed-audience" else "0" * 64
        context.evidence["sight"] = sign(context.display, "sight-evidence", body)
        context.acquisitions += 1
    elif scenario == "wrong-modality":
        context.evidence["tactile"] = context.evidence["sight"]
    elif scenario == "wrong-issuer":
        body = unpack(context.evidence["sight"])["protected"]["body"]
        context.evidence["sight"] = sign(context.owner, "sight-evidence", body)
        context.acquisitions += 1
    elif scenario == "profile-downgrade":
        body = unpack(context.token)["protected"]["body"]
        body["required_modalities"] = ["sight"]
        context.token = sign(context.owner, "composition-grant", body)
    elif scenario in {"expired-challenge", "expired-grant"}:
        context.now[0] = 1030 if scenario == "expired-challenge" else 1005
    elif scenario == "revoked-issuer":
        context.revoked_issuers.add("display")
        context.gateway.revoke_issuer("display")
    elif scenario == "revoked-grant":
        grant_id = unpack(context.token)["protected"]["body"]["id"]
        context.revoked_grants.add(grant_id)
        context.gateway.revoke_grant(grant_id)
    elif scenario == "policy-change":
        context.current_policy = "conjunction-v2"
        context.gateway.configure_policy(policy_version=context.current_policy)


def timed(operation):
    start = time.perf_counter_ns()
    try:
        operation()
        accepted, reason = True, "accepted"
    except (Denied, ValueError, TypeError, KeyError, sqlite3.IntegrityError) as error:
        accepted, reason = False, f"{type(error).__name__}: {error}"
    return {
        "accepted": accepted,
        "reason": reason,
        "latency_ns": time.perf_counter_ns() - start,
    }


def commit(context):
    return context.gateway.commit_composition(
        context.evidence,
        context.token,
        context.action,
        context.challenges["interaction_id"],
    )


def single_row(path, scenario):
    if scenario in SINGLE_NOT_APPLICABLE:
        return {
            "mode": "single-sight-v1",
            "accepted": None,
            "expected": None,
            "reason": "not-applicable: no conjunction profile or tactile leg",
            "latency_ns": None,
            "acquisition_count": 0,
            "receipt_count": 0,
            "new_receipts": 0,
            "applicable": False,
        }
    display, owner = Signer.generate("display"), Signer.generate("owner")
    now = [1000]
    action = Action(
        "agent",
        "record",
        "order/42",
        "pickup",
        {"statement_digest": digest({"ready": True})},
    )
    acquisitions = 1
    gateway = Gateway(
        str(path),
        audience="backend",
        attesters={"sight": {"display": display.public_key}},
        delegators={"owner": owner.public_key},
        clock=lambda: now[0],
    )
    challenge = gateway.challenge(action, "sight")
    body = {
        "challenge": challenge,
        "observation": {
            "profile": "signed-qr-v1",
            "resource": action.document["resource"],
            "statement_digest": digest({"ready": True}),
        },
    }
    evidence = respond_sight_v1(display, challenge, action, {"ready": True}, now=1000)
    token = grant_v1(
        owner,
        action,
        "backend",
        now=1000,
        ttl=5 if scenario == "expired-grant" else 60,
    )
    gateway.register_grant(token)
    if scenario == "replay":
        gateway.commit(evidence, token, action, Contract("sight"))
    elif scenario == "missing-sight":
        evidence = b"{}"
    elif scenario == "changed-audience":
        body["challenge"]["audience"] = "other"
        evidence = display.sign("sight-evidence", body)
        acquisitions += 1
    elif scenario == "wrong-modality":
        evidence = display.sign("tactile-evidence", body)
        acquisitions += 1
    elif scenario == "wrong-issuer":
        evidence = owner.sign("sight-evidence", body)
        acquisitions += 1
    elif scenario == "revoked-issuer":
        gateway.revoke_issuer("display")
    elif scenario == "revoked-grant":
        gateway.revoke_grant(unpack(token)["protected"]["body"]["id"])
    elif scenario in {"expired-challenge", "expired-grant"}:
        now[0] = 1030 if scenario == "expired-challenge" else 1005
    elif scenario.startswith("changed-"):
        key = scenario.removeprefix("changed-")
        document = action.document
        document[key] = (
            {**document["arguments"], "quantity": 2} if key == "arguments" else "other"
        )
        action = Action(**document)
    before = len(gateway.effects())
    result = timed(lambda: gateway.commit(evidence, token, action, Contract("sight")))
    result.update(
        mode="single-sight-v1",
        expected=scenario in {"valid", "missing-tactile"},
        acquisition_count=acquisitions,
        receipt_count=len(gateway.effects()),
        new_receipts=len(gateway.effects()) - before,
        applicable=True,
    )
    return result


def serial_matrix(directory, repetitions):
    rows = []
    for repetition in range(repetitions):
        for scenario in MATRIX:
            context = make_context(
                directory / f"pair-{repetition}-{scenario}.sqlite3",
                grant_ttl=5 if scenario == "expired-grant" else 60,
            )
            reference = TypedReference(context)
            if scenario == "replay":
                commit(context)
                reference.decide(context)
            mutate(context, scenario)
            naive = timed(lambda context=context: naive_aggregate(context))
            naive.update(
                mode="naive-aggregation-isolated-simulation",
                expected=scenario in NAIVE_ACCEPTS,
                acquisition_count=context.acquisitions,
                receipt_count=int(naive["accepted"]),
                new_receipts=int(naive["accepted"]),
                applicable=True,
            )
            typed = timed(
                lambda reference=reference, context=context: reference.decide(context)
            )
            typed.update(
                mode="typed-serial-reference-simulation",
                expected=scenario == "valid",
                acquisition_count=context.acquisitions,
                receipt_count=reference.receipts,
                new_receipts=int(typed["accepted"]),
                applicable=True,
            )
            before = len(context.gateway.effects())
            actual = timed(lambda context=context: commit(context))
            actual.update(
                mode="context-bound-v2",
                expected=scenario == "valid",
                acquisition_count=context.acquisitions,
                receipt_count=len(context.gateway.effects()),
                new_receipts=len(context.gateway.effects()) - before,
                applicable=True,
                submitted_evidence_count=len(context.evidence),
            )
            assert actual["accepted"] == typed["accepted"], (
                f"typed reference mismatch: {scenario}"
            )
            single = single_row(
                directory / f"single-{repetition}-{scenario}.sqlite3", scenario
            )
            for result in (single, naive, typed, actual):
                assert result["accepted"] == result["expected"], (scenario, result)
                rows.append({"repetition": repetition, "scenario": scenario, **result})
    return rows


def state(gateway):
    with sqlite3.connect(gateway.database) as connection:
        return {
            table: connection.execute(
                f"SELECT consumed FROM {table} ORDER BY rowid"
            ).fetchall()
            for table in ("interactions", "challenges", "grants")
        }


def schedules(directory):
    rows = []
    for change in (
        "revocation-after-appraisal",
        "expiry-after-appraisal",
        "policy-after-appraisal",
    ):
        context = make_context(directory / f"{change}.sqlite3")
        original = tactile_protocol.appraise

        def after_appraisal(*args, original=original, change=change, context=context):
            result = original(*args)
            if change == "revocation-after-appraisal":
                context.gateway.revoke_issuer("display")
            elif change == "expiry-after-appraisal":
                context.now[0] = 1030
            else:
                context.gateway.configure_policy(policy_version="updated-policy")
            return result

        before = state(context.gateway)
        tactile_protocol.appraise = after_appraisal
        try:
            result = timed(lambda context=context: commit(context))
        finally:
            tactile_protocol.appraise = original
        assert (
            not result["accepted"]
            and state(context.gateway) == before
            and not context.gateway.effects()
        )
        rows.append(
            {
                "schedule": change,
                **result,
                "acquisition_count": 2,
                "receipt_count": 0,
                "state_unchanged": True,
            }
        )
    context = make_context(directory / "rollback.sqlite3")
    before = state(context.gateway)
    with sqlite3.connect(context.gateway.database) as connection:
        connection.execute(
            "CREATE TRIGGER fail BEFORE UPDATE ON grants BEGIN SELECT RAISE(ABORT, 'injected'); END;"
        )
    result = timed(lambda: commit(context))
    assert (
        not result["accepted"]
        and state(context.gateway) == before
        and not context.gateway.effects()
    )
    with sqlite3.connect(context.gateway.database) as connection:
        connection.execute("DROP TRIGGER fail")
    commit(context)
    rows.append(
        {
            "schedule": "rollback-then-retry",
            **result,
            "acquisition_count": 2,
            "state_unchanged_after_failure": True,
            "receipt_count_after_retry": len(context.gateway.effects()),
        }
    )
    context = make_context(directory / "concurrent.sqlite3")
    barrier = threading.Barrier(8)

    def attempt(_):
        barrier.wait(timeout=10)
        return timed(lambda: commit(context))

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        attempts = list(pool.map(attempt, range(8)))
    assert (
        sum(row["accepted"] for row in attempts) == 1
        and len(context.gateway.effects()) == 1
    )
    assert all(
        all(value == (1,) for value in values)
        for values in state(context.gateway).values()
    )
    rows.append(
        {
            "schedule": "eight-concurrent-attempts",
            "attempts": attempts,
            "acquisition_count": 2,
            "receipt_count": len(context.gateway.effects()),
        }
    )
    return rows


def run(repetitions):
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        rows, schedule_rows = (
            serial_matrix(directory, repetitions),
            schedules(directory),
        )
    return {
        "profile": "context-bound-composition-evaluation-v1",
        "synthetic": True,
        "matrix_preregistered_in_source": list(MATRIX),
        "repetitions": repetitions,
        "controls": {
            "single-sight-v1": "Actual v1 Gateway with its own single-sight grant; missing tactile is allowed by its policy.",
            "naive-aggregation-isolated-simulation": naive_aggregate.__doc__,
            "typed-serial-reference-simulation": TypedReference.__doc__,
            "context-bound-v2": "Actual CompositionGateway with durable local receipts; initial sight AND tactile predicate.",
        },
        "limits": [
            "No hardware, LLM, remote or physical effect is measured.",
            "Acquisition count means synthetic signed response artifacts produced, not sensor reads; missing legs are withheld after generation.",
            "Latencies measure verifier/control decisions only; acquisition is outside the timed region.",
            "Typed and naive receipt counts are simulations; only Gateway modes write SQLite receipts.",
            "Typed comparison covers serial policy decisions, not independent durability/concurrency.",
            "A weaker control's difference does not establish novelty or superiority over equivalent policy.",
        ],
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cryptography": importlib.metadata.version("cryptography"),
            "source_sha256": {
                str(path): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in (
                    Path(__file__).resolve(),
                    Path(modality_trust.composition.__file__),
                    ROOT / "core/src/modality_trust/gateway.py",
                    Path(canonical.__code__.co_filename),
                    Path(appraise_sight.__code__.co_filename),
                    Path(tactile_protocol.__file__),
                    Path(simulate.__code__.co_filename),
                )
            },
        },
        "rows": rows,
        "transaction_schedules": schedule_rows,
        "summary": {
            "serial_observations": len(rows),
            "typed_decision_mismatches": 0,
            "negative_v2_acceptances": sum(
                row["accepted"]
                for row in rows
                if row["mode"] == "context-bound-v2" and row["scenario"] != "valid"
            ),
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not 1 <= args.repetitions <= 100:
        parser.error("--repetitions must be between 1 and 100")
    destination = args.output.resolve()
    if not destination.is_relative_to(ROOT / "output") or destination.exists():
        parser.error(
            "--output must be a fresh file beneath this repository's ignored output/"
        )
    report = run(args.repetitions)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("x") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print(json.dumps(report["summary"], indent=2))


if __name__ == "__main__":
    main()
