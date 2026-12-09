"""Generated QR and force-trace conjunction; no private keys are written."""

import argparse
import json
from pathlib import Path

from modality_trust import Action, Denied, Signer, digest
from modality_trust.composition import CompositionGateway, grant
from openast.handoff import respond as sight_response
from openast.visual import decode, encode
from openatt.handoff import respond as tactile_response
from openatt.trace import simulate, write_csv


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    display, controller, owner = (
        Signer.generate(name) for name in ("display", "controller", "owner")
    )
    action = Action(
        "agent",
        "record",
        "order/42",
        "pickup",
        {"statement_digest": digest({"ready": True})},
    )
    gateway = CompositionGateway(
        str(args.output / "state.sqlite3"),
        audience="local-demo",
        attesters={
            "sight": {"display": display.public_key},
            "tactile": {"controller": controller.public_key},
        },
        delegators={"owner": owner.public_key},
    )
    challenges = gateway.challenge_set(action)
    token = grant(owner, gateway.profile(action), now=gateway.clock())
    gateway.register_grant(token)
    image = args.output / "display.png"
    encode(
        sight_response(
            display,
            challenges["challenges"]["sight"],
            action,
            {"ready": True},
            now=gateway.clock(),
        ),
    ).save(image)
    samples = simulate(challenges["challenges"]["tactile"])
    write_csv(args.output / "generated-trace.csv", samples)
    evidence = {
        "sight": decode(image),
        "tactile": tactile_response(
            controller,
            challenges["challenges"]["tactile"],
            action,
            samples,
            now=gateway.clock(),
        ),
    }
    try:
        gateway.commit_composition(
            {"sight": evidence["sight"]}, token, action, challenges["interaction_id"]
        )
    except Denied:
        pass
    else:
        raise AssertionError("missing tactile evidence was accepted")
    receipt = gateway.commit_composition(
        evidence, token, action, challenges["interaction_id"]
    )
    try:
        gateway.commit_composition(
            evidence, token, action, challenges["interaction_id"]
        )
    except Denied:
        pass
    else:
        raise AssertionError("replay was accepted")
    print(
        json.dumps(
            {"receipt": receipt, "missing_leg_denied": True, "replay_denied": True},
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
