"""Offline WWAP-SERVICE/0.1 examples. No network, transactions or real keys."""

import argparse
import json

from wwaa_core.service_starter import demo_callbacks, template
from wwaa_core.services import Directory, publish, withdraw

# These previews belong to the example providers. They are not protocol fields.
EXAMPLES = {
    "OpenRide": ("ride.estimate", {"pickup_minutes": 7, "seats": 2}),
    "OpenStay": ("stay.availability", {"nights": 3, "guests": 2}),
    "OpenMarket": ("market.stock", {"sku": "lamp-01", "available": 4}),
    "OpenWork": ("work.availability", {"skill": "illustration", "hours": 6}),
}
NOW = 1_900_000_000
SOURCES = ("https://mirror.example", "https://publisher.example")


def search(directory, app, *, audience="demo", now=NOW):
    """Only show a preview when the directory knows of no gaps."""
    capability, preview = EXAMPLES[app]
    page = directory.search(
        capability, audience=audience, now=now, scope="demo:preview-v1", observer="demo:client",
        issuers=[f"demo:{app}"], trials=True, effect="observe", paid="free", terms="terms-v1",
    )
    if not page.complete:
        return {"status": "wait", "reasons": list(page.reasons)}
    if not page.matches:
        return {"status": "no_match"}
    offer = directory.offer(page.matches[0].offer_id, audience=audience, now=now)
    return {"status": "trial", "capability": offer["capability"], "preview": preview}


def service_offer(app):
    body = template("service", EXAMPLES[app][0])
    body.update(issuer=f"demo:{app}", endpoint=f"https://publisher.example/{app}")
    return body


def trial(app):
    """Discover one free observing service in an isolated SDK directory."""
    sign, verify = demo_callbacks()
    body = service_offer(app)
    directory = Directory(verify)
    directory.ingest(publish(body, lambda message: sign(body["issuer"], message)))
    return search(directory, app)


def exercise(app):
    """A mirror has an old offer. The publisher withdrew it under a newer key."""
    old_sign, old_verify = demo_callbacks()
    new_sign, new_verify = demo_callbacks()
    trusted = [old_verify]

    def verify(issuer, message, token):
        return any(check(issuer, message, token) for check in trusted)

    body = service_offer(app)
    active = publish(body, lambda message: old_sign(body["issuer"], message))
    ended = withdraw(body, 2, lambda message: new_sign(body["issuer"], message))
    # The two approved sources live entirely in memory.
    manifests = {
        origin + "/wwap/manifest": json.dumps({"service_catalog": [json.loads(record)]}).encode()
        for origin, record in zip(SOURCES, (active, ended), strict=True)
    }
    directory = Directory(verify)
    directory.refresh(SOURCES, manifests.__getitem__, all_sources=True)
    results = {"first_search": search(directory, app)}

    # The new policy can authenticate records the previous one refused (AMB-054).
    trusted.append(new_verify)
    directory.key_accepted()
    results["key_accepted"] = search(directory, app)
    directory.refresh(SOURCES[:1], manifests.__getitem__)
    results["mirror_only"] = search(directory, app)
    directory.refresh(SOURCES, manifests.__getitem__, all_sources=True)
    results["all_sources"] = search(directory, app)
    directory.ingest(active)
    results["old_offer_replayed"] = search(directory, app)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", nargs="?", choices=EXAMPLES, help="omit to run all four")
    args = parser.parse_args()
    names = [args.app] if args.app else EXAMPLES
    print(json.dumps({name: exercise(name) for name in names}, indent=2))


if __name__ == "__main__":
    main()
