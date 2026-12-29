"""Two private directories for the booking examples. Only loopback HTTPS listeners."""
import secrets
import socket
from contextlib import ExitStack, contextmanager

from wwaa.mesh import MeshNode
from wwaa.standard.encoding import b64, digest
from wwaa.standard.mesh.slots import current, slot_of

HOST = "127.0.0.1"


class Unavailable(Exception):
    """Discovery did not establish a current offer for a new purchase."""


def select(results, topic, service):
    """The demo requires both directories to answer for the same listing."""
    if len(results) != 2 or any(not r.report.answers or r.contradictions or r.incomplete for r in results):
        raise Unavailable("Need two complete searches without contradictory records")
    records = []
    for result in results:
        choices = [item for item in (*result.records, *result.withdrawals)
                   if topic in item["topics"] and item["listing_id"] == service]
        if len(choices) != 1:
            raise Unavailable("A directory has no unique match")
        records.extend(choices)
    if slot_of(records[0]) != slot_of(records[1]):
        raise Unavailable("The directories name different sellers")
    winner, conflict = current(records)
    if conflict:
        raise Unavailable("Two different records have the same revision")
    return winner


def invitation(record):
    """Turn a verified search result into local constraints for a new purchase."""
    if record["withdrawn"] or record["availability"] != "open" or record["kind"] != "action":
        raise Unavailable("This offer is no longer open")
    seller = record["issuer"]
    if seller not in record["nodes"] or not record["manifest"]:
        raise Unavailable("Need the seller and a specific manifest")
    return {"provider": seller, "service": record["listing_id"], "manifest": record["manifest"]}


def bind(buyer, record, routes):
    """Local routes only. Verify the seller, manifest and action before asking for a quote."""
    expected = invitation(record)
    seller = expected["provider"]
    if seller not in routes or buyer.add_provider(routes[seller]) != seller:
        raise Unavailable("The route does not lead to this seller")
    manifest = next((m for m in buyer.providers() if m["issuer"] == seller), None)
    if not manifest or digest(manifest) != expected["manifest"]:
        raise Unavailable("The seller's manifest changed")
    if not any(s["service_id"] == expected["service"] and s["kind"] == "action"
               for s in manifest["services"]):
        raise Unavailable("Missing action in the seller's manifest")
    return seller


class Directories:
    def __init__(self, net, mesh, pairs):
        self.net, self.mesh, self.pairs = net, mesh, pairs

    def _current(self):
        results = [reader.find(self.topic) for _, reader in self.pairs]
        return select(results, self.topic, self.service)

    def announce(self, seller, offer, service):
        self.topic, self.service = "/demo/" + offer.service, service
        # A pack carries the listing and its evidence (MSH-049). There is no
        # direct mesh connection to the seller for the buyer to fall back on.
        with MeshNode(seller, mesh=self.mesh) as owner:
            live = owner.offer(service, topics=[self.topic], title=offer.name, kind="action",
                               manifest=digest(seller.desk.manifest()))
            return owner.write_pack([live])

    def publish(self, seller, offer, service):
        self.original = self.announce(seller, offer, service)
        for holder, _ in self.pairs:
            ingest(holder, self.original, seller.identity)
        return self._current()

    def discover(self, seller, buyer, offer, service):
        selected = self.publish(seller, offer, service)
        return bind(buyer, selected, {seller.identity: self.net.locator(seller)})

    def withdraw(self, seller, *, after_one=None):
        # Reserve no more stock. Existing buyers still have the original signed operation.
        with MeshNode(seller, mesh=self.mesh) as owner:
            gone = owner.withdraw(self.service)
            if not gone:
                raise RuntimeError("The seller did not reopen the listing")
            pack = owner.write_pack([gone])
        first, second = (holder for holder, _ in self.pairs)
        ingest(second, pack, seller.identity)
        # One directory still has the old offer. Use the verified revision.
        latest = self._current()
        if not latest["withdrawn"] or digest(latest) != digest(gone):
            raise RuntimeError("The stale offer outlived its withdrawal")
        if after_one is not None:
            after_one(latest)
        ingest(first, pack, seller.identity)
        replay = first.read_pack(self.original)
        if replay.issuer != seller.identity or replay.kept or [code for _, code in replay.refused] != ["NOT_CURRENT"]:
            raise RuntimeError("The older listing was accepted again")
        if digest(self._current()) != digest(gone):
            raise RuntimeError("The withdrawal did not survive replay")
        return {"directories": len(self.pairs), "withdrawn_before_lookup": latest["withdrawn"]}


def ingest(holder, pack, seller):
    result = holder.read_pack(pack)
    if result.state != "complete" or result.issuer != seller or result.refused or result.kept != 1:
        raise Unavailable("Incomplete or unmatched listing pack")


@contextmanager
def directories(net):
    mesh = b64(secrets.token_bytes(16))
    with ExitStack() as stack:
        def node(name, *extra):
            account = net.agent(name, purposes=("ask", "mesh", *extra))
            return stack.enter_context(MeshNode(account, mesh=mesh))

        pairs = []
        for name in ("one", "two"):
            holder = node("directory-" + name, "offer")
            holder.offer("policy", topics=["/lab/policy"], title="Directory policy",
                         summary="No discretionary refusals. No refusal lists.")
            with socket.socket() as sock:
                sock.bind((HOST, 0))
                port = sock.getsockname()[1]
            holder.take_part(HOST, port=port, listen=HOST, agreed=MeshNode.ABOUT_TAKING_PART,
                             keep_records=True, directory=True)
            reader = node("reader-" + name)
            if not reader.join(holder.card()).reached:
                raise Unavailable("A private directory did not answer")
            pairs.append((holder, reader))
        yield Directories(net, mesh, pairs)
