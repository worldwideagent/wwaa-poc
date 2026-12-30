"""Four synthetic offers. All inventory, workflow and refund rules live here."""
from dataclasses import dataclass
from datetime import date, timedelta
from hashlib import sha256


@dataclass(frozen=True)
class Offer:
    name: str
    service: str
    units: int  # hundredths of a test credit
    request: dict
    initial: str
    slots: tuple[str, ...]


def nights(room, arrival, departure):
    start, end = date.fromisoformat(arrival), date.fromisoformat(departure)
    if start >= end:
        raise ValueError("A stay needs at least one night")
    return tuple(f"{room}/{start + timedelta(days=i)}" for i in range((end - start).days))


STAY = {"room": "spruce", "arrival": "2031-01-12", "departure": "2031-01-15", "guests": 2, "deposit_units": 100}
RIDE = Offer("OpenRide", "ride", 325, {"driver": "pilot-7", "pickup": "library", "seats": 2},
             "booked", ("pilot-7",))
ROOM = Offer("OpenStay", "stay", 500, STAY, "reserved", nights(STAY["room"], STAY["arrival"], STAY["departure"]))
LAMP = Offer("OpenMarket", "market", 240, {"sku": "lamp-01", "quantity": 1}, "reserved", ("lamp-01",))
TASK = Offer("OpenWork", "work", 600, {"milestone": "cover", "hours": 6}, "commissioned", ("cover",))
EXAMPLES = {o.name: o for o in (RIDE, ROOM, LAMP, TASK)}
BY_SERVICE = {o.service: o for o in EXAMPLES.values()}

# Only the provider runs these local steps. Customers cannot send them to the service.
FULFIL = {
    ("ride", "booked", "pickup"): "riding",
    ("ride", "riding", "finish"): "completed",
    ("stay", "reserved", "check-in"): "occupied",
    ("stay", "occupied", "check-out"): "completed",
    ("market", "reserved", "ship"): "shipped",
    ("work", "commissioned", "submit"): "submitted",
    ("work", "disputed", "grant-refund"): "refund-granted",
}
CUSTOMER = {
    ("ride", "booked", "cancel"): "cancelled",
    ("stay", "reserved", "cancel"): "cancelled",
    ("market", "reserved", "cancel"): "cancelled",
    ("market", "shipped", "return"): "returned",
    ("work", "submitted", "approve"): "approved",
    ("work", "submitted", "dispute"): "disputed",
}
RETURN_PAYMENT = {"cancelled", "returned", "refund-granted"}


def refund_units(service, state, details):
    """Cumulative hundredths to return. None means the entire original payment."""
    if state in RETURN_PAYMENT:
        return None
    if (service, state) == ("stay", "completed"):
        return details.get("deposit_units", 0)
    return 0


# A driver can take another ride. Paid work and past hotel nights remain used.
def releases(service, state):
    return state in RETURN_PAYMENT or (service, state) == ("ride", "completed")


def evidence(content: bytes) -> str:
    """Application evidence of a milestone, independent of record identifiers."""
    return sha256(content).hexdigest()
