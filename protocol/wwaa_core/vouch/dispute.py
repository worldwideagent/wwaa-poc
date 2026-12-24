"""Pure validation and execution of a signed-disposition's arithmetic.

WWAA v5.3 scopes provisional holds and requires dispositions to exhaust them
(pp. 378, 380). Signature and authority checks belong to the ledger; this
module only checks integer limits and invokes the hold transition.
"""

from dataclasses import dataclass

from .holds import Hold, HoldResult, dispose_slice


@dataclass(frozen=True)
class Disposition:
    """Principal awards to the two sides of a frozen slice, and whether they rest on the payee's fault."""

    payer_principal: int
    payee_principal: int
    payee_at_fault: bool = False

    def __post_init__(self) -> None:
        if self.payer_principal < 0 or self.payee_principal < 0:
            raise ValueError("disposition amounts must be non-negative")

    @property
    def total(self) -> int:
        """Return the frozen principal exhausted by this disposition."""
        return self.payer_principal + self.payee_principal


def resolve_slice(hold: Hold, epoch: int, disposition: Disposition) -> HoldResult:
    """Apply a disposition after checking it against the pinned slice limit."""
    if disposition.total != hold.frozen_slice:
        raise ValueError("disposition does not exhaust the frozen slice")
    return dispose_slice(
        hold,
        epoch,
        payer_principal=disposition.payer_principal,
        payee_principal=disposition.payee_principal,
        payee_at_fault=disposition.payee_at_fault,
    )
