"""Allocation conservation and deterministic tie-breaking properties."""

from hypothesis import given
from hypothesis import strategies as st
from wwaa_core.vouch import legs_sum
from wwaa_core.vouch.royalty import PolicyWeight, RoyaltyPolicy, allocate, commons_leg, largest_remainder


@given(
    total=st.integers(min_value=0, max_value=10**12),
    weights=st.lists(st.integers(min_value=1, max_value=10000), min_size=1, max_size=8),
)
def test_allocator_conserves_and_is_order_stable(total: int, weights: list[int]) -> None:
    policy_weights = tuple(
        PolicyWeight(f"beneficiary-{position}", weight) for position, weight in enumerate(weights)
    )
    first = largest_remainder(total, policy_weights)
    second = largest_remainder(total, policy_weights)
    assert first == second
    assert sum(first) == total
    assert all(amount >= 0 for amount in first)
    assert allocate(total, RoyaltyPolicy(policy_weights)).total == total

    weight_sum = sum(weights)
    floors = [total * weight // weight_sum for weight in weights]
    remainders = [total * weight % weight_sum for weight in weights]
    extras = [amount - floor for amount, floor in zip(first, floors, strict=True)]
    assert set(extras) <= {0, 1}
    for winner in range(len(weights)):
        for loser in range(len(weights)):
            if extras[winner] == 1 and extras[loser] == 0:
                # A unit goes to the larger remainder; between equal remainders, to the earlier entry.
                assert (remainders[winner], -winner) > (remainders[loser], -loser)

    # Reordering the policy can move a unit only between entries whose remainders tie at the cut.
    reversed_shares = largest_remainder(total, policy_weights[::-1])[::-1]
    cut = min((remainders[i] for i in range(len(weights)) if extras[i]), default=None)
    for position, (forward, backward) in enumerate(zip(first, reversed_shares, strict=True)):
        if remainders[position] != cut:
            assert forward == backward


def test_equal_remainders_use_fixed_policy_order() -> None:
    weights = (PolicyWeight("first", 1), PolicyWeight("second", 1), PolicyWeight("third", 1))
    assert largest_remainder(1, weights) == (1, 0, 0)
    assert largest_remainder(2, weights) == (1, 1, 0)


def test_nested_policy_conserves_and_names_leaf_shares() -> None:
    policy = RoyaltyPolicy((
        PolicyWeight("direct", 1),
        PolicyWeight("pool", 1, (PolicyWeight("left", 3), PolicyWeight("right", 1))),
    ))
    allocation = allocate(10, policy)
    assert allocation.total == 10
    # Leaves only, in policy order: the pool is divided and does not appear itself.
    assert [(share.beneficiary, share.amount) for share in allocation.shares] == [
        ("direct", 5),
        ("left", 4),
        ("right", 1),
    ]
    assert legs_sum(allocation.postings()) == 0


@given(
    share=st.integers(min_value=0, max_value=10**12),
    decay=st.integers(min_value=0, max_value=10**12),
)
def test_commons_offset_is_never_negative_or_double_counted(share: int, decay: int) -> None:
    result = commons_leg(share, decay)
    assert result.commons_amount == max(0, share - decay)
    assert result.payer_offset == min(share, decay)
    assert result.commons_amount + result.payer_offset == share
