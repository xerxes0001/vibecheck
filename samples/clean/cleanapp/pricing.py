"""Pricing helpers for the clean VibeCheck sample."""

from abc import ABC, abstractmethod


class DiscountPolicy(ABC):
    """Base class for discount calculations."""

    @abstractmethod
    def discount_for(self, subtotal_cents: int) -> int:
        """Return the discount in cents for the given subtotal."""
        ...


def apply_discount(subtotal_cents: int, policy: DiscountPolicy) -> int:
    """Apply a discount policy to a subtotal given in cents.

    Raises:
        ValueError: If the subtotal is negative or the discount is out of range.
    """
    if subtotal_cents < 0:
        raise ValueError("subtotal_cents must not be negative")
    discount = policy.discount_for(subtotal_cents)
    if discount < 0 or discount > subtotal_cents:
        raise ValueError("discount must be between zero and the subtotal")
    return subtotal_cents - discount


def format_price(cents: int) -> str:
    """Format an integer amount in cents as a two-decimal price string."""
    if cents < 0:
        raise ValueError("cents must not be negative")
    return f"{cents // 100}.{cents % 100:02d}"
