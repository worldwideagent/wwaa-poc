"""Simulated cold-device daemon package.

This package initializer intentionally imports nothing from
``wwaa_core.crypto_pq.secret`` so that clients (such as the owner console)
importing ``_pending_contract`` never pull secret-key primitives into key-free
processes.
"""

from __future__ import annotations
