"""Simulated cold-device daemon package.

This package initializer intentionally imports nothing from
``wwaa_core.crypto_pq.secret`` so importing sub-modules never eagerly pulls
secret-key primitives into key-free processes.
"""

from __future__ import annotations
