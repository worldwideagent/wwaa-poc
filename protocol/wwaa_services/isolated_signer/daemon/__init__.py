"""Isolated signer daemon package.

This package initializer intentionally imports nothing from
``wwaa_core.crypto_pq.secret`` so that client modules importing
``_pending_contract`` never pull secret-key primitives into processes forbidden
from holding keys (such as agent nodes or the inspector).
"""

from __future__ import annotations
