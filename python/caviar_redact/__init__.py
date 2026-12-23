# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Michel Tomas

"""Strict low-level clients, in-process or not, plus explicit continue-and-report policy."""
from .client import Client, CaviarError
from .inprocess import InProcessClient
from .pool import Pool
from .socket_client import expected_identity, expected_rule_profile, max_value_bytes, server_binary
from .incidents import IncidentWriter, Delivery
from .policy import FilterOutcome

__all__ = ["Client", "CaviarError", "InProcessClient", "Pool", "expected_identity", "expected_rule_profile", "max_value_bytes", "server_binary", "IncidentWriter", "Delivery", "FilterOutcome"]
