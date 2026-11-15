"""
Abstract Base Dispatch Connector.
Defines interface contract for enterprise ticket and code management targets.
"""

from __future__ import annotations
from abc import ABC, abstractmethod
from typing import Any, Dict, Optional
from ..models import SignoffRecord, DispatchReceipt, DispatchTarget


class BaseDispatchConnector(ABC):
    """Abstract interface for enterprise dispatch integrations."""

    target: DispatchTarget

    @abstractmethod
    def dispatch(
        self,
        record: SignoffRecord,
        dry_run: bool = False,
        **kwargs: Any
    ) -> DispatchReceipt:
        """
        Dispatch an approved signoff record to the external target.
        Must return a structured DispatchReceipt upon completion.
        """
        pass
