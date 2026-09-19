"""Shared pagination envelope -- API_CONTRACTS.md section 4, applies to all list endpoints."""

import math
from typing import Generic, TypeVar

from pydantic import BaseModel

T = TypeVar("T")

DEFAULT_PAGE_SIZE = 20
MAX_PAGE_SIZE = 100


class PaginatedResponse(BaseModel, Generic[T]):
    items: list[T]
    page: int
    page_size: int
    total_items: int
    total_pages: int

    @classmethod
    def build(cls, items: list[T], *, page: int, page_size: int, total_items: int) -> "PaginatedResponse[T]":
        total_pages = math.ceil(total_items / page_size) if page_size else 0
        return cls(
            items=items,
            page=page,
            page_size=page_size,
            total_items=total_items,
            total_pages=total_pages,
        )
