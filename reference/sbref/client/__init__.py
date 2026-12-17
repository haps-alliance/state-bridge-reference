"""The data client: what it does with a check-in (section 5), the queries it sends, and its checks of what comes
back (sections 6, 7 and 9)."""

from .answers import AnswerChecked, Kept, check_area_answer, check_id_answer
from .checkin import check_in
from .query import build_area_query, build_id_query
from .state import CheckInHandled, ClientState, HeldCheckIn

__all__ = [
    "AnswerChecked",
    "CheckInHandled",
    "ClientState",
    "HeldCheckIn",
    "Kept",
    "build_area_query",
    "build_id_query",
    "check_area_answer",
    "check_id_answer",
    "check_in",
]
