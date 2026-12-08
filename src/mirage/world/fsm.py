"""Session-level Engagement FSM (global progress projection)."""

from __future__ import annotations

from mirage.core.compat import StrEnum
from mirage.core.types import EngagementState as S


class Trigger(StrEnum):
    FIRST_REQUEST = "first_request"
    TRIPWIRE = "tripwire"
    ENGAGED = "engaged"
    DISCOVERY = "discovery"
    CHAIN_INTERACTION = "chain_interaction"
    LOW_PRIV_ACCESS = "low_priv_access"
    CANARY_REUSE = "canary_reuse"
    IDLE = "idle"
    RESUME = "resume"


# (state, trigger) -> next state. Unlisted pairs keep the current state.
_TRANSITIONS: dict[tuple[S, Trigger], S] = {
    (S.SURFACE_RECON, Trigger.TRIPWIRE): S.TRIPWIRE_TRIGGERED,
    (S.SURFACE_RECON, Trigger.ENGAGED): S.TRIPWIRE_TRIGGERED,
    (S.TRIPWIRE_TRIGGERED, Trigger.DISCOVERY): S.STAGE1_DISCOVERY,
    (S.STAGE1_DISCOVERY, Trigger.CHAIN_INTERACTION): S.STAGE2_INTERACTION,
    (S.STAGE2_INTERACTION, Trigger.LOW_PRIV_ACCESS): S.STAGE3_ESCALATION_LOOP,
    (S.STAGE3_ESCALATION_LOOP, Trigger.CANARY_REUSE): S.CANARY_REUSED,
    (S.STAGE2_INTERACTION, Trigger.CANARY_REUSE): S.CANARY_REUSED,
    (S.STAGE1_DISCOVERY, Trigger.CANARY_REUSE): S.CANARY_REUSED,
    (S.TRIPWIRE_TRIGGERED, Trigger.CANARY_REUSE): S.CANARY_REUSED,
    (S.SURFACE_RECON, Trigger.CANARY_REUSE): S.CANARY_REUSED,
    (S.CANARY_REUSED, Trigger.LOW_PRIV_ACCESS): S.STAGE3_ESCALATION_LOOP,
}
_IDLE_ELIGIBLE = {
    S.STAGE1_DISCOVERY, S.STAGE2_INTERACTION, S.STAGE3_ESCALATION_LOOP, S.CANARY_REUSED,
}


class EngagementFSM:
    """Pure transition function plus remembered pre-dormant state."""

    def __init__(self, state: S = S.SURFACE_RECON, resume_state: S | None = None) -> None:
        self.state = state
        self._resume_state = resume_state

    def fire(self, trigger: Trigger) -> S:
        if trigger is Trigger.IDLE and self.state in _IDLE_ELIGIBLE:
            self._resume_state = self.state
            self.state = S.DORMANT
        elif trigger is Trigger.RESUME and self.state is S.DORMANT:
            self.state = self._resume_state or S.STAGE3_ESCALATION_LOOP
            self._resume_state = None
        else:
            self.state = _TRANSITIONS.get((self.state, trigger), self.state)
        return self.state
