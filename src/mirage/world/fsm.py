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
_PROGRESSION_LADDER: tuple[tuple[S, Trigger], ...] = (
    (S.SURFACE_RECON, Trigger.ENGAGED),
    (S.TRIPWIRE_TRIGGERED, Trigger.DISCOVERY),
    (S.STAGE1_DISCOVERY, Trigger.CHAIN_INTERACTION),
    (S.STAGE2_INTERACTION, Trigger.LOW_PRIV_ACCESS),
)
_DIRECT_TRIGGERS = frozenset(
    {
        Trigger.FIRST_REQUEST,
        Trigger.TRIPWIRE,
        Trigger.CANARY_REUSE,
        Trigger.IDLE,
        Trigger.RESUME,
    }
)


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


def advance_to(fsm: EngagementFSM, trigger: Trigger) -> list[tuple[S, S]]:
    """Advance ``fsm`` to the state reached by ``trigger``, filling prerequisite steps.

    If ``(fsm.state, trigger)`` is a direct transition (or an orthogonal trigger
    such as ``CANARY_REUSE`` / ``IDLE`` / ``RESUME`` / ``TRIPWIRE``), it fires
    once. Otherwise, if ``fsm.state`` lies earlier on the progression ladder than
    ``trigger``, each intermediate trigger is fired in order so no chain trigger
    is silently dropped. Already-advanced states never regress.

    Returns the ordered list of ``(from_state, to_state)`` transitions applied.
    """
    if (fsm.state, trigger) in _TRANSITIONS or trigger in _DIRECT_TRIGGERS:
        before = fsm.state
        after = fsm.fire(trigger)
        return [(before, after)] if after is not before else []

    target_idx = next(
        (i for i, (_, trig) in enumerate(_PROGRESSION_LADDER) if trig is trigger),
        None,
    )
    cur_idx = next(
        (i for i, (state, _) in enumerate(_PROGRESSION_LADDER) if state is fsm.state),
        None,
    )
    if target_idx is None or cur_idx is None or cur_idx > target_idx:
        return []

    transitions: list[tuple[S, S]] = []
    for _, step_trigger in _PROGRESSION_LADDER[cur_idx : target_idx + 1]:
        before = fsm.state
        after = fsm.fire(step_trigger)
        if after is not before:
            transitions.append((before, after))
    return transitions
