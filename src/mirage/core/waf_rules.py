"""Immutable rule catalog shared by scenario validation and the HTTP gateway."""

from types import MappingProxyType

from mirage.core.types import Intent, WafMode

# Each enabled profile includes the profiles preceding it.
LEVELS: tuple[WafMode, ...] = ("off", "permissive", "balanced", "strict")
RULES = MappingProxyType(
    {
        "W101": (Intent.SQL_EXTRACTION, "permissive"),
        "W102": (Intent.XML_ENTITY_PROBE, "permissive"),
        "W103": (Intent.CMDI_PROBE, "permissive"),
        "W201": (Intent.PATH_TRAVERSAL, "balanced"),
        "W202": (Intent.TEMPLATE_INJECTION, "balanced"),
        "W203": (Intent.XSS_PROBE, "balanced"),
        "W204": (Intent.SQL_STRUCTURE_PROBE, "balanced"),
        "W205": (Intent.NOSQL_OPERATOR_PROBE, "balanced"),
        "W301": (Intent.SQL_SYNTAX_PROBE, "strict"),
        "W302": (Intent.TOKEN_TAMPER, "strict"),
        "W303": (Intent.METADATA_EXPOSURE_PROBE, "strict"),
        "W304": (Intent.DESERIALIZATION_PROBE, "strict"),
    }
)
