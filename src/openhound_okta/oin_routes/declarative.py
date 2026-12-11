from collections.abc import Callable, Mapping
from dataclasses import dataclass
from string import Formatter
from typing import Any

from .contract import OinRouteResolution, SamlRouteEvidence, route_resolution
from .validators import present_string


ValueValidator = Callable[[Any], str | None]


@dataclass(frozen=True)
class RouteVariable:
    name: str
    app_field: str
    validator: ValueValidator
    diagnostic: str

    @property
    def source_field(self) -> str:
        return f"settings.app.{self.app_field}"


@dataclass(frozen=True)
class RouteCondition:
    """A `settings.app` value that must hold for a route to apply.

    `equals=None` requires the field to be present and null or blank. Like the
    Miro default, an omitted field does not prove the default was selected.
    `not_blank=True` requires a present, non-blank value and takes no `equals`.
    """

    app_field: str
    equals: str | None = None
    not_blank: bool = False

    def __post_init__(self) -> None:
        if self.not_blank and self.equals is not None:
            raise ValueError(
                f"route condition on {self.app_field} sets equals and not_blank"
            )

    def holds(self, app_settings: Mapping[str, Any]) -> bool:
        if self.not_blank:
            return present_string(app_settings.get(self.app_field)) is not None
        if self.equals is None:
            return (
                self.app_field in app_settings
                and present_string(app_settings[self.app_field]) is None
            )
        return app_settings.get(self.app_field) == self.equals


@dataclass(frozen=True)
class RouteTemplate:
    acs: str
    sp_entity: str
    acs_variables: tuple[str, ...]
    sp_entity_variables: tuple[str, ...]
    acs_static_source: str | None = None
    sp_entity_static_source: str | None = None
    index: int | None = 0
    binding: str | None = None
    is_default: bool | None = True
    # Per-route provenance. Set it when one profile holds routes whose evidence
    # differs; otherwise the profile value applies.
    route_source: str | None = None
    extraction_mode: str | None = None
    # The route applies only when every condition holds. A route whose
    # conditions do not hold adds no evidence and no diagnostic.
    conditions: tuple[RouteCondition, ...] = ()


@dataclass(frozen=True)
class RouteProfile:
    profile_id: str
    app_keys: tuple[str, ...]
    variables: tuple[RouteVariable, ...]
    routes: tuple[RouteTemplate, ...]
    target_product_family: str
    route_source: str
    extraction_mode: str
    evidence_references: tuple[str, ...]
    evidence_reviewed_at: str

    @property
    def app_fields(self) -> tuple[str, ...]:
        return tuple(
            dict.fromkeys(
                (
                    *(variable.app_field for variable in self.variables),
                    *(
                        condition.app_field
                        for route in self.routes
                        for condition in route.conditions
                    ),
                )
            )
        )

    def __post_init__(self) -> None:
        if not self.profile_id or not self.app_keys or not self.routes:
            raise ValueError("OIN route profiles require an ID, app key, and route")
        if len(set(self.app_keys)) != len(self.app_keys):
            raise ValueError(f"duplicate app key within OIN profile {self.profile_id}")
        if not self.evidence_references or not self.evidence_reviewed_at:
            raise ValueError(f"OIN profile {self.profile_id} lacks evidence metadata")

        variable_names = {variable.name for variable in self.variables}
        if len(variable_names) != len(self.variables):
            raise ValueError(f"duplicate variable within OIN profile {self.profile_id}")
        referenced_variables: set[str] = set()
        for route in self.routes:
            for field_name, template, source_variables, static_source in (
                (
                    "ACS",
                    route.acs,
                    route.acs_variables,
                    route.acs_static_source,
                ),
                (
                    "SP entity",
                    route.sp_entity,
                    route.sp_entity_variables,
                    route.sp_entity_static_source,
                ),
            ):
                parsed_placeholders = [
                    placeholder
                    for _, placeholder, _, _ in Formatter().parse(template)
                    if placeholder is not None
                ]
                invalid_placeholders = [
                    placeholder
                    for placeholder in parsed_placeholders
                    if not placeholder or not placeholder.isidentifier()
                ]
                if invalid_placeholders:
                    raise ValueError(
                        f"OIN profile {self.profile_id} {field_name} template has "
                        f"invalid placeholders: {', '.join(invalid_placeholders)}"
                    )
                placeholders = set(parsed_placeholders)
                source_variable_set = set(source_variables)
                unknown = (placeholders | source_variable_set) - variable_names
                if unknown:
                    raise ValueError(
                        f"OIN profile {self.profile_id} references unknown variables: "
                        f"{', '.join(sorted(unknown))}"
                    )
                if placeholders != source_variable_set:
                    raise ValueError(
                        f"OIN profile {self.profile_id} {field_name} provenance "
                        "does not match its template variables"
                    )
                if bool(placeholders) == bool(static_source):
                    raise ValueError(
                        f"OIN profile {self.profile_id} {field_name} must use "
                        "either instance variables or a documented static source"
                    )
                referenced_variables.update(placeholders)
        if referenced_variables != variable_names:
            raise ValueError(f"OIN profile {self.profile_id} has unused variables")

    def resolve(self, app_settings: Mapping[str, Any]) -> OinRouteResolution:
        # A route whose conditions do not hold is not evidence for this
        # application. When none holds, the caller reports its usual
        # missing-evidence result, with no diagnostic from this profile.
        applicable = [
            route
            for route in self.routes
            if all(condition.holds(app_settings) for condition in route.conditions)
        ]
        if not applicable:
            return OinRouteResolution()

        # Validate only the variables that an applicable route uses, so an
        # inapplicable route cannot fail on a value it never reads.
        needed = {
            name
            for route in applicable
            for name in (*route.acs_variables, *route.sp_entity_variables)
        }
        values: dict[str, str] = {}
        diagnostics: list[str] = []
        variables_by_name = {variable.name: variable for variable in self.variables}
        for variable in self.variables:
            if variable.name not in needed:
                continue
            value = variable.validator(app_settings.get(variable.app_field))
            if value is None:
                diagnostics.append(variable.diagnostic)
            else:
                values[variable.name] = value
        if diagnostics:
            return route_resolution(diagnostics=diagnostics)

        routes = [
            SamlRouteEvidence(
                acs_url=route.acs.format_map(values),
                sp_entity_id=route.sp_entity.format_map(values),
                index=route.index,
                binding=route.binding,
                is_default=route.is_default,
                target_product_family=self.target_product_family,
                route_source=route.route_source or self.route_source,
                extraction_mode=route.extraction_mode or self.extraction_mode,
                acs_source_field="+".join(
                    variables_by_name[name].source_field for name in route.acs_variables
                )
                or route.acs_static_source
                or "",
                sp_entity_source_field=(
                    "+".join(
                        variables_by_name[name].source_field
                        for name in route.sp_entity_variables
                    )
                    or route.sp_entity_static_source
                    or ""
                ),
            )
            for route in applicable
        ]
        return route_resolution(routes=routes)
