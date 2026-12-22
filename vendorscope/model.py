"""VendorScope: the data model, loading and validation.

The tool works on two inputs: a vendor register (who can reach what, how, under
which contract) and a policy (what this organisation considers acceptable).
Everything under ``data/demo`` is synthetic.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

PERSONAL_CATEGORIES: Tuple[str, ...] = (
    "contact",
    "identity",
    "financial",
    "health",
    "biometric",
    "children",
    "credentials",
    "location",
    "employment",
)

# POPIA s26 and s27 put the heaviest conditions on health, biometrics and
# information about children, so the tool treats those three as special
# personal information wherever it scores or prioritises.
SPECIAL_CATEGORIES: Tuple[str, ...] = ("health", "biometric", "children")

ACCESS_METHODS: Tuple[str, ...] = (
    "sso_oauth",
    "api_key_shared",
    "db_read_replica",
    "bulk_export",
    "support_remote_session",
    "manual_email",
)

ACCESS_METHOD_LABELS: Dict[str, str] = {
    "sso_oauth": "single sign-on / OAuth app",
    "api_key_shared": "shared API key",
    "db_read_replica": "direct read replica",
    "bulk_export": "scheduled bulk export",
    "support_remote_session": "vendor support remote session",
    "manual_email": "manual email of extracts",
}

VENDOR_STATUSES: Tuple[str, ...] = ("active", "offboarding", "terminated")

ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]{1,39}$")
OFFSET_PATTERN = re.compile(r"^[+-]\d{2}:\d{2}$")


class ValidationError(ValueError):
    """An input file does not match the schema. Carries every problem found."""

    def __init__(self, problems: Sequence[str]):
        self.problems: List[str] = [str(p) for p in problems]
        super().__init__("; ".join(self.problems) or "invalid input")


def offset_timezone(text: str) -> timezone:
    """Turn an offset such as '+02:00' into a timezone object."""
    sign = 1 if text[0] == "+" else -1
    hours, minutes = int(text[1:3]), int(text[4:6])
    return timezone(sign * timedelta(hours=hours, minutes=minutes))


class InventoryError(ValueError):
    """A lookup problem rather than a schema problem (unknown vendor id)."""


# --------------------------------------------------------------------------
# small typed readers, each appending a readable problem instead of raising
# --------------------------------------------------------------------------


def _as_mapping(
    raw: Any, path: str, problems: List[str], required: bool = False
) -> Dict[str, Any]:
    """An optional section may be absent; when it is, the defaults apply."""
    if raw is None:
        if required:
            problems.append(f"{path}: required")
        return {}
    if isinstance(raw, dict):
        return raw
    problems.append(f"{path}: expected an object")
    return {}


def _as_str(
    raw: Any,
    path: str,
    problems: List[str],
    *,
    required: bool = False,
    default: str = "",
) -> str:
    if raw is None:
        if required:
            problems.append(f"{path}: required")
        return default
    if not isinstance(raw, str):
        problems.append(f"{path}: expected a string")
        return default
    value = raw.strip()
    if required and not value:
        problems.append(f"{path}: required")
    return value


def _as_bool(raw: Any, path: str, problems: List[str], default: bool = False) -> bool:
    if raw is None:
        return default
    if isinstance(raw, bool):
        return raw
    problems.append(f"{path}: expected true or false")
    return default


def _as_int(
    raw: Any,
    path: str,
    problems: List[str],
    default: int = 0,
    minimum: int = 0,
) -> int:
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, int):
        problems.append(f"{path}: expected a whole number")
        return default
    if raw < minimum:
        problems.append(f"{path}: must be {minimum} or more")
        return default
    return raw


def _as_date(raw: Any, path: str, problems: List[str]) -> Optional[date]:
    if raw in (None, ""):
        return None
    try:
        return date.fromisoformat(str(raw))
    except ValueError:
        problems.append(f"{path}: expected a date as YYYY-MM-DD")
        return None


def _as_str_list(
    raw: Any,
    path: str,
    problems: List[str],
    allowed: Optional[Sequence[str]] = None,
) -> Tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        problems.append(f"{path}: expected a list")
        return ()
    out: List[str] = []
    for index, item in enumerate(raw):
        if not isinstance(item, str):
            problems.append(f"{path}[{index}]: expected a string")
            continue
        value = item.strip()
        if not value:
            problems.append(f"{path}[{index}]: empty value")
            continue
        if allowed is not None and value not in allowed:
            problems.append(
                f"{path}[{index}]: '{value}' is not one of {', '.join(allowed)}"
            )
            continue
        if value not in out:
            out.append(value)
    return tuple(out)


# --------------------------------------------------------------------------
# records
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Contract:
    dpa_signed: bool = False
    dpa_date: Optional[date] = None
    breach_notice_hours: Optional[int] = None
    audit_rights: bool = False
    subprocessors_approved: bool = False


@dataclass(frozen=True)
class Access:
    method: str = "sso_oauth"
    mfa: bool = False
    individual_accounts: bool = True
    account_count: int = 0
    dormant_accounts: int = 0
    last_review_days: int = 0

    @property
    def present(self) -> bool:
        """Standing access that a person could use today."""
        return self.account_count > 0

    @property
    def label(self) -> str:
        return ACCESS_METHOD_LABELS.get(self.method, self.method)


@dataclass(frozen=True)
class DataProfile:
    categories: Tuple[str, ...] = ()
    record_estimate: int = 0
    special_personal: bool = False
    cross_border: Tuple[str, ...] = ()

    @property
    def holds_personal_data(self) -> bool:
        return bool(self.categories)

    @property
    def has_special(self) -> bool:
        return self.special_personal or any(
            category in SPECIAL_CATEGORIES for category in self.categories
        )


@dataclass(frozen=True)
class DownstreamController:
    name: str
    relationship: str = ""
    data_categories: Tuple[str, ...] = ()
    record_estimate: int = 0


@dataclass(frozen=True)
class Vendor:
    id: str
    name: str
    service: str
    status: str = "active"
    contract: Contract = field(default_factory=Contract)
    access: Access = field(default_factory=Access)
    data: DataProfile = field(default_factory=DataProfile)
    subprocessors: Tuple[str, ...] = ()
    downstream_controllers: Tuple[DownstreamController, ...] = ()
    notes: str = ""

    @property
    def is_shared_platform(self) -> bool:
        return bool(self.downstream_controllers)


@dataclass
class Inventory:
    organisation: str
    vendors: Tuple[Vendor, ...]
    regulator: str = "Information Regulator (South Africa)"
    popia_applies: bool = True
    gdpr_applies: bool = False
    timezone_offset: str = "+02:00"
    source: str = "<memory>"

    def by_id(self, vendor_id: str) -> Vendor:
        for vendor in self.vendors:
            if vendor.id == vendor_id:
                return vendor
        known = ", ".join(v.id for v in self.vendors)
        raise InventoryError(
            f"no vendor with id '{vendor_id}' in the register (known: {known})"
        )

    def ids(self) -> Tuple[str, ...]:
        return tuple(v.id for v in self.vendors)

    def __len__(self) -> int:
        return len(self.vendors)


@dataclass(frozen=True)
class Policy:
    review_days_max: int = 180
    dormant_days_max: int = 90
    breach_notice_hours_max: int = 72
    max_records_without_approval: int = 100000
    offboarding_days_max: int = 30
    internal_breach_sla_hours: int = 72
    require_dpa: bool = True
    require_mfa: bool = True
    require_individual_accounts: bool = True
    require_audit_rights_for_special: bool = True
    weights: Dict[str, int] = field(default_factory=dict)
    bands: Tuple[Tuple[int, str], ...] = (
        (75, "critical"),
        (50, "high"),
        (25, "medium"),
        (0, "low"),
    )
    source: str = "<memory>"

    def band(self, score: int) -> str:
        for floor, name in sorted(self.bands, key=lambda pair: pair[0], reverse=True):
            if score >= floor:
                return name
        return self.bands[-1][1] if self.bands else "low"

    def weight(self, key: str, default: int) -> int:
        return int(self.weights.get(key, default))


# --------------------------------------------------------------------------
# parsers
# --------------------------------------------------------------------------


def _parse_contract(raw: Any, path: str, problems: List[str]) -> Contract:
    data = _as_mapping(raw, path, problems)
    return Contract(
        dpa_signed=_as_bool(data.get("dpa_signed"), f"{path}.dpa_signed", problems),
        dpa_date=_as_date(data.get("dpa_date"), f"{path}.dpa_date", problems),
        breach_notice_hours=(
            None
            if data.get("breach_notice_hours") is None
            else _as_int(
                data.get("breach_notice_hours"),
                f"{path}.breach_notice_hours",
                problems,
                minimum=1,
            )
        ),
        audit_rights=_as_bool(data.get("audit_rights"), f"{path}.audit_rights", problems),
        subprocessors_approved=_as_bool(
            data.get("subprocessors_approved"),
            f"{path}.subprocessors_approved",
            problems,
        ),
    )


def _parse_access(raw: Any, path: str, problems: List[str]) -> Access:
    data = _as_mapping(raw, path, problems)
    method = _as_str(data.get("method"), f"{path}.method", problems, default="sso_oauth")
    if method not in ACCESS_METHODS:
        problems.append(f"{path}.method: '{method}' is not one of {', '.join(ACCESS_METHODS)}")
        method = "sso_oauth"
    account_count = _as_int(data.get("account_count"), f"{path}.account_count", problems)
    dormant = _as_int(data.get("dormant_accounts"), f"{path}.dormant_accounts", problems)
    if dormant > account_count:
        problems.append(f"{path}.dormant_accounts: more dormant accounts than accounts")
        dormant = account_count
    return Access(
        method=method,
        mfa=_as_bool(data.get("mfa"), f"{path}.mfa", problems),
        individual_accounts=_as_bool(
            data.get("individual_accounts"),
            f"{path}.individual_accounts",
            problems,
            default=True,
        ),
        account_count=account_count,
        dormant_accounts=dormant,
        last_review_days=_as_int(
            data.get("last_review_days"), f"{path}.last_review_days", problems
        ),
    )


def _parse_data(raw: Any, path: str, problems: List[str]) -> DataProfile:
    data = _as_mapping(raw, path, problems)
    cross_border = _as_str_list(data.get("cross_border"), f"{path}.cross_border", problems)
    return DataProfile(
        categories=_as_str_list(
            data.get("categories"),
            f"{path}.categories",
            problems,
            allowed=PERSONAL_CATEGORIES,
        ),
        record_estimate=_as_int(
            data.get("record_estimate"), f"{path}.record_estimate", problems
        ),
        special_personal=_as_bool(
            data.get("special_personal"), f"{path}.special_personal", problems
        ),
        cross_border=tuple(code.upper() for code in cross_border),
    )


def _parse_downstream(
    raw: Any, path: str, problems: List[str]
) -> Tuple[DownstreamController, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        problems.append(f"{path}: expected a list")
        return ()
    out: List[DownstreamController] = []
    for index, item in enumerate(raw):
        item_path = f"{path}[{index}]"
        data = _as_mapping(item, item_path, problems)
        name = _as_str(data.get("name"), f"{item_path}.name", problems, required=True)
        if not name:
            continue
        out.append(
            DownstreamController(
                name=name,
                relationship=_as_str(
                    data.get("relationship"), f"{item_path}.relationship", problems
                ),
                data_categories=_as_str_list(
                    data.get("data_categories"),
                    f"{item_path}.data_categories",
                    problems,
                    allowed=PERSONAL_CATEGORIES,
                ),
                record_estimate=_as_int(
                    data.get("record_estimate"),
                    f"{item_path}.record_estimate",
                    problems,
                ),
            )
        )
    return tuple(out)


def _parse_vendor(raw: Any, path: str, problems: List[str]) -> Optional[Vendor]:
    if not isinstance(raw, dict):
        problems.append(f"{path}: expected an object")
        return None
    vendor_id = _as_str(raw.get("id"), f"{path}.id", problems, required=True)
    if vendor_id and not ID_PATTERN.match(vendor_id):
        problems.append(
            f"{path}.id: '{vendor_id}' must be lower-case letters, digits and hyphens"
        )
    name = _as_str(raw.get("name"), f"{path}.name", problems, required=True)
    service = _as_str(raw.get("service"), f"{path}.service", problems, required=True)
    status = _as_str(raw.get("status"), f"{path}.status", problems, default="active")
    if status not in VENDOR_STATUSES:
        problems.append(
            f"{path}.status: '{status}' is not one of {', '.join(VENDOR_STATUSES)}"
        )
        status = "active"
    if not vendor_id or not name:
        return None
    return Vendor(
        id=vendor_id,
        name=name,
        service=service,
        status=status,
        contract=_parse_contract(raw.get("contract"), f"{path}.contract", problems),
        access=_parse_access(raw.get("access"), f"{path}.access", problems),
        data=_parse_data(raw.get("data"), f"{path}.data", problems),
        subprocessors=_as_str_list(
            raw.get("subprocessors"), f"{path}.subprocessors", problems
        ),
        downstream_controllers=_parse_downstream(
            raw.get("downstream_controllers"),
            f"{path}.downstream_controllers",
            problems,
        ),
        notes=_as_str(raw.get("notes"), f"{path}.notes", problems),
    )


def inventory_from_dict(raw: Any, source: str = "<memory>") -> Inventory:
    problems: List[str] = []
    if not isinstance(raw, dict):
        raise ValidationError([f"{source}: expected a JSON object at the top level"])

    organisation = raw.get("organisation")
    if isinstance(organisation, str):
        organisation = {"name": organisation}
    if not isinstance(organisation, dict):
        problems.append("organisation: expected an object with a name")
        organisation = {}
    name = _as_str(organisation.get("name"), "organisation.name", problems, required=True)
    offset = _as_str(
        organisation.get("timezone_offset"),
        "organisation.timezone_offset",
        problems,
        default="+02:00",
    )
    if not OFFSET_PATTERN.match(offset):
        problems.append("organisation.timezone_offset: expected an offset such as +02:00")
        offset = "+02:00"

    vendors_raw = raw.get("vendors")
    if not isinstance(vendors_raw, list) or not vendors_raw:
        problems.append("vendors: expected a non-empty list")
        vendors_raw = []

    vendors: List[Vendor] = []
    seen: Dict[str, Vendor] = {}
    for index, item in enumerate(vendors_raw):
        vendor = _parse_vendor(item, f"vendors[{index}]", problems)
        if vendor is None:
            continue
        if vendor.id in seen:
            problems.append(f"vendors[{index}].id: duplicate id '{vendor.id}'")
            continue
        seen[vendor.id] = vendor
        vendors.append(vendor)

    for vendor in vendors:
        for sub in vendor.subprocessors:
            if sub == vendor.id:
                problems.append(
                    f"vendors[{vendor.id}].subprocessors: a vendor cannot be its own subprocessor"
                )
            elif sub not in seen:
                problems.append(
                    f"vendors[{vendor.id}].subprocessors: unknown id '{sub}' - "
                    "every fourth party has to be in the register too"
                )

    regulator = _as_str(
        organisation.get("regulator"),
        "organisation.regulator",
        problems,
        default="Information Regulator (South Africa)",
    )
    popia_applies = _as_bool(
        organisation.get("popia_applies"),
        "organisation.popia_applies",
        problems,
        default=True,
    )
    gdpr_applies = _as_bool(
        organisation.get("gdpr_applies"),
        "organisation.gdpr_applies",
        problems,
        default=False,
    )

    if problems:
        raise ValidationError(problems)

    return Inventory(
        organisation=name,
        vendors=tuple(vendors),
        regulator=regulator,
        popia_applies=popia_applies,
        gdpr_applies=gdpr_applies,
        timezone_offset=offset,
        source=source,
    )


def policy_from_dict(raw: Any, source: str = "<memory>") -> Policy:
    problems: List[str] = []
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValidationError([f"{source}: expected a JSON object at the top level"])

    thresholds = _as_mapping(raw.get("thresholds"), "thresholds", problems)
    breach = _as_mapping(raw.get("breach"), "breach", problems)
    require = _as_mapping(raw.get("require"), "require", problems)
    weights_raw = _as_mapping(raw.get("weights"), "weights", problems)

    weights: Dict[str, int] = {}
    for key, value in weights_raw.items():
        points = _as_int(value, f"weights.{key}", problems)
        weights[str(key)] = points

    bands: List[Tuple[int, str]] = []
    bands_raw = raw.get("bands")
    if bands_raw is not None:
        if not isinstance(bands_raw, list) or not bands_raw:
            problems.append("bands: expected a non-empty list")
        else:
            for index, item in enumerate(bands_raw):
                entry = _as_mapping(item, f"bands[{index}]", problems)
                floor = _as_int(entry.get("min"), f"bands[{index}].min", problems)
                label = _as_str(entry.get("band"), f"bands[{index}].band", problems, required=True)
                if label:
                    bands.append((floor, label))
            if bands and min(floor for floor, _ in bands) > 0:
                problems.append("bands: one band has to start at 0")

    review_days_max = _as_int(
        thresholds.get("review_days_max"),
        "thresholds.review_days_max",
        problems,
        default=180,
        minimum=1,
    )
    dormant_days_max = _as_int(
        thresholds.get("dormant_days_max"),
        "thresholds.dormant_days_max",
        problems,
        default=90,
        minimum=1,
    )
    breach_notice_hours_max = _as_int(
        thresholds.get("breach_notice_hours_max"),
        "thresholds.breach_notice_hours_max",
        problems,
        default=72,
        minimum=1,
    )
    max_records_without_approval = _as_int(
        thresholds.get("max_records_without_approval"),
        "thresholds.max_records_without_approval",
        problems,
        default=100000,
        minimum=1,
    )
    offboarding_days_max = _as_int(
        thresholds.get("offboarding_days_max"),
        "thresholds.offboarding_days_max",
        problems,
        default=30,
        minimum=1,
    )
    internal_breach_sla_hours = _as_int(
        breach.get("internal_sla_hours"),
        "breach.internal_sla_hours",
        problems,
        default=72,
        minimum=1,
    )
    require_dpa = _as_bool(require.get("dpa"), "require.dpa", problems, default=True)
    require_mfa = _as_bool(require.get("mfa"), "require.mfa", problems, default=True)
    require_individual_accounts = _as_bool(
        require.get("individual_accounts"),
        "require.individual_accounts",
        problems,
        default=True,
    )
    require_audit_rights_for_special = _as_bool(
        require.get("audit_rights_for_special"),
        "require.audit_rights_for_special",
        problems,
        default=True,
    )

    if problems:
        raise ValidationError(problems)

    return Policy(
        review_days_max=review_days_max,
        dormant_days_max=dormant_days_max,
        breach_notice_hours_max=breach_notice_hours_max,
        max_records_without_approval=max_records_without_approval,
        offboarding_days_max=offboarding_days_max,
        internal_breach_sla_hours=internal_breach_sla_hours,
        require_dpa=require_dpa,
        require_mfa=require_mfa,
        require_individual_accounts=require_individual_accounts,
        require_audit_rights_for_special=require_audit_rights_for_special,
        weights=weights,
        bands=tuple(sorted(bands, key=lambda pair: pair[0], reverse=True))
        if bands
        else Policy().bands,
        source=source,
    )


def load_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def load_inventory(path: str) -> Inventory:
    return inventory_from_dict(load_json(path), source=path)


def load_policy(path: str) -> Policy:
    return policy_from_dict(load_json(path), source=path)
