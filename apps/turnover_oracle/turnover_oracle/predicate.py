"""Part 1: Pure, deterministic end-of-stay turnover predicate computation.

Implements the domain-side verification predicate for Maya's module
("SmartTurnover & Acoustic/HVAC Invariant Verifier v1",
`wwap://maya/turnover-verifier-v1`).

Honesty note:
- The module title, address, and telemetry domain (decibel summary with no raw
  audio, indoor and pipe-freeze temperature bands, ventilation/humidity) come
  from the design brief (Act 2, R-071/R-072).
- The separation where the app computes an UNSIGNED predicate result and hands
  it to the owner's node (`maya-node`) to sign as a `completion.attestation`
  follows draft WWAA v5.3 p.377 and Review S finding S-08.
- Readings here are physical telemetry numbers (dB, °C, ACH, %RH), never money
  amounts; no money arithmetic exists anywhere in this module.
"""

from __future__ import annotations

import math
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

MODULE_TITLE = "SmartTurnover & Acoustic/HVAC Invariant Verifier v1"
MODULE_ADDRESS = "wwap://maya/turnover-verifier-v1"
PREDICATE_VERSION = "1.0.0"

_FORBIDDEN_RAW_AUDIO_KEYS = frozenset(
    {
        "raw_audio",
        "audio_bytes",
        "audio_waveform",
        "audio_pcm",
        "audio_recording",
        "recording",
    }
)


def _require_finite(value: float, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a finite number")
    numeric = float(value)
    if not math.isfinite(numeric):
        raise ValueError(f"{field_name} must be finite (not NaN or Inf)")
    return numeric


def _reject_raw_audio_keys(data: Any) -> Any:
    if isinstance(data, dict):
        forbidden = _FORBIDDEN_RAW_AUDIO_KEYS.intersection(data.keys())
        if forbidden:
            joined = ", ".join(sorted(forbidden))
            raise ValueError(
                f"Raw audio payloads are forbidden ({joined}); supply summary decibel readings only"
            )
    return data


class TurnoverInvariants(BaseModel):
    """Stated numeric bounds against which end-of-stay telemetry is checked."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    max_peak_db: float = Field(default=75.0, description="Maximum allowed peak acoustic level (dB)")
    max_avg_db: float = Field(default=55.0, description="Maximum allowed average acoustic level (dB)")
    min_indoor_temp_c: float = Field(default=16.0, description="Minimum allowed indoor temperature (°C)")
    max_indoor_temp_c: float = Field(default=26.0, description="Maximum allowed indoor temperature (°C)")
    min_pipe_temp_c: float = Field(default=5.0, description="Minimum pipe-freeze safety temperature (°C)")
    min_ventilation_ach: float = Field(
        default=0.35, description="Minimum ventilation air changes per hour (ACH)"
    )
    max_humidity_pct: float = Field(default=65.0, description="Maximum allowed relative humidity (%)")

    @field_validator(
        "max_peak_db",
        "max_avg_db",
        "min_indoor_temp_c",
        "max_indoor_temp_c",
        "min_pipe_temp_c",
        "min_ventilation_ach",
        "max_humidity_pct",
        mode="before",
    )
    @classmethod
    def _validate_finite(cls, value: float, info: Any) -> float:
        return _require_finite(value, info.field_name)

    @model_validator(mode="after")
    def _validate_ranges(self) -> TurnoverInvariants:
        if self.max_peak_db < 0.0 or self.max_avg_db < 0.0:
            raise ValueError("Acoustic dB thresholds must be non-negative")
        if self.max_avg_db > self.max_peak_db:
            raise ValueError("max_avg_db cannot exceed max_peak_db")
        if self.min_indoor_temp_c > self.max_indoor_temp_c:
            raise ValueError("min_indoor_temp_c cannot exceed max_indoor_temp_c")
        if self.min_ventilation_ach < 0.0:
            raise ValueError("min_ventilation_ach must be non-negative")
        if not (0.0 <= self.max_humidity_pct <= 100.0):
            raise ValueError("max_humidity_pct must be between 0 and 100")
        return self


class AcousticReadings(BaseModel):
    """Summary acoustic readings for checkout verification (no raw audio permitted)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    peak_db: float = Field(description="Peak decibel reading over checkout window (dB)")
    avg_db: float = Field(description="Average decibel reading over checkout window (dB)")
    measurement_window_minutes: int = Field(
        default=60, ge=1, description="Duration of the acoustic summary window in minutes"
    )

    @model_validator(mode="before")
    @classmethod
    def _forbid_raw_audio(cls, data: Any) -> Any:
        return _reject_raw_audio_keys(data)

    @field_validator("peak_db", "avg_db", mode="before")
    @classmethod
    def _validate_db(cls, value: float, info: Any) -> float:
        numeric = _require_finite(value, info.field_name)
        if numeric < 0.0:
            raise ValueError(f"{info.field_name} must be non-negative")
        return numeric

    @model_validator(mode="after")
    def _validate_peak_ge_avg(self) -> AcousticReadings:
        if self.peak_db < self.avg_db:
            raise ValueError("peak_db cannot be less than avg_db")
        return self


class HvacReadings(BaseModel):
    """Heating, ventilation, and pipe-freeze telemetry summary readings."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    indoor_temp_c: float = Field(description="Measured indoor ambient temperature (°C)")
    pipe_temp_c: float = Field(description="Measured minimum pipe/zone temperature (°C)")
    ventilation_ach: float = Field(description="Measured ventilation rate in air changes per hour")
    humidity_pct: float = Field(description="Measured relative humidity (%)")

    @field_validator("indoor_temp_c", "pipe_temp_c", "ventilation_ach", "humidity_pct", mode="before")
    @classmethod
    def _validate_finite(cls, value: float, info: Any) -> float:
        return _require_finite(value, info.field_name)

    @model_validator(mode="after")
    def _validate_physical_bounds(self) -> HvacReadings:
        if self.ventilation_ach < 0.0:
            raise ValueError("ventilation_ach must be non-negative")
        if not (0.0 <= self.humidity_pct <= 100.0):
            raise ValueError("humidity_pct must be between 0 and 100")
        return self


class TelemetrySummary(BaseModel):
    """Consulting party's end-of-stay telemetry summary passed into the predicate.

    All fields are plain numbers or opaque reference strings; the predicate never
    hashes, signs, or touches money amounts.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    acoustic: AcousticReadings
    hvac: HvacReadings
    invariants: TurnoverInvariants = Field(default_factory=TurnoverInvariants)
    stay_ref: str | None = Field(default=None, description="Opaque consulting-party stay reference")
    observation_slot: str | None = Field(default=None, description="Opaque protocol observation slot")
    lock_checkout_timestamp: str | None = Field(
        default=None, description="Checkout timestamp string supplied by consulting party"
    )
    pre_cleaner_checklist_digest: str | None = Field(
        default=None, description="Opaque pre-cleaner checklist digest (never computed by this app)"
    )
    post_cleaner_checklist_digest: str | None = Field(
        default=None, description="Opaque post-cleaner checklist digest (never computed by this app)"
    )

    @model_validator(mode="before")
    @classmethod
    def _forbid_raw_audio(cls, data: Any) -> Any:
        return _reject_raw_audio_keys(data)


class InvariantCheck(BaseModel):
    """Outcome of one deterministic invariant check."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    invariant_id: str
    category: Literal["privacy", "acoustic", "hvac"]
    description: str
    passed: bool
    observed: str
    expected: str
    detail: str


class UnsignedPredicateResult(BaseModel):
    """Unsigned verification result handed to maya-node for signing.

    Deliberately carries NO signature, key_id, or attestation fields. The owner's
    node signs the canonical completion attestation after broker authorization.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    verdict: Literal["PASS", "FAIL"]
    passed: bool
    module_title: str = MODULE_TITLE
    module_address: str = MODULE_ADDRESS
    predicate_version: str = PREDICATE_VERSION
    invariants_checked: tuple[InvariantCheck, ...]
    failed_invariants: tuple[str, ...]
    inputs_relied_on: dict[str, Any]
    summary: str


def evaluate_turnover_predicate(summary: TelemetrySummary) -> UnsignedPredicateResult:
    """Pure, deterministic evaluation of end-of-stay acoustic and HVAC invariants.

    Returns an unsigned `UnsignedPredicateResult` recording pass/fail, every
    invariant checked, the exact inputs relied on, and the predicate version.
    """
    if not isinstance(summary, TelemetrySummary):
        raise TypeError("summary must be a TelemetrySummary instance")

    inv = summary.invariants
    ac = summary.acoustic
    hv = summary.hvac

    checks: list[InvariantCheck] = [
        InvariantCheck(
            invariant_id="privacy.no_raw_audio",
            category="privacy",
            description="Summary decibel readings only; no raw audio payload present",
            passed=True,
            observed="summary-only",
            expected="no raw audio",
            detail="Telemetry schema accepted summary decibel metrics without raw audio",
        ),
        InvariantCheck(
            invariant_id="acoustic.peak_db_max",
            category="acoustic",
            description="Peak decibel reading within checkout ceiling",
            passed=ac.peak_db <= inv.max_peak_db,
            observed=f"{ac.peak_db:.2f} dB",
            expected=f"<= {inv.max_peak_db:.2f} dB",
            detail=(
                f"Peak {ac.peak_db:.2f} dB <= {inv.max_peak_db:.2f} dB"
                if ac.peak_db <= inv.max_peak_db
                else f"Peak {ac.peak_db:.2f} dB exceeds limit {inv.max_peak_db:.2f} dB"
            ),
        ),
        InvariantCheck(
            invariant_id="acoustic.avg_db_max",
            category="acoustic",
            description="Average decibel reading within checkout ceiling",
            passed=ac.avg_db <= inv.max_avg_db,
            observed=f"{ac.avg_db:.2f} dB",
            expected=f"<= {inv.max_avg_db:.2f} dB",
            detail=(
                f"Average {ac.avg_db:.2f} dB <= {inv.max_avg_db:.2f} dB"
                if ac.avg_db <= inv.max_avg_db
                else f"Average {ac.avg_db:.2f} dB exceeds limit {inv.max_avg_db:.2f} dB"
            ),
        ),
        InvariantCheck(
            invariant_id="hvac.indoor_temp_band",
            category="hvac",
            description="Indoor ambient temperature within target band",
            passed=inv.min_indoor_temp_c <= hv.indoor_temp_c <= inv.max_indoor_temp_c,
            observed=f"{hv.indoor_temp_c:.2f} °C",
            expected=f"[{inv.min_indoor_temp_c:.2f}, {inv.max_indoor_temp_c:.2f}] °C",
            detail=(
                f"Indoor {hv.indoor_temp_c:.2f} °C inside "
                f"[{inv.min_indoor_temp_c:.2f}, {inv.max_indoor_temp_c:.2f}] °C"
                if inv.min_indoor_temp_c <= hv.indoor_temp_c <= inv.max_indoor_temp_c
                else f"Indoor {hv.indoor_temp_c:.2f} °C outside "
                f"[{inv.min_indoor_temp_c:.2f}, {inv.max_indoor_temp_c:.2f}] °C"
            ),
        ),
        InvariantCheck(
            invariant_id="hvac.pipe_freeze_min",
            category="hvac",
            description="Pipe-zone temperature above freeze-protection floor",
            passed=hv.pipe_temp_c >= inv.min_pipe_temp_c,
            observed=f"{hv.pipe_temp_c:.2f} °C",
            expected=f">= {inv.min_pipe_temp_c:.2f} °C",
            detail=(
                f"Pipe zone {hv.pipe_temp_c:.2f} °C >= {inv.min_pipe_temp_c:.2f} °C"
                if hv.pipe_temp_c >= inv.min_pipe_temp_c
                else f"Pipe zone {hv.pipe_temp_c:.2f} °C below freeze floor {inv.min_pipe_temp_c:.2f} °C"
            ),
        ),
        InvariantCheck(
            invariant_id="hvac.ventilation_ach_min",
            category="hvac",
            description="Ventilation airflow at or above minimum air changes per hour",
            passed=hv.ventilation_ach >= inv.min_ventilation_ach,
            observed=f"{hv.ventilation_ach:.2f} ACH",
            expected=f">= {inv.min_ventilation_ach:.2f} ACH",
            detail=(
                f"Ventilation {hv.ventilation_ach:.2f} ACH >= {inv.min_ventilation_ach:.2f} ACH"
                if hv.ventilation_ach >= inv.min_ventilation_ach
                else f"Ventilation {hv.ventilation_ach:.2f} ACH below {inv.min_ventilation_ach:.2f} ACH"
            ),
        ),
        InvariantCheck(
            invariant_id="hvac.humidity_pct_max",
            category="hvac",
            description="Relative humidity within upper bound",
            passed=hv.humidity_pct <= inv.max_humidity_pct,
            observed=f"{hv.humidity_pct:.2f} %",
            expected=f"<= {inv.max_humidity_pct:.2f} %",
            detail=(
                f"Humidity {hv.humidity_pct:.2f} % <= {inv.max_humidity_pct:.2f} %"
                if hv.humidity_pct <= inv.max_humidity_pct
                else f"Humidity {hv.humidity_pct:.2f} % exceeds limit {inv.max_humidity_pct:.2f} %"
            ),
        ),
    ]

    failed = tuple(c.invariant_id for c in checks if not c.passed)
    all_passed = len(failed) == 0
    verdict: Literal["PASS", "FAIL"] = "PASS" if all_passed else "FAIL"
    summary_text = (
        f"All {len(checks)} turnover invariants passed"
        if all_passed
        else f"Failed {len(failed)} invariant(s): {', '.join(failed)}"
    )

    inputs_snapshot = summary.model_dump(mode="json")

    return UnsignedPredicateResult(
        verdict=verdict,
        passed=all_passed,
        module_title=MODULE_TITLE,
        module_address=MODULE_ADDRESS,
        predicate_version=PREDICATE_VERSION,
        invariants_checked=tuple(checks),
        failed_invariants=failed,
        inputs_relied_on=inputs_snapshot,
        summary=summary_text,
    )
