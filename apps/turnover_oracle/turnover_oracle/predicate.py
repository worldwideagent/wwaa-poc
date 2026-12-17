"""Part 1: Pure, deterministic end-of-stay turnover predicate computation.

Implements the domain-side verification predicate for Maya's module
("SmartTurnover & Acoustic/HVAC Invariant Verifier v1",
`wwap://maya/turnover-verifier-v1`).

Representation rule (strict JSON integer wire profile, RFC 8785):
- Every measurement and every stated threshold is represented as an exact
  integer in fixed hundredth units (`*_x100`: hundredths of a dB, hundredths
  of a °C, hundredths of an ACH, hundredths of a percent).
- Human-entered decimal text is parsed at the edge via `parse_scaled_reading`
  with exact string/decimal parsing (no binary `float` anywhere in the path;
  NaN, infinities, exponents, negative zero, and excess decimal places are
  rejected by construction).
- The predicate compares integers only and emits an UNSIGNED result object
  carrying zero JSON floats at any depth.

Honesty note:
- The module title, address, and telemetry domain (decibel summary with no raw
  audio, indoor and pipe-freeze temperature bands, ventilation/humidity) come
  from the design brief (Act 2, R-071/R-072).
- The separation where the app computes an UNSIGNED predicate result and hands
  it to the owner's node (`maya-node`) to sign as a `completion.attestation`
  follows draft WWAA v5.3 p.377 and Review S finding S-08.
"""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from turnover_oracle.formatting import format_scaled_reading

MODULE_TITLE = "SmartTurnover & Acoustic/HVAC Invariant Verifier v1"
MODULE_ADDRESS = "wwap://maya/turnover-verifier-v1"
PREDICATE_VERSION = "1.0.0"

_DECIMAL_TEXT_RE = re.compile(r"^(?P<sign>-)?(?P<whole>[0-9]+)(?:\.(?P<frac>[0-9]+))?$")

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


def parse_scaled_reading(reading_text: str, *, scale_places: int = 2) -> int:
    """Parse exact decimal text into a fixed-unit integer without using binary floats.

    Rejects:
    - non-string inputs (including binary `float` and `bool`)
    - NaN, Infinity, exponents (`e`/`E`), leading `+`, underscores, leading/trailing dots
    - negative zero (`-0`, `-0.0`, `-0.00`)
    - more decimal places than `scale_places` allows
    """
    if not isinstance(reading_text, str):
        raise TypeError("reading_text must be a decimal string")
    if isinstance(scale_places, bool) or not isinstance(scale_places, int) or scale_places < 0:
        raise ValueError("scale_places must be a non-negative integer")

    raw = reading_text.strip()
    if not raw:
        raise ValueError("reading_text must not be empty")

    match = _DECIMAL_TEXT_RE.match(raw)
    if match is None:
        raise ValueError(
            f"Invalid decimal reading {reading_text!r}: must be plain base-10 digits with optional decimal point"
        )

    sign = match.group("sign")
    whole_part = match.group("whole")
    frac_part = match.group("frac") or ""

    if len(frac_part) > scale_places:
        raise ValueError(
            f"Too many decimal places in {reading_text!r}: maximum {scale_places} allowed"
        )

    padded_frac = frac_part.ljust(scale_places, "0")
    combined_digits = whole_part + padded_frac
    magnitude = int(combined_digits)
    if sign and magnitude == 0:
        raise ValueError(f"Negative zero is not permitted: {reading_text!r}")
    return -magnitude if sign else magnitude


def _require_exact_int(value: Any, field_name: str) -> int:
    """Require an exact integer (rejecting `bool`, `float`, and non-integer types)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(
            f"{field_name} must be an exact integer in fixed x100 units (floats are forbidden)"
        )
    return value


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
    """Stated integer-unit bounds against which end-of-stay telemetry is checked."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    max_peak_db_x100: int = Field(
        default=7500, description="Maximum allowed peak acoustic level in hundredths of a dB (75.00 dB)"
    )
    max_avg_db_x100: int = Field(
        default=5500, description="Maximum allowed average acoustic level in hundredths of a dB (55.00 dB)"
    )
    min_indoor_temp_c_x100: int = Field(
        default=1600, description="Minimum allowed indoor temperature in hundredths of a °C (16.00 °C)"
    )
    max_indoor_temp_c_x100: int = Field(
        default=2600, description="Maximum allowed indoor temperature in hundredths of a °C (26.00 °C)"
    )
    min_pipe_temp_c_x100: int = Field(
        default=500, description="Minimum pipe-freeze safety temperature in hundredths of a °C (5.00 °C)"
    )
    min_ventilation_ach_x100: int = Field(
        default=35, description="Minimum ventilation rate in hundredths of an ACH (0.35 ACH)"
    )
    max_humidity_pct_x100: int = Field(
        default=6500, description="Maximum allowed relative humidity in hundredths of a percent (65.00 %)"
    )

    @field_validator(
        "max_peak_db_x100",
        "max_avg_db_x100",
        "min_indoor_temp_c_x100",
        "max_indoor_temp_c_x100",
        "min_pipe_temp_c_x100",
        "min_ventilation_ach_x100",
        "max_humidity_pct_x100",
        mode="before",
    )
    @classmethod
    def _validate_exact_int(cls, value: Any, info: Any) -> int:
        return _require_exact_int(value, info.field_name)

    @model_validator(mode="after")
    def _validate_ranges(self) -> TurnoverInvariants:
        if self.max_peak_db_x100 < 0 or self.max_avg_db_x100 < 0:
            raise ValueError("Acoustic dB thresholds must be non-negative")
        if self.max_avg_db_x100 > self.max_peak_db_x100:
            raise ValueError("max_avg_db_x100 cannot exceed max_peak_db_x100")
        if self.min_indoor_temp_c_x100 > self.max_indoor_temp_c_x100:
            raise ValueError("min_indoor_temp_c_x100 cannot exceed max_indoor_temp_c_x100")
        if self.min_ventilation_ach_x100 < 0:
            raise ValueError("min_ventilation_ach_x100 must be non-negative")
        if not (0 <= self.max_humidity_pct_x100 <= 10000):
            raise ValueError("max_humidity_pct_x100 must be between 0 and 10000")
        return self

    @classmethod
    def from_decimal_strings(
        cls,
        *,
        max_peak_db: str = "75.00",
        max_avg_db: str = "55.00",
        min_indoor_temp_c: str = "16.00",
        max_indoor_temp_c: str = "26.00",
        min_pipe_temp_c: str = "5.00",
        min_ventilation_ach: str = "0.35",
        max_humidity_pct: str = "65.00",
    ) -> TurnoverInvariants:
        """Parse human-entered decimal threshold text into exact hundredth-unit integers."""
        return cls(
            max_peak_db_x100=parse_scaled_reading(max_peak_db),
            max_avg_db_x100=parse_scaled_reading(max_avg_db),
            min_indoor_temp_c_x100=parse_scaled_reading(min_indoor_temp_c),
            max_indoor_temp_c_x100=parse_scaled_reading(max_indoor_temp_c),
            min_pipe_temp_c_x100=parse_scaled_reading(min_pipe_temp_c),
            min_ventilation_ach_x100=parse_scaled_reading(min_ventilation_ach),
            max_humidity_pct_x100=parse_scaled_reading(max_humidity_pct),
        )


class AcousticReadings(BaseModel):
    """Summary acoustic readings in hundredths of a decibel (no raw audio permitted)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    peak_db_x100: int = Field(description="Peak decibel reading in hundredths of a dB")
    avg_db_x100: int = Field(description="Average decibel reading in hundredths of a dB")
    measurement_window_minutes: int = Field(
        default=60, ge=1, description="Duration of the acoustic summary window in integer minutes"
    )

    @model_validator(mode="before")
    @classmethod
    def _forbid_raw_audio(cls, data: Any) -> Any:
        return _reject_raw_audio_keys(data)

    @field_validator("peak_db_x100", "avg_db_x100", "measurement_window_minutes", mode="before")
    @classmethod
    def _validate_int_fields(cls, value: Any, info: Any) -> int:
        parsed = _require_exact_int(value, info.field_name)
        if info.field_name in {"peak_db_x100", "avg_db_x100"} and parsed < 0:
            raise ValueError(f"{info.field_name} must be non-negative")
        return parsed

    @model_validator(mode="after")
    def _validate_peak_ge_avg(self) -> AcousticReadings:
        if self.peak_db_x100 < self.avg_db_x100:
            raise ValueError("peak_db_x100 cannot be less than avg_db_x100")
        return self

    @classmethod
    def from_decimal_strings(
        cls,
        *,
        peak_db: str,
        avg_db: str,
        measurement_window_minutes: int = 60,
    ) -> AcousticReadings:
        """Parse human-entered decimal dB text into exact hundredth-unit integers."""
        return cls(
            peak_db_x100=parse_scaled_reading(peak_db),
            avg_db_x100=parse_scaled_reading(avg_db),
            measurement_window_minutes=measurement_window_minutes,
        )


class HvacReadings(BaseModel):
    """Heating, ventilation, and pipe-freeze telemetry readings in fixed hundredth units."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    indoor_temp_c_x100: int = Field(description="Indoor ambient temperature in hundredths of a °C")
    pipe_temp_c_x100: int = Field(description="Minimum pipe/zone temperature in hundredths of a °C")
    ventilation_ach_x100: int = Field(description="Ventilation rate in hundredths of an ACH")
    humidity_pct_x100: int = Field(description="Relative humidity in hundredths of a percent")

    @field_validator(
        "indoor_temp_c_x100",
        "pipe_temp_c_x100",
        "ventilation_ach_x100",
        "humidity_pct_x100",
        mode="before",
    )
    @classmethod
    def _validate_exact_int(cls, value: Any, info: Any) -> int:
        return _require_exact_int(value, info.field_name)

    @model_validator(mode="after")
    def _validate_physical_bounds(self) -> HvacReadings:
        if self.ventilation_ach_x100 < 0:
            raise ValueError("ventilation_ach_x100 must be non-negative")
        if not (0 <= self.humidity_pct_x100 <= 10000):
            raise ValueError("humidity_pct_x100 must be between 0 and 10000")
        return self

    @classmethod
    def from_decimal_strings(
        cls,
        *,
        indoor_temp_c: str,
        pipe_temp_c: str,
        ventilation_ach: str,
        humidity_pct: str,
    ) -> HvacReadings:
        """Parse human-entered decimal HVAC text into exact hundredth-unit integers."""
        return cls(
            indoor_temp_c_x100=parse_scaled_reading(indoor_temp_c),
            pipe_temp_c_x100=parse_scaled_reading(pipe_temp_c),
            ventilation_ach_x100=parse_scaled_reading(ventilation_ach),
            humidity_pct_x100=parse_scaled_reading(humidity_pct),
        )


class TelemetrySummary(BaseModel):
    """Consulting party's end-of-stay telemetry summary passed into the predicate.

    All numeric fields are exact integers in fixed named units; the predicate
    never uses binary floats, never hashes, never signs, and never touches money.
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
    """Outcome of one deterministic integer invariant check."""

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

    Deliberately carries NO signature, key_id, or attestation fields, and NO
    JSON floats at any depth. The owner's node signs the canonical completion
    attestation after broker authorization.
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
    """Pure, deterministic integer evaluation of end-of-stay acoustic and HVAC invariants.

    Returns an unsigned `UnsignedPredicateResult` recording pass/fail, every
    invariant checked, the exact integer-unit inputs relied on, and the predicate version.
    """
    if not isinstance(summary, TelemetrySummary):
        raise TypeError("summary must be a TelemetrySummary instance")

    inv = summary.invariants
    ac = summary.acoustic
    hv = summary.hvac

    peak_disp = format_scaled_reading(ac.peak_db_x100)
    max_peak_disp = format_scaled_reading(inv.max_peak_db_x100)
    avg_disp = format_scaled_reading(ac.avg_db_x100)
    max_avg_disp = format_scaled_reading(inv.max_avg_db_x100)
    indoor_disp = format_scaled_reading(hv.indoor_temp_c_x100)
    min_indoor_disp = format_scaled_reading(inv.min_indoor_temp_c_x100)
    max_indoor_disp = format_scaled_reading(inv.max_indoor_temp_c_x100)
    pipe_disp = format_scaled_reading(hv.pipe_temp_c_x100)
    min_pipe_disp = format_scaled_reading(inv.min_pipe_temp_c_x100)
    vent_disp = format_scaled_reading(hv.ventilation_ach_x100)
    min_vent_disp = format_scaled_reading(inv.min_ventilation_ach_x100)
    hum_disp = format_scaled_reading(hv.humidity_pct_x100)
    max_hum_disp = format_scaled_reading(inv.max_humidity_pct_x100)

    peak_ok = ac.peak_db_x100 <= inv.max_peak_db_x100
    avg_ok = ac.avg_db_x100 <= inv.max_avg_db_x100
    indoor_ok = inv.min_indoor_temp_c_x100 <= hv.indoor_temp_c_x100 <= inv.max_indoor_temp_c_x100
    pipe_ok = hv.pipe_temp_c_x100 >= inv.min_pipe_temp_c_x100
    vent_ok = hv.ventilation_ach_x100 >= inv.min_ventilation_ach_x100
    hum_ok = hv.humidity_pct_x100 <= inv.max_humidity_pct_x100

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
            passed=peak_ok,
            observed=f"{peak_disp} dB",
            expected=f"<= {max_peak_disp} dB",
            detail=(
                f"Peak {peak_disp} dB <= {max_peak_disp} dB"
                if peak_ok
                else f"Peak {peak_disp} dB exceeds limit {max_peak_disp} dB"
            ),
        ),
        InvariantCheck(
            invariant_id="acoustic.avg_db_max",
            category="acoustic",
            description="Average decibel reading within checkout ceiling",
            passed=avg_ok,
            observed=f"{avg_disp} dB",
            expected=f"<= {max_avg_disp} dB",
            detail=(
                f"Average {avg_disp} dB <= {max_avg_disp} dB"
                if avg_ok
                else f"Average {avg_disp} dB exceeds limit {max_avg_disp} dB"
            ),
        ),
        InvariantCheck(
            invariant_id="hvac.indoor_temp_band",
            category="hvac",
            description="Indoor ambient temperature within target band",
            passed=indoor_ok,
            observed=f"{indoor_disp} °C",
            expected=f"[{min_indoor_disp}, {max_indoor_disp}] °C",
            detail=(
                f"Indoor {indoor_disp} °C inside [{min_indoor_disp}, {max_indoor_disp}] °C"
                if indoor_ok
                else f"Indoor {indoor_disp} °C outside [{min_indoor_disp}, {max_indoor_disp}] °C"
            ),
        ),
        InvariantCheck(
            invariant_id="hvac.pipe_freeze_min",
            category="hvac",
            description="Pipe-zone temperature above freeze-protection floor",
            passed=pipe_ok,
            observed=f"{pipe_disp} °C",
            expected=f">= {min_pipe_disp} °C",
            detail=(
                f"Pipe zone {pipe_disp} °C >= {min_pipe_disp} °C"
                if pipe_ok
                else f"Pipe zone {pipe_disp} °C below freeze floor {min_pipe_disp} °C"
            ),
        ),
        InvariantCheck(
            invariant_id="hvac.ventilation_ach_min",
            category="hvac",
            description="Ventilation airflow at or above minimum air changes per hour",
            passed=vent_ok,
            observed=f"{vent_disp} ACH",
            expected=f">= {min_vent_disp} ACH",
            detail=(
                f"Ventilation {vent_disp} ACH >= {min_vent_disp} ACH"
                if vent_ok
                else f"Ventilation {vent_disp} ACH below {min_vent_disp} ACH"
            ),
        ),
        InvariantCheck(
            invariant_id="hvac.humidity_pct_max",
            category="hvac",
            description="Relative humidity within upper bound",
            passed=hum_ok,
            observed=f"{hum_disp} %",
            expected=f"<= {max_hum_disp} %",
            detail=(
                f"Humidity {hum_disp} % <= {max_hum_disp} %"
                if hum_ok
                else f"Humidity {hum_disp} % exceeds limit {max_hum_disp} %"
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
