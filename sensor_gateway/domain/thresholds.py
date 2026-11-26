"""Triage thresholds, held in one immutable config object.

Two kinds of values live here:

1. **Spec-mandated** thresholds (CPU, residual energy, delay, login and
   suspicious-packet limits). They are kept exactly as the assignment states
   so that boundary tests are traceable to the requirement.

2. **Data-calibrated** thresholds, where the spec leaves the value open.
   Only ``Packet_Drop_Rate`` falls in this group. Measured on the full Kaggle
   CSV (6,700 rows, values 0.01-0.50):

       percentile   p50     p60     p80     p90
       value        0.257   0.305   0.406   0.452

   WARNING > 0.30 (~ top 40%) and CRITICAL > 0.40 (~ top 20%). The spec's
   example ``> 0.25`` would flag half the fleet, and ``> 25`` (percent)
   would never fire because the data is a 0-1 fraction.

Swap in another ``TriageThresholds`` instance (e.g. per customer site) to
change behaviour without touching rule code. ``scripts/calibrate.py``
recomputes the statistics above from a raw CSV.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class TriageThresholds:
    """All limits used by ``sensor_gateway.domain.triage``.

    Comparison semantics are fixed by the rules ("> ", ">=", "<") and are
    documented next to each field.
    """

    # --- Operational health: CRITICAL ---------------------------------------
    drop_rate_critical: float = 0.40  # Packet_Drop_Rate >  value (calibrated)
    residual_energy_critical: float = 15.0  # Residual_Energy  <  value (spec)
    cpu_critical: float = 90.0  # CPU_Usage        >= value (spec)
    delay_critical_ms: float = 250.0  # Transmission_Delay_ms > value (spec)

    # --- Operational health: WARNING ----------------------------------------
    drop_rate_warning: float = 0.30  # Packet_Drop_Rate >  value (calibrated)
    residual_energy_warning: float = 30.0  # Residual_Energy  <  value (spec)
    cpu_warning: float = 75.0  # CPU_Usage        >= value (spec)
    delay_warning_ms: float = 120.0  # Transmission_Delay_ms > value (spec)

    # --- Security -----------------------------------------------------------
    failed_logins_compromised: int = 5  # Failed_Login_Attempts >= value -> COMPROMISED
    failed_logins_suspicious: int = 1  # Failed_Login_Attempts >= value -> SUSPICIOUS
    suspicious_packets_suspicious: int = 10  # Suspicious_Packet_Count >= value -> SUSPICIOUS

    def __post_init__(self) -> None:
        """Reject configurations where a WARNING limit is stricter than CRITICAL."""
        if self.drop_rate_warning > self.drop_rate_critical:
            raise ValueError("drop_rate_warning must be <= drop_rate_critical")
        if self.residual_energy_warning < self.residual_energy_critical:
            raise ValueError("residual_energy_warning must be >= residual_energy_critical")
        if self.cpu_warning > self.cpu_critical:
            raise ValueError("cpu_warning must be <= cpu_critical")
        if self.delay_warning_ms > self.delay_critical_ms:
            raise ValueError("delay_warning_ms must be <= delay_critical_ms")
        if self.failed_logins_suspicious > self.failed_logins_compromised:
            raise ValueError("failed_logins_suspicious must be <= failed_logins_compromised")


#: Thresholds used when no site-specific configuration is supplied.
DEFAULT_THRESHOLDS = TriageThresholds()
