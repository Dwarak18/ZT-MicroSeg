"""
classification-service/schemas.py
──────────────────────────────────
Pydantic v2 request/response models for the classification service.

FeatureVector mirrors the JSON body emitted by the fingerprint-agent's
emitter.py.  ClassificationResult is the response returned by POST /classify.
"""

from __future__ import annotations

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


# ── Feature sub-models ──────────────────────────────────────────────────────

class DHCPFeatures(BaseModel):
    """DHCP-layer fingerprint fields."""
    option_55: list[int]   = Field(default_factory=list, description="Parameter Request List option bytes")
    option_60: str         = Field(default="",           description="Vendor Class Identifier")
    hostname:  str         = Field(default="",           description="DHCP client hostname (option 12)")
    client_id: str         = Field(default="",           description="Hex-encoded client identifier (option 61)")
    has_dhcp:  bool        = Field(default=False,        description="Whether the packet had a DHCP layer")


class TLSFeatures(BaseModel):
    """TLS JA3/JA3S fingerprint fields."""
    ja3:              Optional[str] = Field(default=None, description="JA3 MD5 hex string (ClientHello)")
    ja3s:             Optional[str] = Field(default=None, description="JA3S MD5 hex string (ServerHello)")
    tls_version:      Optional[int] = Field(default=None, description="TLS handshake version integer")
    cipher_suites:    list[int]     = Field(default_factory=list)
    extensions:       list[int]     = Field(default_factory=list)
    elliptic_curves:  list[int]     = Field(default_factory=list)
    point_formats:    list[int]     = Field(default_factory=list)
    has_tls:          bool          = Field(default=False)


class TCPIPFeatures(BaseModel):
    """IP / TCP stack fingerprint fields."""
    ttl:                int         = Field(default=0)
    window_size:        int         = Field(default=0)
    tcp_options_order:  list[str]   = Field(default_factory=list)
    df_bit:             bool        = Field(default=False)
    ip_id:              int         = Field(default=0)
    ip_version:         int         = Field(default=4)
    has_ip:             bool        = Field(default=False)
    has_tcp:            bool        = Field(default=False)
    mss:                Optional[int] = Field(default=None)
    window_scale:       Optional[int] = Field(default=None)
    timestamps_present: bool        = Field(default=False)
    sack_permitted:     bool        = Field(default=False)


class BehavioralFeatures(BaseModel):
    """Behavioural flow-level fingerprint fields."""
    avg_bytes_per_flow:            float        = Field(default=0.0)
    avg_flow_duration:             float        = Field(default=0.0)
    destination_ip_diversity:      int          = Field(default=0)
    inter_packet_timing_variance:  float        = Field(default=0.0)
    top_protocols:                 list[str]    = Field(default_factory=list)
    total_flows:                   int          = Field(default=0)
    observation_window_seconds:    float        = Field(default=300.0)


# ── Top-level request body ──────────────────────────────────────────────────

class FeatureVector(BaseModel):
    """
    Full feature vector emitted by fingerprint-agent and consumed by
    POST /classify on the classification-service.
    """
    device_id:  str              = Field(..., description="Stable device identifier (e.g. MAC address)")
    src_ip:     Optional[str]    = Field(default=None, description="Source IP at time of capture")
    src_mac:    Optional[str]    = Field(default=None, description="Source MAC address")
    timestamp:  Optional[float]  = Field(default=None, description="Unix epoch of capture")

    dhcp:       DHCPFeatures     = Field(default_factory=DHCPFeatures)
    tls:        TLSFeatures      = Field(default_factory=TLSFeatures)
    tcp_ip:     TCPIPFeatures    = Field(default_factory=TCPIPFeatures)
    behavioral: BehavioralFeatures = Field(default_factory=BehavioralFeatures)

    # Raw extra fields — allows forward-compatibility without breaking validation
    extra: dict[str, Any] = Field(default_factory=dict)


# ── Response body ───────────────────────────────────────────────────────────

class ClassificationResult(BaseModel):
    """
    Classification result returned by POST /classify.
    """
    device_id:      str     = Field(..., description="Echoed from the request")
    device_type:    str     = Field(..., description="Predicted device type label")
    confidence:     float   = Field(..., ge=0.0, le=1.0, description="Classifier confidence [0, 1]")
    method:         Literal["rule_based", "ml", "combined"] = Field(
        ..., description="Which classifier produced the final result"
    )
    features_hash:  str     = Field(..., description="SHA-256 hex of the serialised feature vector")
    rule_device_type:   Optional[str]   = Field(default=None, description="Rule-based label (if run)")
    rule_confidence:    Optional[float] = Field(default=None, description="Rule-based confidence (if run)")
    ml_device_type:     Optional[str]   = Field(default=None, description="ML label (if run)")
    ml_confidence:      Optional[float] = Field(default=None, description="ML confidence (if run)")
