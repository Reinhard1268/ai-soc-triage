#api/schemas.py
from typing import Optional, List, Any
from pydantic import BaseModel, Field
from datetime import datetime


class WazuhAlert(BaseModel):
    """Input schema for a Wazuh SIEM alert."""
    id: str = Field(..., description="Unique alert ID")
    timestamp: Optional[str] = Field(None, alias="@timestamp")
    rule: dict = Field(default_factory=dict, description="Rule metadata: id, level, description")
    agent: dict = Field(default_factory=dict, description="Agent metadata: name, ip, id")
    data: dict = Field(default_factory=dict, description="Alert-specific data fields")
    full_log: Optional[str] = Field(None, alias="full.log", description="Raw log line")

    class Config:
        populate_by_name = True

    class Config:
        json_schema_extra = {
            "example": {
                "id": "alert-001",
                "@timestamp": "2024-11-15T02:34:12.000Z",
                "rule": {"id": "5710", "level": 12, "description": "SSH brute force"},
                "agent": {"name": "web-server-01", "ip": "192.168.1.50"},
                "data": {"srcip": "45.33.32.156", "dstport": "22"},
                "full.log": "Failed password for root from 45.33.32.156",
            }
        }


class EvidenceSummary(BaseModel):
    key_indicators: Optional[str] = None
    attack_stage: Optional[str] = None
    urgency: Optional[str] = None


class TriageResult(BaseModel):
    """Output schema for AI triage result."""
    alert_id: str
    severity: str = Field(..., description="CRITICAL|HIGH|MEDIUM|LOW|INFORMATIONAL")
    confidence: float = Field(..., ge=0.0, le=1.0)
    classification: str
    mitre_technique: str
    mitre_technique_name: Optional[str] = None
    summary: str
    recommended_actions: List[str]
    evidence_summary: Optional[EvidenceSummary] = None
    enrichment_needed: List[str] = []
    escalate_to_human: bool
    is_false_positive: bool = False
    fp_probability: float = Field(0.0, ge=0.0, le=1.0)
    triage_time_seconds: Optional[float] = None
    thehive_case_id: Optional[str] = None
    final_verdict: Optional[str] = None
    error: Optional[str] = None


class FeedbackRequest(BaseModel):
    """Analyst feedback on triage accuracy."""
    correct: bool = Field(..., description="Was the AI triage correct?")
    actual_severity: Optional[str] = Field(None, description="True severity if AI was wrong")
    actual_mitre: Optional[str] = Field(None, description="True MITRE technique if incorrect")
    notes: Optional[str] = Field(None, description="Analyst notes")


class AlertListResponse(BaseModel):
    total: int
    alerts: List[dict]
    limit: int
    offset: int


class StatsResponse(BaseModel):
    alerts_today: int
    triaged_today: int
    escalated_today: int
    avg_triage_time_seconds: float
    accuracy_rate: Optional[float] = None
    false_positive_rate: Optional[float] = None
    queue_depth: int
    model_name: str


class HealthResponse(BaseModel):
    status: str
    ollama: str
    elasticsearch: str
    thehive: str
    wazuh: str
    uptime_seconds: float
    alerts_processed: int
