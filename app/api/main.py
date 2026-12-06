from fastapi import FastAPI, HTTPException

from app.collector.deduplicator import remove_duplicates
from app.collector.threatfox import fetch_threatfox_indicators
from app.collector.validator import is_valid_public_ip
from app.correlation.matcher import match_flows
from app.correlation.risk_score import score_indicators
from app.correlation.synthetic_flows import get_synthetic_flows

app = FastAPI()


@app.get("/health", tags=["Health Check"])
def health():
    return {"status": "healthy", "service": "Azure-threatshield"}


@app.get("/indicators/live", tags=["live_from_threatfox"])
def live_indicators():
    try:
        indicators = fetch_threatfox_indicators()

        return {"total_count": len(indicators), "indicators": indicators}

    except (RuntimeError, TypeError) as exc:
        raise HTTPException(
            status_code=503, detail="ThreatFox API is currently unavailable"
        ) from exc


@app.get("/indicators/validated", tags=["Validated IPs"])
def validated_indicators():
    try:
        indicators = fetch_threatfox_indicators()

        valid_indicators = []

        for indicator in indicators:
            if is_valid_public_ip(indicator["ip"]):
                valid_indicators.append(indicator)
        unique_indicators = remove_duplicates(valid_indicators)
        return {
            "total_count": len(unique_indicators),
            "duplicates_removed": len(valid_indicators) - len(unique_indicators),
            "indicators": unique_indicators,
        }

    except (RuntimeError, TypeError) as exc:
        raise HTTPException(
            status_code=503, detail="ThreatFox indicators could not be processed"
        ) from exc


@app.get("/indicators/scored", tags=["Scored IPs"])
def scored_indicators():
    try:
        indicators = fetch_threatfox_indicators()

        valid_indicators = [
            indicator for indicator in indicators if is_valid_public_ip(indicator["ip"])
        ]
        unique_indicators = remove_duplicates(valid_indicators)
        scored = score_indicators(unique_indicators)

        return {"total_count": len(scored), "indicators": scored}

    except (RuntimeError, TypeError) as exc:
        raise HTTPException(
            status_code=503, detail="ThreatFox indicators could not be scored"
        ) from exc


@app.get("/indicators/correlated", tags=["Correlated with Workloads"])
def correlated_indicators():
    """Correlate scored indicators against observed network flows.

    Flows are synthetic for now (stand-in for Cilium Hubble); the matching
    logic is identical once live flow collection is wired in.
    """
    try:
        indicators = fetch_threatfox_indicators()

        valid_indicators = [
            indicator for indicator in indicators if is_valid_public_ip(indicator["ip"])
        ]
        unique_indicators = remove_duplicates(valid_indicators)
        scored = score_indicators(unique_indicators)

        flows = get_synthetic_flows()
        hits = match_flows(scored, flows)

        return {
            "total_count": len(hits),
            "flow_source": "synthetic",
            "correlated": hits,
        }

    except (RuntimeError, TypeError) as exc:
        raise HTTPException(
            status_code=503, detail="ThreatFox indicators could not be correlated"
        ) from exc


from pathlib import Path

from fastapi.responses import FileResponse


@app.get("/", include_in_schema=False)
def dashboard():
    return FileResponse(Path(__file__).parent / "dashboard.html")
