"""Layer 6: High-Contrast Judge-Friendly Visual Topology Shape Map (White/SkyBlue/Red/Green/Black)."""
from __future__ import annotations

import html

from pulseinfra.models import NodeId, NodeRuntimeStatus, ShapeState

FRIENDLY_NAMES: dict[NodeId, tuple[str, str]] = {
    NodeId.DUBAINOW_GATEWAY: ("DubaiNow Citizen Portal", "DubaiNow_Gateway"),
    NodeId.RTA_TRANSIT_NODE: ("RTA Smart Transit", "RTA_Transit_Node"),
    NodeId.SALIK_PAYMENT_DB: ("Salik Toll Payments DB", "Salik_Payment_DB"),
}


def _esc(val: object) -> str:
    return html.escape(str(val), quote=True)


def _node_glyph_svg(cx: int, cy: int, node: NodeRuntimeStatus) -> str:
    """Render an inline SVG glyph representing a node's live health state."""
    shape = node.shape
    if shape == ShapeState.HEALTHY_CIRCLE:
        return (
            f'<circle cx="{cx}" cy="{cy}" r="42" fill="#22C55E" fill-opacity="0.16" '
            'stroke="#16A34A" stroke-width="2" class="pulse-ring"/>'
            f'<circle cx="{cx}" cy="{cy}" r="33" fill="#DCFCE7" stroke="#16A34A" stroke-width="3.5"/>'
            f'<text x="{cx}" y="{cy + 4}" text-anchor="middle" fill="#14532D" '
            'font-size="11" font-weight="800">ONLINE</text>'
        )
    if shape == ShapeState.HEALING_GEAR:
        return (
            f'<g transform="translate({cx},{cy})"><g class="spin-gear">'
            '<circle cx="0" cy="0" r="30" fill="#E0F2FE" stroke="#0EA5E9" stroke-width="4" stroke-dasharray="10 6"/>'
            '<circle cx="0" cy="0" r="16" fill="#FFFFFF" stroke="#0284C7" stroke-width="3"/>'
            "</g></g>"
            f'<text x="{cx}" y="{cy + 4}" text-anchor="middle" fill="#0369A1" '
            'font-size="10" font-weight="800">HEALING</text>'
        )
    if shape == ShapeState.DISK_FULL_TRIANGLE:
        quota = max(0.1, float(node.disk_quota_mb))
        pct = int((float(node.disk_used_mb) / quota) * 100)
        pts = f"{cx},{cy - 36} {cx + 35},{cy + 28} {cx - 35},{cy + 28}"
        return (
            f'<polygon points="{pts}" fill="#FEE2E2" stroke="#DC2626" stroke-width="3.5" class="expand-tri"/>'
            f'<text x="{cx}" y="{cy + 14}" text-anchor="middle" fill="#7F1D1D" '
            f'font-size="11" font-weight="800">{pct}% FULL</text>'
        )
    if shape == ShapeState.AST_BLOCKED_SHIELD:
        d = (
            f"M {cx} {cy - 36} L {cx + 30} {cy - 22} V {cy + 4} "
            f"C {cx + 30} {cy + 24} {cx} {cy + 38} {cx} {cy + 38} "
            f"C {cx} {cy + 38} {cx - 30} {cy + 24} {cx - 30} {cy + 4} V {cy - 22} Z"
        )
        return (
            f'<path d="{d}" fill="#E0F2FE" stroke="#0284C7" stroke-width="3.5"/>'
            f'<rect x="{cx - 10}" y="{cy - 2}" width="20" height="15" rx="3" fill="#0284C7"/>'
            f'<path d="M {cx - 6} {cy - 2} V {cy - 9} A 6 6 0 0 1 {cx + 6} {cy - 9} V {cy - 2}" '
            'fill="none" stroke="#0369A1" stroke-width="2.5"/>'
            f'<text x="{cx}" y="{cy + 54}" text-anchor="middle" fill="#0369A1" '
            'font-size="11" font-weight="800">AST BLOCKED</text>'
        )
    hex_pts = (
        f"{cx},{cy - 36} {cx + 31},{cy - 18} {cx + 31},{cy + 18} "
        f"{cx},{cy + 36} {cx - 31},{cy + 18} {cx - 31},{cy - 18}"
    )
    return (
        f'<polygon points="{hex_pts}" fill="#FEE2E2" stroke="#DC2626" stroke-width="3.5"/>'
        f'<polyline points="{cx - 14},{cy - 24} {cx + 4},{cy - 4} {cx - 6},{cy + 4} {cx + 12},{cy + 24}" '
        'fill="none" stroke="#991B1B" stroke-width="2.8"/>'
        f'<text x="{cx}" y="{cy + 54}" text-anchor="middle" fill="#DC2626" '
        'font-size="11" font-weight="800">SERVICE DOWN</text>'
    )


def render_topology_svg(nodes: dict[NodeId, NodeRuntimeStatus], status_banner: str = "") -> str:
    """Render the full 3-node Dubai infrastructure topology map as HTML/SVG."""
    gw = nodes[NodeId.DUBAINOW_GATEWAY]
    rta = nodes[NodeId.RTA_TRANSIT_NODE]
    db = nodes[NodeId.SALIK_PAYMENT_DB]

    db_edge = (
        '<line x1="185" y1="150" x2="305" y2="195" stroke="#DC2626" stroke-width="3.5" stroke-dasharray="8 6"/>'
        '<line x1="455" y1="230" x2="575" y2="270" stroke="#DC2626" stroke-width="3.5" stroke-dasharray="8 6"/>'
        '<rect x="302" y="202" width="156" height="26" rx="6" fill="#FEE2E2" stroke="#DC2626" stroke-width="1.5"/>'
        '<text x="380" y="219" text-anchor="middle" fill="#991B1B" font-size="11" font-weight="800">'
        "✕ PORT 5432 SNAPPED</text>"
        if not db.port_open
        else '<line x1="185" y1="150" x2="575" y2="270" stroke="#16A34A" stroke-width="3.5" stroke-opacity="0.85"/>'
        '<rect x="308" y="202" width="144" height="24" rx="6" fill="#DCFCE7" stroke="#16A34A" stroke-width="1.5"/>'
        '<text x="380" y="219" text-anchor="middle" fill="#14532D" font-size="11" font-weight="700">'
        "✓ Payments Link OK</text>"
    )

    rta_ok = rta.port_open and rta.shape != ShapeState.DISK_FULL_TRIANGLE
    gw_ok = gw.port_open and gw.shape != ShapeState.CRASH_HEXAGON
    if rta_ok and gw_ok:
        rta_edge = '<line x1="185" y1="125" x2="575" y2="75" stroke="#16A34A" stroke-width="3.5" stroke-opacity="0.85"/>'
    elif rta.shape == ShapeState.HEALING_GEAR or gw.shape == ShapeState.HEALING_GEAR:
        rta_edge = '<line x1="185" y1="125" x2="575" y2="75" stroke="#0EA5E9" stroke-width="3.5" stroke-dasharray="6 4"/>'
    else:
        rta_edge = '<line x1="185" y1="125" x2="575" y2="75" stroke="#DC2626" stroke-width="3.5" stroke-dasharray="8 6"/>'

    banner = _esc(status_banner) if status_banner else "All Dubai city services are online and protected"
    gw_title, gw_id = FRIENDLY_NAMES[NodeId.DUBAINOW_GATEWAY]
    rta_title, rta_id = FRIENDLY_NAMES[NodeId.RTA_TRANSIT_NODE]
    db_title, db_id = FRIENDLY_NAMES[NodeId.SALIK_PAYMENT_DB]
    disk_text = f"{float(rta.disk_used_mb):.1f}/{float(rta.disk_quota_mb):.1f} MB"
    port_text = "OPEN" if db.port_open else "CLOSED"

    return f"""
    <div style="background:#FFFFFF;border:2px solid #0EA5E9;border-radius:14px;padding:14px;font-family:Inter,system-ui,sans-serif;box-shadow:0 4px 14px rgba(14,165,233,0.12);">
      <style>
        @keyframes spin {{ from {{ transform: rotate(0deg); }} to {{ transform: rotate(360deg); }} }}
        @keyframes pulseRing {{ 0%,100% {{ r: 40; opacity: 0.45; }} 50% {{ r: 47; opacity: 0.12; }} }}
        @keyframes expandTri {{ 0%,100% {{ transform: scale(1); }} 50% {{ transform: scale(1.06); }} }}
        .spin-gear {{ animation: spin 1.6s linear infinite; transform-origin: 0px 0px; }}
        .pulse-ring {{ animation: pulseRing 2.2s ease-in-out infinite; }}
        .expand-tri {{ animation: expandTri 1.1s ease-in-out infinite; transform-box: fill-box; transform-origin: center; }}
      </style>
      <div style="background:#F0F9FF;border-left:4px solid #0EA5E9;padding:8px 12px;border-radius:6px;color:#000000;font-size:13px;margin-bottom:8px;">
        <span style="color:#0284C7;font-weight:800;">LIVE STATUS:</span> <strong>{banner}</strong>
      </div>
      <svg viewBox="0 0 760 380" width="100%" height="370" style="background:#FFFFFF;">
        {rta_edge}
        <rect x="308" y="80" width="144" height="24" rx="6" fill="#E0F2FE" stroke="#0EA5E9" stroke-width="1.5"/>
        <text x="380" y="96" text-anchor="middle" fill="#0369A1" font-size="11" font-weight="700">Live Transit API Link</text>
        {db_edge}

        {_node_glyph_svg(135, 138, gw)}
        <text x="135" y="214" text-anchor="middle" fill="#000000" font-size="14" font-weight="800">{_esc(gw_title)}</text>
        <text x="135" y="232" text-anchor="middle" fill="#475569" font-size="11" font-weight="600">{_esc(gw_id)} • {_esc(gw.phase.value)}</text>

        {_node_glyph_svg(625, 75, rta)}
        <text x="625" y="148" text-anchor="middle" fill="#000000" font-size="14" font-weight="800">{_esc(rta_title)}</text>
        <text x="625" y="166" text-anchor="middle" fill="#475569" font-size="11" font-weight="600">{_esc(rta_id)} • {_esc(disk_text)}</text>

        {_node_glyph_svg(625, 270, db)}
        <text x="625" y="334" text-anchor="middle" fill="#000000" font-size="14" font-weight="800">{_esc(db_title)}</text>
        <text x="625" y="352" text-anchor="middle" fill="#475569" font-size="11" font-weight="600">{_esc(db_id)} • Port 5432 {_esc(port_text)}</text>
      </svg>
    </div>
    """
