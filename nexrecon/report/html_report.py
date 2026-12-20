"""Export a HTML autocontenido: un único fichero, sin red (nada de
`<link>` a fuentes/CDN externas — todo inline), para que funcione offline
y se pueda entregar tal cual a un cliente.

Dos reglas duras:

1. **Escapar todo.** El reporte incrusta contenido controlado por el
   target o por un atacante (marcadores de XSS reflejado, cabeceras,
   snippets de JS, detalles de hallazgos). Cualquier valor dinámico pasa
   por `_e()` (`html.escape(..., quote=True)`) sin excepción — un
   `detail` con `<img onerror=...>` debe renderizar como texto plano,
   nunca ejecutar al abrir el reporte en un navegador.
2. **Redactar al final.** `write_html` envuelve la salida de `to_html` en
   `redact_text`, igual que Markdown/JSON — los secretos de JS ya vienen
   enmascarados en `detail` (ver `endpoint_discovery.scan_js_secrets`),
   esto cubre los valores de cookie de `--cookie`.

Colapsables vía `<details>` nativo (funciona sin JS); el único `<script>`
inline es progresivo — filtro de severidad, búsqueda de texto y
expandir/colapsar todo —, nunca indispensable para leer el contenido.
"""
from __future__ import annotations

import html as html_lib
from pathlib import Path

from ..auth import redact_text
from ..models import SEVERITY_RANK, Confidence, Finding, HostResult, ScanResult, Severity
from ..modules import cve_intel, posture

_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _e(value: object) -> str:
    """Escape central y único — ver regla 1 del docstring del módulo."""
    if value is None:
        return ""
    return html_lib.escape(str(value), quote=True)


def _severity_badge(severity: Severity) -> str:
    return f'<span class="badge sev-{severity.value}">{_e(severity.value.upper())}</span>'


def _confidence_badge(confidence: Confidence) -> str:
    return f'<span class="badge conf-{confidence.value}" title="confianza">{_e(confidence.value)}</span>'


def _score_chip(score: int) -> str:
    tier = "good" if score >= 80 else "mid" if score >= 50 else "bad"
    return f'<span class="chip score-{tier}">{score}/100</span>'


def _epss_meter(epss: float | None) -> str:
    if epss is None:
        return "—"
    pct = max(0.0, min(1.0, epss)) * 100
    return (
        f'<span class="epss"><span class="epss-bar"><span class="epss-fill" '
        f'style="width:{pct:.1f}%"></span></span> {pct:.1f}%</span>'
    )


def _kev_badge(intel) -> str:
    if not intel or not intel.kev:
        return ""
    extra = " · ransomware" if intel.kev_ransomware else ""
    return f'<span class="badge kev">🔥 KEV{_e(extra)}</span>'


# --------------------------------------------------------------- hallazgos

def _evidence_block(evidence) -> str:
    if not evidence:
        return ""
    snippet = (
        f'<p class="muted">Respuesta ({evidence.response_status}): '
        f'<code>{_e(evidence.response_snippet)}</code></p>'
        if evidence.response_snippet else ""
    )
    return (
        '<details class="nested"><summary>PoC (curl)</summary>'
        f'<pre class="mono-block">{_e(evidence.as_curl())}</pre>{snippet}</details>'
    )


def _finding_item(hostname: str, finding: Finding) -> str:
    module_tag = f'<span class="tag">{_e(finding.module)}</span>' if finding.module else ""
    detail = f'<div class="detail">{_e(finding.detail)}</div>' if finding.detail else ""
    # `reference` puede venir de datos de terceros (p. ej. el primer enlace de
    # una entrada de OSV.dev): `_e()` escapa el texto pero no impide que un
    # `javascript:`/`data:` sea un enlace clicable. Solo http(s) se enlaza;
    # cualquier otra cosa se muestra como texto plano.
    if finding.reference and finding.reference.strip().lower().startswith(("http://", "https://")):
        ref = (
            f'<div class="ref"><a href="{_e(finding.reference)}" rel="noopener noreferrer">'
            f'{_e(finding.reference)}</a></div>'
        )
    elif finding.reference:
        ref = f'<div class="ref"><code>{_e(finding.reference)}</code></div>'
    else:
        ref = ""
    evidence = _evidence_block(finding.evidence)
    return (
        f'<li class="finding" data-sev="{finding.severity.value}" '
        f'data-text="{_e((finding.title + " " + finding.detail).lower())}">'
        f'{_severity_badge(finding.severity)}{_confidence_badge(finding.confidence)} '
        f'<strong>{_e(finding.title)}</strong>{module_tag}'
        f'{detail}{ref}{evidence}'
        f'<span class="finding-host">{_e(hostname)}</span>'
        f"</li>"
    )


def _findings_list(hostname: str, findings: list[Finding]) -> str:
    if not findings:
        return ""
    ordered = sorted(findings, key=lambda f: SEVERITY_RANK.get(f.severity, 9))
    items = "".join(_finding_item(hostname, f) for f in ordered)
    return f'<ul class="findings">{items}</ul>'


# ------------------------------------------------------------------- host

def _host_section(host: HostResult, cve_intel_map: dict, open_: bool) -> str:
    parts = [f'<details id="host-{_e(host.hostname)}" class="host"{" open" if open_ else ""}>']
    parts.append(
        f'<summary><span class="host-name">{_e(host.hostname)}</span> {_score_chip(host.score)}</summary>'
    )
    parts.append('<div class="host-body">')

    if host.technologies:
        techs = ", ".join(_e(f"{k} {v}".strip()) for k, v in host.technologies.items())
        parts.append(f'<p><strong>Tecnologías:</strong> <code>{techs}</code></p>')

    if host.waf:
        parts.append(f'<p><strong>WAF detectado:</strong> {_e(host.waf)}</p>')

    if host.tls:
        days = host.tls.get("days_left")
        estado = (
            "CADUCADO" if days is not None and days < 0
            else f"caduca en {days} día(s)" if days is not None else "sin fecha de caducidad"
        )
        sev_class = "sev-high" if days is not None and days < 0 else "sev-low"
        firmado = ' <span class="badge sev-low">autofirmado</span>' if host.tls.get("self_signed") else ""
        parts.append(
            f'<p><strong>Certificado TLS:</strong> <span class="badge {sev_class}">{_e(estado)}</span>{firmado}</p>'
        )

    if host.vulns:
        parts.append('<table class="vulns"><thead><tr>'
                      '<th>CVE</th><th>Fuente</th><th>Versión</th><th>CVSS</th>'
                      '<th>EPSS</th><th>KEV</th></tr></thead><tbody>')
        for vuln in host.vulns:
            first_cve = next((p.strip().upper() for p in vuln.cve.split(",") if p.strip()), "")
            intel = cve_intel_map.get(first_cve)
            parts.append(
                "<tr>"
                f"<td>{_e(vuln.cve)}</td>"
                f"<td>{_e(vuln.source.upper())}</td>"
                f"<td>{_e(vuln.detected_version)} (fix {_e(vuln.fixed_in)})</td>"
                f"<td>{_e(vuln.cvss) or '—'}</td>"
                f"<td>{_epss_meter(intel.epss) if intel else '—'}</td>"
                f"<td>{_kev_badge(intel) or 'no'}</td>"
                "</tr>"
            )
        parts.append("</tbody></table>")

    findings_html = _findings_list(host.hostname, host.findings)
    if findings_html:
        parts.append("<h4>Hallazgos</h4>")
        parts.append(findings_html)

    if host.score_breakdown:
        parts.append('<details class="nested"><summary>Desglose del score</summary><ul>')
        for label, value in host.score_breakdown:
            parts.append(f'<li><code>{value:+d}</code> — {_e(label)}</li>')
        parts.append("</ul></details>")

    if host.directories_clean:
        items = "".join(
            f'<li><code>[{hit.status}]</code> {_e(hit.url)}</li>' for hit in host.directories_clean
        )
        parts.append(
            f'<details class="nested"><summary>Directorios encontrados '
            f'({len(host.directories_clean)})</summary><ul class="mono-list">{items}</ul></details>'
        )

    if host.endpoints:
        shown = host.endpoints[:100]
        items = []
        for ep in shown:
            params = f" params: {_e(', '.join(ep.params))}" if ep.params else ""
            items.append(f'<li><code>[{_e(ep.source)}] {_e(ep.method)} {_e(ep.url)}</code>{params}</li>')
        extra = (
            f"<li>… ({len(host.endpoints) - len(shown)} más en el JSON)</li>"
            if len(host.endpoints) > len(shown) else ""
        )
        parts.append(
            f'<details class="nested"><summary>Endpoints descubiertos '
            f'({len(host.endpoints)})</summary><ul class="mono-list">{"".join(items)}{extra}</ul></details>'
        )

    if host.forbidden_bypassed:
        items = "".join(
            f'<li><code>[{_e(item.get("status"))}]</code> {_e(item.get("detail"))}</li>'
            for item in host.forbidden_bypassed
        )
        parts.append(
            f'<details class="nested"><summary>Bypass de 403 con éxito</summary>'
            f'<ul class="mono-list">{items}</ul></details>'
        )

    if host.wordpress:
        wp = host.wordpress
        parts.append("<h4>WordPress (wpscan)</h4>")
        if wp.get("error"):
            parts.append(f'<p class="muted">wpscan no completó: {_e(wp["error"])}</p>')
        elif wp.get("raw"):
            caveat = (
                '<p class="muted">Se agotó el tiempo — salida parcial capturada antes del corte.</p>'
                if wp.get("timed_out") else ""
            )
            parts.append(caveat + f'<pre class="mono-block">{_e(wp["raw"][:4000])}</pre>')
        elif wp.get("timed_out"):
            parts.append('<p class="muted">wpscan se agotó por tiempo — sin resultados.</p>')
        else:
            parts.append('<p class="muted">Sin hallazgos relevantes en modo passive.</p>')

    parts.append("</div></details>")
    return "".join(parts)


# --------------------------------------------------------------- secciones

def _severity_counts_html(result: ScanResult) -> str:
    counts: dict[str, int] = {}
    for host in result.hosts.values():
        for finding in host.findings:
            counts[finding.severity.value] = counts.get(finding.severity.value, 0) + 1
    if not counts:
        return "<p>Sin hallazgos registrados.</p>"
    chips = "".join(
        f'<span class="chip sev-{sev}">{counts[sev]} {_e(sev)}</span>'
        for sev in _SEVERITY_ORDER if sev in counts
    )
    return f'<p class="sev-counts">{chips}</p>'


def _fix_first_table(result: ScanResult, limit: int = 10) -> str:
    """El centerpiece de la feature A: KEV primero, luego EPSS."""
    order = cve_intel.priority_order(result)[:limit]
    if not order:
        return ""
    rows = []
    for cve, intel in order:
        sev = cve_intel.related_severity(result, cve)
        rows.append(
            "<tr>"
            f"<td>{_e(cve)}</td><td>{_e(sev)}</td><td>{_epss_meter(intel.epss)}</td>"
            f"<td>{_kev_badge(intel) or 'no'}</td>"
            "</tr>"
        )
    return (
        '<h3>Arreglar primero</h3>'
        '<table class="priority"><thead><tr><th>CVE</th><th>Severidad</th>'
        '<th>EPSS</th><th>KEV</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table>'
    )


def _cve_priority_section(result: ScanResult) -> str:
    order = cve_intel.priority_order(result)
    if not order:
        return ""
    rows = []
    for cve, intel in order:
        sev = cve_intel.related_severity(result, cve)
        pct = f"{intel.percentile:.0%}" if intel.percentile is not None else "—"
        rows.append(
            "<tr>"
            f"<td>{_e(cve)}</td><td>{_epss_meter(intel.epss)}</td><td>{_e(pct)}</td>"
            f"<td>{_kev_badge(intel) or 'no'}</td><td>{_e(sev)}</td>"
            "</tr>"
        )
    return (
        '<h2 id="cve-priority">Priorización de CVEs (EPSS + CISA KEV)</h2>'
        '<table class="priority"><thead><tr><th>CVE</th><th>EPSS</th>'
        '<th>Percentil</th><th>KEV</th><th>Severidad</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table>'
    )


def _phase1_section(result: ScanResult) -> str:
    if not (result.whois_raw or result.dns_records or result.ip_addresses):
        return ""
    parts = ['<details class="phase" open><summary><h2>Fase 1 — Reconocimiento pasivo</h2></summary>']

    if result.whois_raw:
        parts.append(f'<h3>WHOIS</h3><pre class="mono-block">{_e(result.whois_raw)}</pre>')

    if result.dns_records:
        parts.append("<h3>Registros DNS</h3>")
        for rtype, recordset in result.dns_records.items():
            parts.append(f"<p><strong>{_e(rtype)}</strong></p>")
            if not recordset.values:
                parts.append('<p class="muted">(sin registros)</p>')
                continue
            items = []
            for value in recordset.values:
                note = recordset.annotations.get(value)
                suffix = f" → {_e(note)}" if note else ""
                items.append(f"<li><code>{_e(value)}</code>{suffix}</li>")
            parts.append(f'<ul class="mono-list">{"".join(items)}</ul>')

    if result.axfr_attempted:
        parts.append("<h3>AXFR (transferencia de zona)</h3>")
        if result.axfr_results:
            parts.append('<p class="badge sev-critical">ÉXITO — zona filtrada</p><ul>')
            for ns, records in result.axfr_results.items():
                parts.append(f"<li><code>{_e(ns)}</code> — {len(records)} registros</li>")
            parts.append("</ul>")
        else:
            parts.append('<p class="muted">Sin éxito contra ningún nameserver (configuración correcta).</p>')

    if result.ip_addresses:
        parts.append(f"<h3>IPs y geolocalización ({len(result.ip_addresses)})</h3>")
        for intel in result.ip_intel:
            hosting = (
                "Sí (hosting/datacenter)" if intel.is_hosting is True
                else "No (posible IP directa/residencial)" if intel.is_hosting is False
                else "sin determinar"
            )
            cdn = f' · CDN: <strong>{_e(intel.cdn_provider)}</strong>' if intel.cdn_provider else ""
            ptr = f' · PTR: <code>{_e(intel.ptr)}</code>' if intel.ptr else ""
            asn = ""
            if intel.asn:
                asn = f' · {_e(intel.asn)}' + (f' ({_e(intel.asn_org)})' if intel.asn_org else "")
            parts.append(f"<p><code>{_e(intel.ip)}</code> — {_e(hosting)}{cdn}{ptr}{asn}</p>")

    parts.append("</details>")
    return "".join(parts)


def _posture_table(result: ScanResult) -> str:
    root_host = result.hosts.get(result.target)
    sub_hosts = [result.hosts[h] for h in result.subdomains_alive if h in result.hosts]
    if not root_host or not sub_hosts:
        return ""
    rows = posture.build_comparison_table(root_host, sub_hosts)
    head = "".join(
        f"<th>{_e(col)}</th>" for col in
        ("Host", "Score", "HSTS", "CSP", "XFO", "Cookies", "WAF", "Vulns", "Exploits")
    )
    body_rows = []
    for row in rows:
        cells = [row["host"], row["score"], row["hsts"], row["csp"], row["xfo"],
                 row["cookies"], row["waf"], row["vulns"], row["exploits"]]
        body_rows.append("<tr>" + "".join(f"<td>{_e(c)}</td>" for c in cells) + "</tr>")
    return (
        '<h2>Comparación de postura de seguridad</h2>'
        f'<table class="posture"><thead><tr>{head}</tr></thead>'
        f'<tbody>{"".join(body_rows)}</tbody></table>'
    )


def _subdomains_section(result: ScanResult) -> str:
    if not result.subdomains_merged:
        return ""
    sources = "".join(
        f"<li>{_e(src)}: {len(names)}</li>" for src, names in result.subdomain_sources.items()
    )
    names = ", ".join(_e(n) for n in result.subdomains_merged)
    return (
        '<details class="phase"><summary><h2>Subdominios '
        f'({len(result.subdomains_merged)} únicos)</h2></summary>'
        f'<ul>{sources}</ul><p class="mono-block">{names}</p></details>'
    )


_HEAD_CSS = """
:root{
  --font-ui: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, "Noto Sans", sans-serif;
  --font-mono: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace;
  --bg:#ffffff; --surface:#f6f8fa; --text:#1b1f24; --muted:#59636e;
  --border:#d0d7de; --accent:#0969da;
  --crit:#b4232c; --crit-bg:#fdecea;
  --high:#d9480f; --high-bg:#fff1e6;
  --med:#92610a;  --med-bg:#fff8e1;
  --low:#1b6ec2;  --low-bg:#e7f1fb;
  --info:#5a6673; --info-bg:#eef1f4;
  --kev:#8b0000;  --ok:#2f9e44;
}
@media (prefers-color-scheme: dark){
  :root:not([data-theme="light"]){
    --bg:#0d1117; --surface:#161b22; --text:#e6edf3; --muted:#8b949e; --border:#30363d; --accent:#4493f8;
    --crit:#ff6b6e; --crit-bg:#3a1416;
    --high:#ff9158; --high-bg:#3a2210;
    --med:#e8c15a;  --med-bg:#352a0a;
    --low:#6cb6ff;  --low-bg:#102030;
    --info:#9aa4b2; --info-bg:#1b2129;
    --kev:#ff8a8a;  --ok:#5fd37c;
  }
}
:root[data-theme="dark"]{
  --bg:#0d1117; --surface:#161b22; --text:#e6edf3; --muted:#8b949e; --border:#30363d; --accent:#4493f8;
  --crit:#ff6b6e; --crit-bg:#3a1416;
  --high:#ff9158; --high-bg:#3a2210;
  --med:#e8c15a;  --med-bg:#352a0a;
  --low:#6cb6ff;  --low-bg:#102030;
  --info:#9aa4b2; --info-bg:#1b2129;
  --kev:#ff8a8a;  --ok:#5fd37c;
}
*{box-sizing:border-box}
body{
  background:var(--bg); color:var(--text); font-family:var(--font-ui);
  max-width:1000px; margin:0 auto; padding:16px 16px 64px; line-height:1.5;
}
code,.mono-block,.mono-list,pre{font-family:var(--font-mono)}
pre.mono-block{white-space:pre-wrap; word-break:break-word; background:var(--surface);
  border:1px solid var(--border); border-radius:6px; padding:12px; font-size:0.85em}
.mono-list{list-style:none; padding-left:0; font-size:0.9em}
.mono-list li{padding:2px 0; border-bottom:1px solid var(--border)}
h1{font-size:1.6em} h2{font-size:1.3em; border-bottom:1px solid var(--border); padding-bottom:4px}
h3{font-size:1.1em} h4{font-size:1em; color:var(--muted)}
a{color:var(--accent)}
.muted{color:var(--muted)}
table{border-collapse:collapse; width:100%; margin:8px 0 16px; font-size:0.9em}
th,td{border:1px solid var(--border); padding:6px 8px; text-align:left}
th{background:var(--surface)}
.badge{display:inline-block; padding:2px 7px; border-radius:10px; font-size:0.75em;
  font-weight:600; margin-right:4px; white-space:nowrap}
.sev-critical{color:#fff; background:var(--crit)}
.sev-high{color:#fff; background:var(--high)}
.sev-medium{color:#1b1f24; background:var(--med)}
.sev-low{color:#fff; background:var(--low)}
.sev-info{color:#fff; background:var(--info)}
.chip.sev-critical,.chip.sev-high,.chip.sev-medium,.chip.sev-low,.chip.sev-info{
  background:transparent; border:1px solid currentColor; color:var(--text)}
.badge.conf-certain{border:1px solid var(--border); background:var(--surface)}
.badge.conf-firm{border:1px solid var(--border); background:var(--surface); opacity:0.85}
.badge.conf-tentative{border:1px dashed var(--border); background:transparent; color:var(--muted)}
.badge.kev{color:#fff; background:var(--kev)}
.chip{display:inline-block; padding:2px 10px; border-radius:12px; font-size:0.8em; font-weight:600; margin-right:8px}
.score-good{background:var(--ok); color:#fff}
.score-mid{background:var(--med); color:#1b1f24}
.score-bad{background:var(--crit); color:#fff}
.epss{display:inline-flex; align-items:center; gap:6px}
.epss-bar{display:inline-block; width:60px; height:8px; background:var(--surface);
  border:1px solid var(--border); border-radius:4px; overflow:hidden}
.epss-fill{display:block; height:100%; background:linear-gradient(90deg, var(--ok), var(--crit))}
details.host{border:1px solid var(--border); border-radius:8px; margin:10px 0; padding:0; background:var(--surface)}
details.host > summary{cursor:pointer; padding:10px 14px; display:flex; align-items:center; gap:10px}
.host-name{font-weight:600}
.host-body{padding:0 14px 14px}
details.nested{margin:10px 0}
details.phase{margin:16px 0}
details.phase > summary{cursor:pointer}
details.phase > summary h2{display:inline}
ul.findings{list-style:none; padding-left:0}
.finding{border-left:3px solid var(--border); padding:6px 10px; margin:6px 0; background:var(--bg)}
.finding .detail{color:var(--muted); font-size:0.9em; margin-top:2px}
.finding .ref{font-size:0.85em; margin-top:2px}
.finding .finding-host{float:right; font-size:0.75em; color:var(--muted)}
.tag{display:inline-block; background:var(--surface); border:1px solid var(--border);
  border-radius:4px; padding:0 6px; font-size:0.75em; margin-left:4px}
.toolbar{position:sticky; top:0; background:var(--bg); padding:10px 0; border-bottom:1px solid var(--border);
  z-index:10; display:flex; gap:8px; flex-wrap:wrap; align-items:center}
.toolbar button{background:var(--surface); border:1px solid var(--border); color:var(--text);
  border-radius:6px; padding:4px 10px; cursor:pointer; font-size:0.85em}
.toolbar button.active{background:var(--accent); color:#fff; border-color:var(--accent)}
.toolbar input[type=search]{flex:1; min-width:160px; padding:5px 8px; border:1px solid var(--border);
  border-radius:6px; background:var(--bg); color:var(--text)}
.sev-counts .chip{margin-bottom:4px}
"""

_FOOTER_JS = """
(function(){
  var buttons = document.querySelectorAll('.toolbar [data-filter]');
  var search = document.getElementById('nxr-search');
  var active = new Set(['critical','high','medium','low','info']);

  function apply(){
    var q = (search && search.value || '').toLowerCase().trim();
    document.querySelectorAll('.finding').forEach(function(li){
      var sevOk = active.has(li.getAttribute('data-sev'));
      var textOk = !q || (li.getAttribute('data-text') || '').indexOf(q) !== -1;
      li.style.display = (sevOk && textOk) ? '' : 'none';
    });
  }

  buttons.forEach(function(btn){
    btn.addEventListener('click', function(){
      var sev = btn.getAttribute('data-filter');
      if (active.has(sev)) { active.delete(sev); btn.classList.remove('active'); }
      else { active.add(sev); btn.classList.add('active'); }
      apply();
    });
    btn.classList.add('active');
  });
  if (search) search.addEventListener('input', apply);

  var expandAll = document.getElementById('nxr-expand-all');
  var collapseAll = document.getElementById('nxr-collapse-all');
  if (expandAll) expandAll.addEventListener('click', function(){
    document.querySelectorAll('details.host').forEach(function(d){ d.open = true; });
  });
  if (collapseAll) collapseAll.addEventListener('click', function(){
    document.querySelectorAll('details.host').forEach(function(d){ d.open = false; });
  });
})();
"""


def to_html(result: ScanResult) -> str:
    badges = []
    if result.authenticated:
        badges.append('<span class="badge" title="cookies no incluidas en el reporte">autenticado</span>')
    if result.active_probes_used:
        badges.append('<span class="badge sev-high">--active-probes (detección, no explotación)</span>')
    badges_html = " ".join(badges)

    root_host = result.hosts.get(result.target)
    other_hosts = [h for name, h in result.hosts.items() if name != result.target]

    parts = [
        "<!doctype html><html lang=\"es\"><head><meta charset=\"utf-8\">",
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>Nexrecon — {_e(result.target)}</title>",
        f"<style>{_HEAD_CSS}</style></head><body>",
        f"<h1>Reporte de reconocimiento — {_e(result.target)}</h1>",
        f"<p>{badges_html}</p>" if badges_html else "",
        f"<p><strong>Inicio:</strong> {_e(result.started_at)} · "
        f"<strong>Fin:</strong> {_e(result.finished_at or 'en curso')} · "
        f"<strong>Modo:</strong> {_e(result.mode)}</p>",
        '<div class="toolbar">',
        "".join(
            f'<button data-filter="{sev}">{sev}</button>' for sev in _SEVERITY_ORDER
        ),
        '<input type="search" id="nxr-search" placeholder="Buscar en hallazgos…">',
        '<button id="nxr-expand-all" type="button">Expandir todo</button>',
        '<button id="nxr-collapse-all" type="button">Colapsar todo</button>',
        "</div>",
        "<h2>Resumen ejecutivo</h2>",
        _severity_counts_html(result),
        _fix_first_table(result),
        _cve_priority_section(result),
        _phase1_section(result),
        "<h2>Fase 2 — Reconocimiento activo</h2>",
    ]

    if root_host:
        parts.append(_host_section(root_host, result.cve_intel, open_=True))
    for host in other_hosts:
        parts.append(_host_section(host, result.cve_intel, open_=False))

    parts.append(_posture_table(result))
    parts.append(_subdomains_section(result))
    parts.append(f"<script>{_FOOTER_JS}</script>")
    parts.append("</body></html>")
    return "".join(p for p in parts if p)


def write_html(result: ScanResult, path: Path, secrets: list[str] | None = None) -> None:
    path.write_text(redact_text(to_html(result), secrets or []), encoding="utf-8")
