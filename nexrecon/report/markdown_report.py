"""Export a Markdown, legible y con jerarquía, igual que el reporte_final.md
del bash pero construido a partir de objetos estructurados en vez de ir
concatenando strings con \n a mano en cada punto del script.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path

from ..auth import redact_text
from ..models import SEVERITY_RANK, CveIntel, HostResult, ScanResult, Severity
from ..modules import cve_intel as cve_intel_mod
from ..modules import posture

_SEVERITY_ICON = {
    Severity.CRITICAL: "🔴",
    Severity.HIGH: "🟠",
    Severity.MEDIUM: "🟡",
    Severity.LOW: "🔵",
    Severity.INFO: "⚪",
}


def _host_section(host: HostResult, cve_intel: dict[str, CveIntel]) -> str:
    lines = [f"### {host.hostname}", ""]
    lines.append(f"**Score de postura:** {host.score}/100\n")

    if host.technologies:
        lines.append("**Tecnologías detectadas:**")
        for tech, version in host.technologies.items():
            lines.append(f"- {f'{tech} {version}'.strip()}")
        lines.append("")

    if host.waf:
        lines.append(f"**WAF detectado:** {host.waf}\n")

    if host.tls:
        days = host.tls.get("days_left")
        estado = (
            "⚠️ CADUCADO" if days is not None and days < 0
            else f"caduca en {days} día(s)" if days is not None else "sin fecha de caducidad"
        )
        firmado = " ⚠️ autofirmado" if host.tls.get("self_signed") else ""
        lines.append(f"**Certificado TLS:** {estado}{firmado}\n")

    if host.vulns:
        lines.append("**Vulnerabilidades por versión:**\n")
        for vuln in host.vulns:
            source_tag = f" `[{vuln.source.upper()}]`"
            cvss_tag = f" — CVSS: {vuln.cvss}" if vuln.cvss else ""
            # Prioridad (EPSS/KEV): un vuln.cve puede traer varios CVEs
            # separados por coma; se muestra la etiqueta del primero que
            # tengamos en cve_intel (normalmente coinciden en severidad).
            priority_tag = ""
            for cve_part in vuln.cve.split(","):
                intel = cve_intel.get(cve_part.strip().upper())
                if intel:
                    label = cve_intel_mod.priority_label(intel)
                    priority_tag = f" — {label}" if label else ""
                    break
            lines.append(f"- **{vuln.cve}**{source_tag} — {vuln.technology} {vuln.detected_version} "
                         f"(corregido en {vuln.fixed_in}){cvss_tag}{priority_tag}")
            if vuln.description:
                lines.append(f"  {vuln.description}")
            if vuln.reference:
                lines.append(f"  Ref: {vuln.reference}")
        lines.append("")

    if host.findings:
        lines.append("**Hallazgos:**\n")
        lines.append(
            "_Nota: \"Vulnerabilidades por versión\" (arriba) es exclusivamente "
            "VULN_DB; esta lista mezcla el resto de módulos (cabeceras, cookies, "
            "WAF, CORS, DNS/AXFR, fuzzing, descubrimiento de endpoints (incluye secretos "
            "filtrados en JS), descubrimiento de API, sondas activas (incluye open "
            "redirect/LFI), searchsploit, OSV.dev, subdomain takeover y nuclei si se usó "
            "--nuclei/--deep), "
            "identificados entre corchetes._\n"
        )
        for finding in sorted(host.findings,
                              key=lambda f: SEVERITY_RANK.get(f.severity, 9)):
            icon = _SEVERITY_ICON.get(finding.severity, "")
            module_tag = f" `[{finding.module}]`" if finding.module else ""
            lines.append(
                f"- {icon} **[{finding.severity.value.upper()}] {finding.title}**{module_tag} "
                f"_(confianza: {finding.confidence.value})_"
            )
            if finding.detail:
                lines.append(f"  {finding.detail}")
            if finding.reference:
                lines.append(f"  Ref: {finding.reference}")
            if finding.evidence:
                lines.append("  <details><summary>PoC (curl)</summary>\n")
                lines.append("  ```bash")
                lines.append(f"  {finding.evidence.as_curl()}")
                lines.append("  ```")
                if finding.evidence.response_snippet:
                    lines.append(
                        f"  Respuesta ({finding.evidence.response_status}): "
                        f"`{finding.evidence.response_snippet}`"
                    )
                lines.append("  </details>\n")
        lines.append("")

    if host.score_breakdown:
        lines.append("<details><summary>Desglose del score</summary>")
        lines.append("")
        for label, value in host.score_breakdown:
            lines.append(f"- {label}: {value:+d}")
        lines.append("")
        lines.append("</details>")
        lines.append("")

    if host.directories_clean:
        lines.append(f"**Directorios encontrados ({len(host.directories_clean)}):**")
        lines.append("```")
        for hit in host.directories_clean:
            lines.append(f"[{hit.status}] {hit.url}")
        lines.append("```\n")

    if host.endpoints:
        shown = host.endpoints[:100]
        lines.append(f"**Endpoints descubiertos ({len(host.endpoints)}):**")
        lines.append("```")
        for ep in shown:
            params = f"  params: {', '.join(ep.params)}" if ep.params else ""
            lines.append(f"[{ep.source}] {ep.method} {ep.url}{params}")
        if len(host.endpoints) > len(shown):
            lines.append(f"... ({len(host.endpoints) - len(shown)} más en el JSON)")
        lines.append("```\n")

    if host.forbidden_bypassed:
        lines.append("**Bypass de 403 con éxito:**")
        lines.append("```")
        for item in host.forbidden_bypassed:
            lines.append(f"[{item['status']}] {item['detail']}")
        lines.append("```\n")

    if host.wordpress:
        lines.append("**WordPress (wpscan):**\n")
        wp = host.wordpress
        if wp.get("error"):
            # Excluyente: si wpscan se autoabortó (p. ej. redirect) o falló,
            # eso manda aunque haya impreso algo de texto — no es un escaneo
            # real, por mucho que "raw" no esté vacío.
            lines.append(f"_wpscan no completó: {wp['error']}_\n")
        elif wp.get("raw"):
            if wp.get("timed_out"):
                lines.append("_wpscan se agotó por tiempo — esto es la salida parcial capturada "
                              "antes del corte, no un escaneo completo:_\n")
            lines.append("```")
            lines.append(wp["raw"][:4000])
            lines.append("```\n")
        elif wp.get("timed_out"):
            lines.append("_wpscan se agotó por tiempo antes de completar — sin resultados._\n")
        else:
            lines.append("_wpscan corrió correctamente, sin hallazgos relevantes en modo passive._\n")

    return "\n".join(lines)


def _executive_summary(result: ScanResult, limit: int = 5) -> list[str]:
    lines = ["## Resumen ejecutivo", ""]

    counts = Counter(
        finding.severity
        for host in result.hosts.values() for finding in host.findings
    )
    if not counts:
        lines += ["Sin hallazgos registrados.", "", "---", ""]
        return lines

    lines.append("Recuento: " + ", ".join(
        f"{counts[severity]} {severity.value}"
        for severity in sorted(counts, key=lambda s: SEVERITY_RANK[s])
    ))
    lines.append("")

    top = posture.top_findings(result, limit)
    if top:
        lines.append(f"**Top {len(top)} por gravedad:**")
        lines.append("")
        for hostname, finding in top:
            lines.append(f"- **[{finding.severity.value.upper()}] {finding.title}** — `{hostname}`")
        lines.append("")

    lines += ["---", ""]
    return lines


def _cve_priority_section(result: ScanResult) -> list[str]:
    """Tabla "arreglar primero": KEV (explotación activa confirmada)
    antes que nada, luego EPSS descendente. Es priorización, no severidad
    — un CVE puede salir aquí arriba con severidad MEDIUM si KEV lo marca
    como explotado, y eso es exactamente el punto."""
    if not result.cve_intel:
        return []

    lines = ["## Priorización de CVEs (EPSS + CISA KEV)", ""]
    lines.append("| CVE | EPSS | Percentil | KEV | Severidad |")
    lines.append("|---|---|---|---|---|")
    for cve, intel in cve_intel_mod.priority_order(result):
        epss_cell = f"{intel.epss:.1%}" if intel.epss is not None else "—"
        pct_cell = f"{intel.percentile:.0%}" if intel.percentile is not None else "—"
        kev_cell = "🔥 sí" + (" (ransomware)" if intel.kev_ransomware else "") if intel.kev else "no"
        sev_cell = cve_intel_mod.related_severity(result, cve)
        lines.append(f"| {cve} | {epss_cell} | {pct_cell} | {kev_cell} | {sev_cell} |")
    lines += ["", "---", ""]
    return lines


def to_markdown(result: ScanResult) -> str:
    parts = [
        f"# Reporte de reconocimiento — {result.target}",
        "",
        f"**Fecha de inicio:** {result.started_at}",
        f"**Fecha de fin:** {result.finished_at or 'en curso'}",
        f"**Modo:** {result.mode}",
    ]
    if result.active_probes_used:
        parts.append(
            "**Sondas activas (--active-probes):** sí — los hallazgos del módulo "
            "`active_probes` son señales de DETECCIÓN, nunca explotación confirmada; "
            "revisa manualmente cada uno antes de considerarlo un hallazgo real."
        )
    if result.authenticated:
        parts.append(
            "**Escaneo autenticado:** sí — cookies usadas: "
            + ", ".join(f"`{n}`" for n in result.cookie_names)
            + " (valores no incluidos en el reporte)"
        )
    parts += [
        "",
        "---",
        "",
    ]

    parts += _executive_summary(result)
    parts += _cve_priority_section(result)

    if result.whois_raw:
        parts += ["## Fase 1 — Reconocimiento pasivo", "", "### WHOIS", "```",
                   result.whois_raw, "```", ""]

    if result.dns_records:
        parts += ["### Registros DNS", ""]
        for rtype, recordset in result.dns_records.items():
            parts.append(f"**{rtype}**")
            if not recordset.values:
                parts.append("_(sin registros)_\n")
                continue
            for value in recordset.values:
                note = recordset.annotations.get(value)
                if note:
                    parts.append(f"- `{value}` → {note}")
                else:
                    parts.append(f"- `{value}`")
            parts.append("")

    if result.axfr_attempted:
        parts.append("**AXFR (transferencia de zona)**")
        parts.append("")
        if result.axfr_results:
            for ns, records in result.axfr_results.items():
                parts.append(f"- ⚠️ Éxito contra `{ns}` — {len(records)} registros filtrados")
            parts.append("")
            parts.append("```")
            for ns, records in result.axfr_results.items():
                parts.append(f"-- {ns} --")
                parts.extend(records[:200])
                if len(records) > 200:
                    parts.append(f"... ({len(records) - 200} registros más, omitidos por longitud)")
            parts.append("```")
        else:
            parts.append("- Sin éxito contra ningún nameserver (configuración correcta)")
        parts.append("")

    if result.ip_addresses:
        parts += ["### IPs y geolocalización", "",
                   f"IPs encontradas: {len(result.ip_addresses)}", "```",
                   "\n".join(result.ip_addresses), "```", ""]
        for intel in result.ip_intel:
            hosting_label = (
                "Sí (hosting/datacenter)" if intel.is_hosting is True
                else "No (posible IP directa/residencial/corporativa)" if intel.is_hosting is False
                else "sin determinar"
            )
            parts.append(f"**{intel.ip}**")
            parts.append(f"- Hosting/Datacenter: {hosting_label}")
            if intel.cdn_provider:
                parts.append(
                    f"- ⚠️ CDN/Proxy detectado: **{intel.cdn_provider}** — "
                    "la IP real del servidor de origen puede diferir de esta."
                )
            if intel.ptr:
                parts.append(f"- PTR (reverse DNS): `{intel.ptr}`")
            if intel.asn:
                org_note = f" — {intel.asn_org}" if intel.asn_org else ""
                parts.append(f"- ASN: {intel.asn}{org_note}")
            if intel.shodan_ports:
                parts.append(f"- Puertos (Shodan): {', '.join(map(str, intel.shodan_ports))}")
            if intel.shodan_cves:
                parts.append(f"- CVEs conocidas (Shodan): {', '.join(intel.shodan_cves)}")
            if intel.ipsort_summary:
                parts.append("")
                parts.append("```")
                parts.append(intel.ipsort_summary)
                parts.append("```")
            parts.append("")

    parts += ["---", "", "## Fase 2 — Reconocimiento activo", ""]
    for host in result.hosts.values():
        parts.append(_host_section(host, result.cve_intel))
        parts.append("---\n")

    # robots.txt pertenece al host raíz: va dentro de la Fase 2, no
    # detrás del bloque de subdominios.
    if result.robots_paths:
        parts += ["### robots.txt (dominio raíz)", "", "```",
                   "\n".join(result.robots_paths), "```", ""]

    if result.subdomains_merged:
        parts += ["---", "", "## Subdominios", "",
                   f"**Total únicos:** {len(result.subdomains_merged)}", ""]
        for source, names in result.subdomain_sources.items():
            parts.append(f"- {source}: {len(names)}")
        parts.append("")
        parts.append("```")
        parts.append("\n".join(result.subdomains_merged))
        parts.append("```\n")

    parts += ["---", "", "*Fin del reporte.*"]
    return "\n".join(parts)


def write_markdown(result: ScanResult, path: Path, secrets: list[str] | None = None) -> None:
    path.write_text(redact_text(to_markdown(result), secrets or []), encoding="utf-8")
