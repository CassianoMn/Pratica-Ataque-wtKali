#!/usr/bin/env python3
"""Detector defensivo de anomalias em logs de autenticação (Blue Team).

Identifica padrões de força bruta (múltiplas falhas na mesma conta),
password spraying (falhas distribuídas por múltiplas contas a partir da mesma
origem) e logins bem-sucedidos suspeitos logo após uma rajada de falhas.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")


FAILURE_STATUSES = {"failure", "failed", "fail"}
SUCCESS_STATUSES = {"success", "ok", "succeeded"}

MITIGATIONS_BY_SERVICE: dict[str, str] = {
    "ftp": (
        "Migrar para SFTP (chaves SSH) ou impor FTPS com TLS 1.2+, desativar login "
        "anônimo, limitar conexões por IP e aplicar jail Fail2Ban [vsftpd]."
    ),
    "web": (
        "Aplicar rate limiting por IP/conta, atraso progressivo (backoff), mensagens "
        "de erro genéricas, tokens anti-CSRF, hashing Argon2id/bcrypt e MFA."
    ),
    "smb": (
        "Desativar SMBv1, impor SMBv2+/v3 com assinatura obrigatória, bloquear sessões "
        "nulas (restrict anonymous = 2), restringir porta 445 via firewall e auditar auth_audit."
    ),
    "default": (
        "Aplicar bloqueio progressivo por origem, habilitar MFA, revisar logs de "
        "autenticação e bloquear o IP de origem temporariamente se não autorizado."
    ),
}


@dataclass(frozen=True)
class AuthEvent:
    """Representa um evento normalizado de tentativa de autenticação."""

    timestamp: datetime
    source_ip: str
    service: str
    username: str
    status: str
    detail: str = ""


@dataclass
class SecurityAlert:
    """Representa um alerta defensivo gerado pela correlação de eventos."""

    alert_type: str
    severity: str
    source_ip: str
    service: str
    window_start: datetime
    window_end: datetime
    attempt_count: int
    distinct_users: list[str] = field(default_factory=list)
    mitigation: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Converte o alerta para dicionário serializável em JSON."""
        return {
            "alert_type": self.alert_type,
            "severity": self.severity,
            "source_ip": self.source_ip,
            "service": self.service,
            "window_start": self.window_start.isoformat().replace("+00:00", "Z"),
            "window_end": self.window_end.isoformat().replace("+00:00", "Z"),
            "attempt_count": self.attempt_count,
            "distinct_users": list(self.distinct_users),
            "mitigation": self.mitigation,
        }


def _parse_timestamp(raw_value: str) -> datetime:
    """Converte timestamp ISO-8601 para datetime timezone-aware em UTC."""
    normalized = raw_value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _normalize_status(raw_status: str) -> str | None:
    """Normaliza o campo status para 'failure' ou 'success'."""
    status = raw_status.strip().lower()
    if status in FAILURE_STATUSES:
        return "failure"
    if status in SUCCESS_STATUSES:
        return "success"
    return None


def _get_mitigation(service: str, alert_type: str) -> str:
    """Retorna recomendação defensiva específica para o serviço e tipo de alerta."""
    base = MITIGATIONS_BY_SERVICE.get(service, MITIGATIONS_BY_SERVICE["default"])
    if alert_type == "SUSPICIOUS_SUCCESS_AFTER_FAILURES":
        return (
            "AÇÃO IMEDIATA: revogar sessões ativas da conta afetada, redefinir a "
            f"credencial e bloquear a origem caso não autorizada. {base}"
        )
    if alert_type == "PASSWORD_SPRAYING":
        return (
            "Correlacionar falhas por endereço IP (lockout apenas por usuário não "
            f"detém password spraying). {base}"
        )
    return base


def load_events(path: Path) -> tuple[list[AuthEvent], int]:
    """Carrega eventos de um arquivo JSON Lines (.jsonl) em ordem cronológica.

    Retorna uma tupla ``(eventos_validos, linhas_ignoradas)``.
    """
    events: list[AuthEvent] = []
    skipped_lines = 0

    with path.open("r", encoding="utf-8-sig") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line:
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                skipped_lines += 1
                continue

            if not isinstance(payload, dict):
                skipped_lines += 1
                continue

            required = ("timestamp", "source_ip", "service", "username", "status")
            if any(not isinstance(payload.get(k), str) or not payload.get(k, "").strip() for k in required):
                skipped_lines += 1
                continue

            status = _normalize_status(payload["status"])
            if status is None:
                skipped_lines += 1
                continue

            try:
                ts = _parse_timestamp(payload["timestamp"])
            except ValueError:
                skipped_lines += 1
                continue

            detail = payload.get("detail", "")
            events.append(
                AuthEvent(
                    timestamp=ts,
                    source_ip=payload["source_ip"].strip(),
                    service=payload["service"].strip().lower(),
                    username=payload["username"].strip(),
                    status=status,
                    detail=str(detail).strip() if detail is not None else "",
                )
            )

    events.sort(key=lambda item: item.timestamp)
    return events, skipped_lines


def analyze_events(
    events: list[AuthEvent],
    window_minutes: int = 5,
    brute_threshold: int = 5,
    spray_user_threshold: int = 4,
    skipped_lines: int = 0,
) -> dict[str, Any]:
    """Executa detecção em janela deslizante sobre uma lista de AuthEvent."""
    if window_minutes < 1:
        raise ValueError("window_minutes deve ser >= 1")
    if brute_threshold < 1:
        raise ValueError("brute_threshold deve ser >= 1")
    if spray_user_threshold < 1:
        raise ValueError("spray_user_threshold deve ser >= 1")

    ordered = sorted(events, key=lambda item: item.timestamp)
    window = timedelta(minutes=window_minutes)

    brute_queues: dict[tuple[str, str, str], deque[AuthEvent]] = defaultdict(deque)
    spray_queues: dict[tuple[str, str], deque[AuthEvent]] = defaultdict(deque)

    active_brute: dict[tuple[str, str, str], SecurityAlert] = {}
    active_spray: dict[tuple[str, str], SecurityAlert] = {}
    last_burst_by_origin: dict[tuple[str, str], datetime] = {}

    alerts: list[SecurityAlert] = []
    total_failures = 0
    total_successes = 0
    services_observed: set[str] = set()

    for event in ordered:
        services_observed.add(event.service)
        origin_key = (event.source_ip, event.service)
        user_key = (event.source_ip, event.service, event.username)

        if event.status == "failure":
            total_failures += 1

            # 1. Detecção de força bruta vertical: muitas falhas no mesmo usuário
            bq = brute_queues[user_key]
            while bq and (event.timestamp - bq[0].timestamp) > window:
                bq.popleft()
            if user_key in active_brute and (event.timestamp - active_brute[user_key].window_end) > window:
                del active_brute[user_key]

            bq.append(event)
            if len(bq) >= brute_threshold:
                if user_key in active_brute:
                    alert = active_brute[user_key]
                    alert.attempt_count += 1
                    alert.window_end = event.timestamp
                else:
                    alert = SecurityAlert(
                        alert_type="BRUTE_FORCE",
                        severity="ALTA",
                        source_ip=event.source_ip,
                        service=event.service,
                        window_start=bq[0].timestamp,
                        window_end=event.timestamp,
                        attempt_count=len(bq),
                        distinct_users=[event.username],
                        mitigation=_get_mitigation(event.service, "BRUTE_FORCE"),
                    )
                    active_brute[user_key] = alert
                    alerts.append(alert)
                last_burst_by_origin[origin_key] = event.timestamp

            # 2. Detecção de password spraying horizontal: múltiplos usuários distintos
            sq = spray_queues[origin_key]
            while sq and (event.timestamp - sq[0].timestamp) > window:
                sq.popleft()
            if origin_key in active_spray and (event.timestamp - active_spray[origin_key].window_end) > window:
                del active_spray[origin_key]

            sq.append(event)
            distinct_in_window = sorted({item.username for item in sq})
            if len(distinct_in_window) >= spray_user_threshold:
                if origin_key in active_spray:
                    alert = active_spray[origin_key]
                    alert.attempt_count += 1
                    alert.window_end = event.timestamp
                    alert.distinct_users = sorted(set(alert.distinct_users) | set(distinct_in_window))
                else:
                    alert = SecurityAlert(
                        alert_type="PASSWORD_SPRAYING",
                        severity="ALTA",
                        source_ip=event.source_ip,
                        service=event.service,
                        window_start=sq[0].timestamp,
                        window_end=event.timestamp,
                        attempt_count=len(sq),
                        distinct_users=distinct_in_window,
                        mitigation=_get_mitigation(event.service, "PASSWORD_SPRAYING"),
                    )
                    active_spray[origin_key] = alert
                    alerts.append(alert)
                last_burst_by_origin[origin_key] = event.timestamp

        elif event.status == "success":
            total_successes += 1
            last_burst_ts = last_burst_by_origin.get(origin_key)
            if last_burst_ts is not None and (event.timestamp - last_burst_ts) <= window:
                alerts.append(
                    SecurityAlert(
                        alert_type="SUSPICIOUS_SUCCESS_AFTER_FAILURES",
                        severity="CRITICA",
                        source_ip=event.source_ip,
                        service=event.service,
                        window_start=last_burst_ts,
                        window_end=event.timestamp,
                        attempt_count=1,
                        distinct_users=[event.username],
                        mitigation=_get_mitigation(
                            event.service, "SUSPICIOUS_SUCCESS_AFTER_FAILURES"
                        ),
                    )
                )

    severity_rank = {"CRITICA": 0, "ALTA": 1, "MEDIA": 2}
    alerts.sort(key=lambda a: (severity_rank.get(a.severity, 9), a.window_start))

    alerts_by_type: dict[str, int] = defaultdict(int)
    for alert in alerts:
        alerts_by_type[alert.alert_type] += 1

    return {
        "summary": {
            "total_events": len(ordered),
            "skipped_lines": skipped_lines,
            "total_failures": total_failures,
            "total_successes": total_successes,
            "total_alerts": len(alerts),
            "alerts_by_type": dict(sorted(alerts_by_type.items())),
            "services_observed": sorted(services_observed),
            "parameters": {
                "window_minutes": window_minutes,
                "brute_threshold": brute_threshold,
                "spray_user_threshold": spray_user_threshold,
            },
        },
        "alerts": [alert.to_dict() for alert in alerts],
    }


def format_text(report: dict[str, Any]) -> str:
    """Formata o relatório de detecção em texto simples legível no terminal."""
    summary = report["summary"]
    lines = [
        "=== Relatório Defensivo de Logs de Autenticação ===",
        f"Eventos analisados: {summary['total_events']} "
        f"(falhas: {summary['total_failures']}, sucessos: {summary['total_successes']}, "
        f"linhas ignoradas: {summary['skipped_lines']})",
        f"Serviços observados: {', '.join(summary['services_observed']) or 'nenhum'}",
        f"Total de alertas: {summary['total_alerts']}",
        "",
    ]
    if not report["alerts"]:
        lines.append("Nenhuma anomalia detectada pelos limiares configurados.")
        return "\n".join(lines)

    for idx, alert in enumerate(report["alerts"], start=1):
        users = ", ".join(alert["distinct_users"])
        lines.extend(
            [
                f"[{idx}] {alert['severity']} | {alert['alert_type']} | "
                f"Serviço: {alert['service'].upper()} | Origem: {alert['source_ip']}",
                f"    Janela: {alert['window_start']} -> {alert['window_end']} | "
                f"Eventos na detecção: {alert['attempt_count']}",
                f"    Usuários envolvidos ({len(alert['distinct_users'])}): {users}",
                f"    Mitigação: {alert['mitigation']}",
                "",
            ]
        )
    return "\n".join(lines).rstrip()


def format_markdown(report: dict[str, Any]) -> str:
    """Formata o relatório de detecção em Markdown para documentação e incidentes."""
    summary = report["summary"]
    lines = [
        "# Relatório Defensivo de Análise de Logs de Autenticação",
        "",
        "## Resumo Executivo",
        "",
        f"- **Eventos analisados**: {summary['total_events']}",
        f"- **Falhas de autenticação**: {summary['total_failures']}",
        f"- **Sucessos de autenticação**: {summary['total_successes']}",
        f"- **Linhas ignoradas/malformadas**: {summary['skipped_lines']}",
        f"- **Serviços observados**: {', '.join(summary['services_observed']) or 'nenhum'}",
        f"- **Alertas gerados**: {summary['total_alerts']}",
        "",
        "## Alertas Detectados",
        "",
    ]

    if not report["alerts"]:
        lines.append("Nenhuma anomalia detectada para os limiares configurados.")
        return "\n".join(lines)

    lines.extend(
        [
            "| Severidade | Tipo | Serviço | IP de Origem | Contas Envolvidas | Eventos | Janela (UTC) |",
            "| :--- | :--- | :--- | :--- | :--- | :---: | :--- |",
        ]
    )
    for alert in report["alerts"]:
        users = ", ".join(f"`{u}`" for u in alert["distinct_users"])
        lines.append(
            f"| **{alert['severity']}** | `{alert['alert_type']}` | "
            f"`{alert['service']}` | `{alert['source_ip']}` | {users} | "
            f"{alert['attempt_count']} | {alert['window_start']} - {alert['window_end']} |"
        )

    lines.extend(["", "## Recomendações de Mitigação por Alerta", ""])
    for idx, alert in enumerate(report["alerts"], start=1):
        lines.append(
            f"{idx}. **[{alert['severity']}] {alert['alert_type']} ({alert['service'].upper()} — "
            f"{alert['source_ip']})**: {alert['mitigation']}"
        )

    return "\n".join(lines)


def format_json(report: dict[str, Any]) -> str:
    """Formata o relatório completo em JSON indentado."""
    return json.dumps(report, indent=2, ensure_ascii=False)


def build_parser() -> argparse.ArgumentParser:
    """Cria o parser de linha de comando."""
    parser = argparse.ArgumentParser(
        description=(
            "Analisador defensivo de logs de autenticação (JSONL) para detecção "
            "de força bruta, password spraying e sucesso suspeito pós-falhas."
        )
    )
    parser.add_argument(
        "--input",
        required=True,
        type=Path,
        help="Caminho para o arquivo de eventos em formato JSON Lines (.jsonl).",
    )
    parser.add_argument(
        "--format",
        choices=("text", "markdown", "json"),
        default="text",
        help="Formato de saída do relatório (padrão: text).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Arquivo opcional para salvar o relatório gerado.",
    )
    parser.add_argument(
        "--window-minutes",
        type=int,
        default=5,
        help="Tamanho da janela deslizante em minutos (padrão: 5).",
    )
    parser.add_argument(
        "--brute-threshold",
        type=int,
        default=5,
        help="Quantidade mínima de falhas por (IP, serviço, usuário) para BRUTE_FORCE (padrão: 5).",
    )
    parser.add_argument(
        "--spray-user-threshold",
        type=int,
        default=4,
        help="Quantidade mínima de usuários distintos por (IP, serviço) para PASSWORD_SPRAYING (padrão: 4).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Ponto de entrada CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.input.is_file():
        print(f"Erro: arquivo de entrada não encontrado: {args.input}", file=sys.stderr)
        return 1

    try:
        events, skipped = load_events(args.input)
        report = analyze_events(
            events,
            window_minutes=args.window_minutes,
            brute_threshold=args.brute_threshold,
            spray_user_threshold=args.spray_user_threshold,
            skipped_lines=skipped,
        )
    except ValueError as exc:
        print(f"Erro nos parâmetros de análise: {exc}", file=sys.stderr)
        return 1

    formatters = {
        "text": format_text,
        "markdown": format_markdown,
        "json": format_json,
    }
    rendered = formatters[args.format](report)

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
