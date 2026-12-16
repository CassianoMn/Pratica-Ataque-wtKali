#!/usr/bin/env python3
"""Detector defensivo de anomalias em logs de autenticação (Blue Team).

Identifica força bruta, password spraying e acessos bem-sucedidos logo após
rajadas de falhas em arquivos JSON Lines (.jsonl).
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

ALERT_BRUTE_FORCE = "BRUTE_FORCE"
ALERT_PASSWORD_SPRAYING = "PASSWORD_SPRAYING"
ALERT_SUSPICIOUS_SUCCESS = "SUSPICIOUS_SUCCESS_AFTER_FAILURES"

SEVERITY_CRITICAL = "CRITICA"
SEVERITY_HIGH = "ALTA"
SEVERITY_RANK = {SEVERITY_CRITICAL: 0, SEVERITY_HIGH: 1, "MEDIA": 2}

REQUIRED_FIELDS = ("timestamp", "source_ip", "service", "username", "status")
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
    timestamp: datetime
    source_ip: str
    service: str
    username: str
    status: str
    detail: str = ""


@dataclass
class SecurityAlert:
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
        return {
            "alert_type": self.alert_type,
            "severity": self.severity,
            "source_ip": self.source_ip,
            "service": self.service,
            "window_start": _format_utc(self.window_start),
            "window_end": _format_utc(self.window_end),
            "attempt_count": self.attempt_count,
            "distinct_users": list(self.distinct_users),
            "mitigation": self.mitigation,
        }


def _configure_stdout() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def _format_utc(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def _parse_timestamp(raw_value: str) -> datetime:
    normalized = raw_value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _normalize_status(raw_status: str) -> str | None:
    status = raw_status.strip().lower()
    if status in FAILURE_STATUSES:
        return "failure"
    if status in SUCCESS_STATUSES:
        return "success"
    return None


def _get_mitigation(service: str, alert_type: str) -> str:
    base = MITIGATIONS_BY_SERVICE.get(service, MITIGATIONS_BY_SERVICE["default"])
    if alert_type == ALERT_SUSPICIOUS_SUCCESS:
        return (
            "AÇÃO IMEDIATA: revogar sessões ativas da conta afetada, redefinir a "
            f"credencial e bloquear a origem caso não autorizada. {base}"
        )
    if alert_type == ALERT_PASSWORD_SPRAYING:
        return (
            "Correlacionar falhas por endereço IP (lockout apenas por usuário não "
            f"detém password spraying). {base}"
        )
    return base


def _parse_event(raw_line: str) -> AuthEvent | None:
    try:
        payload = json.loads(raw_line)
    except json.JSONDecodeError:
        return None

    if not isinstance(payload, dict):
        return None

    if any(not isinstance(payload.get(k), str) or not payload.get(k, "").strip() for k in REQUIRED_FIELDS):
        return None

    status = _normalize_status(payload["status"])
    if status is None:
        return None

    try:
        timestamp = _parse_timestamp(payload["timestamp"])
    except ValueError:
        return None

    detail = payload.get("detail", "")
    return AuthEvent(
        timestamp=timestamp,
        source_ip=payload["source_ip"].strip(),
        service=payload["service"].strip().lower(),
        username=payload["username"].strip(),
        status=status,
        detail=str(detail).strip() if detail is not None else "",
    )


def load_events(path: Path) -> tuple[list[AuthEvent], int]:
    """Lê eventos de um arquivo .jsonl e devolve (eventos_ordenados, linhas_ignoradas)."""
    events: list[AuthEvent] = []
    skipped_lines = 0

    with path.open("r", encoding="utf-8-sig") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line:
                continue
            event = _parse_event(line)
            if event is None:
                skipped_lines += 1
            else:
                events.append(event)

    events.sort(key=lambda item: item.timestamp)
    return events, skipped_lines


class _AlertTracker:
    """Correlaciona janelas deslizantes de falhas e sucessos suspeitos."""

    def __init__(
        self,
        window: timedelta,
        brute_threshold: int,
        spray_user_threshold: int,
    ) -> None:
        self.window = window
        self.brute_threshold = brute_threshold
        self.spray_user_threshold = spray_user_threshold
        self.brute_queues: dict[tuple[str, str, str], deque[AuthEvent]] = defaultdict(deque)
        self.spray_queues: dict[tuple[str, str], deque[AuthEvent]] = defaultdict(deque)
        self.active_brute: dict[tuple[str, str, str], SecurityAlert] = {}
        self.active_spray: dict[tuple[str, str], SecurityAlert] = {}
        self.last_burst_by_origin: dict[tuple[str, str], datetime] = {}
        self.alerts: list[SecurityAlert] = []

    def _evict_expired(
        self,
        queue: deque[AuthEvent],
        active_alerts: dict[Any, SecurityAlert],
        key: Any,
        now: datetime,
    ) -> None:
        while queue and (now - queue[0].timestamp) > self.window:
            queue.popleft()
        if key in active_alerts and (now - active_alerts[key].window_end) > self.window:
            del active_alerts[key]

    def _record_burst_alert(
        self,
        active_alerts: dict[Any, SecurityAlert],
        key: Any,
        alert_type: str,
        event: AuthEvent,
        window_start: datetime,
        initial_count: int,
        users: list[str],
    ) -> None:
        if key in active_alerts:
            alert = active_alerts[key]
            alert.attempt_count += 1
            alert.window_end = event.timestamp
            alert.distinct_users = sorted(set(alert.distinct_users) | set(users))
        else:
            alert = SecurityAlert(
                alert_type=alert_type,
                severity=SEVERITY_HIGH,
                source_ip=event.source_ip,
                service=event.service,
                window_start=window_start,
                window_end=event.timestamp,
                attempt_count=initial_count,
                distinct_users=users,
                mitigation=_get_mitigation(event.service, alert_type),
            )
            active_alerts[key] = alert
            self.alerts.append(alert)
        self.last_burst_by_origin[(event.source_ip, event.service)] = event.timestamp

    def process_failure(self, event: AuthEvent) -> None:
        origin_key = (event.source_ip, event.service)
        user_key = (event.source_ip, event.service, event.username)

        brute_queue = self.brute_queues[user_key]
        self._evict_expired(brute_queue, self.active_brute, user_key, event.timestamp)
        brute_queue.append(event)
        if len(brute_queue) >= self.brute_threshold:
            self._record_burst_alert(
                self.active_brute,
                user_key,
                ALERT_BRUTE_FORCE,
                event,
                brute_queue[0].timestamp,
                len(brute_queue),
                [event.username],
            )

        spray_queue = self.spray_queues[origin_key]
        self._evict_expired(spray_queue, self.active_spray, origin_key, event.timestamp)
        spray_queue.append(event)
        distinct_users = sorted({item.username for item in spray_queue})
        if len(distinct_users) >= self.spray_user_threshold:
            self._record_burst_alert(
                self.active_spray,
                origin_key,
                ALERT_PASSWORD_SPRAYING,
                event,
                spray_queue[0].timestamp,
                len(spray_queue),
                distinct_users,
            )

    def process_success(self, event: AuthEvent) -> None:
        origin_key = (event.source_ip, event.service)
        last_burst_ts = self.last_burst_by_origin.get(origin_key)
        if last_burst_ts is not None and (event.timestamp - last_burst_ts) <= self.window:
            self.alerts.append(
                SecurityAlert(
                    alert_type=ALERT_SUSPICIOUS_SUCCESS,
                    severity=SEVERITY_CRITICAL,
                    source_ip=event.source_ip,
                    service=event.service,
                    window_start=last_burst_ts,
                    window_end=event.timestamp,
                    attempt_count=1,
                    distinct_users=[event.username],
                    mitigation=_get_mitigation(event.service, ALERT_SUSPICIOUS_SUCCESS),
                )
            )


def analyze_events(
    events: list[AuthEvent],
    window_minutes: int = 5,
    brute_threshold: int = 5,
    spray_user_threshold: int = 4,
    skipped_lines: int = 0,
) -> dict[str, Any]:
    """Executa detecção em janela deslizante sobre eventos de autenticação."""
    if window_minutes < 1 or brute_threshold < 1 or spray_user_threshold < 1:
        raise ValueError("Limiares e janela devem ser >= 1")

    ordered = sorted(events, key=lambda item: item.timestamp)
    tracker = _AlertTracker(
        window=timedelta(minutes=window_minutes),
        brute_threshold=brute_threshold,
        spray_user_threshold=spray_user_threshold,
    )

    total_failures = 0
    total_successes = 0
    services_observed: set[str] = set()

    for event in ordered:
        services_observed.add(event.service)
        if event.status == "failure":
            total_failures += 1
            tracker.process_failure(event)
        elif event.status == "success":
            total_successes += 1
            tracker.process_success(event)

    tracker.alerts.sort(key=lambda a: (SEVERITY_RANK.get(a.severity, 9), a.window_start))
    alerts_by_type: dict[str, int] = defaultdict(int)
    for alert in tracker.alerts:
        alerts_by_type[alert.alert_type] += 1

    return {
        "summary": {
            "total_events": len(ordered),
            "skipped_lines": skipped_lines,
            "total_failures": total_failures,
            "total_successes": total_successes,
            "total_alerts": len(tracker.alerts),
            "alerts_by_type": dict(sorted(alerts_by_type.items())),
            "services_observed": sorted(services_observed),
            "parameters": {
                "window_minutes": window_minutes,
                "brute_threshold": brute_threshold,
                "spray_user_threshold": spray_user_threshold,
            },
        },
        "alerts": [alert.to_dict() for alert in tracker.alerts],
    }


def format_text(report: dict[str, Any]) -> str:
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
    return json.dumps(report, indent=2, ensure_ascii=False)


def build_parser() -> argparse.ArgumentParser:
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
    _configure_stdout()
    args = build_parser().parse_args(argv)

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
