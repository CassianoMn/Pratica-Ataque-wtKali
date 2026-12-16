#!/usr/bin/env python3
"""Auditor defensivo de políticas de senha alinhado às diretrizes NIST SP 800-63B."""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any

MIN_LENGTH = 8
RECOMMENDED_LENGTH = 12
MIN_USERNAME_LEN = 3
SEQUENCE_WINDOW = 4
MIN_ENTROPY_WEAK = 38.0
MIN_ENTROPY_MODERATE = 45.0
MIN_ENTROPY_STRONG = 60.0

TRIVIAL_SEQUENCES = (
    "0123456789",
    "9876543210",
    "abcdefghijklmnopqrstuvwxyz",
    "zyxwvutsrqponmlkjihgfedcba",
    "qwertyuiop",
    "poiuytrewq",
    "asdfghjkl",
    "lkjhgfdsa",
    "zxcvbnm",
    "mnbvcxz",
)

DEMO_CASES: list[tuple[str, str, str]] = [
    ("Cenário 1 — Senha presente na denylist", "operador", "123456"),
    ("Cenário 2 — Senha contendo o nome de usuário", "operador", "Operador2026!"),
    ("Cenário 3 — Senha moderada abaixo de 12 caracteres", "analista", "Segredo#26"),
    ("Cenário 4 — Passphrase longa recomendada", "analista", "Caminhada!Serra#Azul2026"),
]


def _configure_stdout() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def mask_password(password: str) -> str:
    """Mascara a senha para nunca expor o segredo completo nos relatórios."""
    if not password:
        return ""
    if len(password) <= 2:
        return "*" * len(password)
    if len(password) <= 5:
        return f"{password[0]}***"
    return f"{password[0]}***{password[-1]}"


def load_denylist(path: Path | None) -> set[str]:
    if path is None:
        return set()
    entries: set[str] = set()
    with path.open("r", encoding="utf-8-sig") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            entries.add(line.lower())
    return entries


def calculate_entropy_bits(password: str) -> float:
    if not password:
        return 0.0

    classes = set()
    for ch in password:
        if not ch.isascii():
            classes.add("unicode")
        elif ch.islower():
            classes.add("lower")
        elif ch.isupper():
            classes.add("upper")
        elif ch.isdigit():
            classes.add("digit")
        else:
            classes.add("symbol")

    pool_sizes = {
        "lower": 26,
        "upper": 26,
        "digit": 10,
        "symbol": 32,
        "unicode": 64,
    }
    pool = sum(pool_sizes[item] for item in classes)
    if pool == 0:
        return 0.0
    return round(len(password) * math.log2(pool), 2)


def has_trivial_sequence(password: str) -> bool:
    lowered = password.lower()
    for index in range(len(lowered) - (SEQUENCE_WINDOW - 1)):
        chunk = lowered[index : index + SEQUENCE_WINDOW]
        if len(set(chunk)) == 1:
            return True
        if any(chunk in seq for seq in TRIVIAL_SEQUENCES):
            return True
    return False


def _classify_password(
    length: int,
    entropy_bits: float,
    compliant_nist_min: bool,
    has_trivial: bool,
    has_issues: bool,
) -> str:
    if not compliant_nist_min or entropy_bits < MIN_ENTROPY_WEAK or (has_trivial and length < RECOMMENDED_LENGTH):
        return "FRACA"
    if length >= RECOMMENDED_LENGTH and entropy_bits >= MIN_ENTROPY_STRONG and not has_trivial and not has_issues:
        return "FORTE"
    return "MODERADA"


def evaluate_password(
    password: str,
    username: str | None = None,
    denylist: set[str] | None = None,
) -> dict[str, Any]:
    """Avalia a senha candidata segundo diretrizes da NIST SP 800-63B."""
    blocked_terms = denylist or set()
    issues: list[str] = []
    recommendations: list[str] = []

    length = len(password)
    entropy_bits = calculate_entropy_bits(password)
    in_denylist = password.lower() in blocked_terms
    has_trivial = has_trivial_sequence(password)
    clean_user = (username or "").strip().lower()
    contains_username = bool(len(clean_user) >= MIN_USERNAME_LEN and clean_user in password.lower())

    if length < MIN_LENGTH:
        issues.append(
            f"Comprimento abaixo do mínimo absoluto de {MIN_LENGTH} caracteres (NIST SP 800-63B)."
        )
        recommendations.append(
            f"Exija no mínimo {MIN_LENGTH} caracteres (idealmente {RECOMMENDED_LENGTH}+ em formato de passphrase)."
        )
    elif length < RECOMMENDED_LENGTH:
        recommendations.append(
            f"Recomenda-se ampliar para {RECOMMENDED_LENGTH}+ caracteres (passphrase) para maior resistência."
        )

    if in_denylist:
        issues.append("Senha presente na lista de termos comuns/bloqueados (denylist).")
        recommendations.append(
            "Bloqueie senhas comuns ou vazadas no momento do cadastro e da redefinição."
        )

    if contains_username:
        issues.append("A senha contém o próprio nome de usuário.")
        recommendations.append(
            "Impeça o uso do identificador da conta ou palavras contextuais na senha."
        )

    if has_trivial:
        issues.append(
            "Contém sequência previsível (numérica/teclado/alfabética) ou repetição de caracteres."
        )
        recommendations.append("Evite sequências simples e repetições consecutivas.")

    if entropy_bits < MIN_ENTROPY_MODERATE:
        issues.append("Entropia estimada baixa para resistir a tentativas automatizadas.")
        if not recommendations:
            recommendations.append(
                "Aumente o comprimento da passphrase e combine classes de caracteres distintas."
            )

    compliant_nist_min = (length >= MIN_LENGTH) and (not in_denylist) and (not contains_username)
    classification = _classify_password(
        length=length,
        entropy_bits=entropy_bits,
        compliant_nist_min=compliant_nist_min,
        has_trivial=has_trivial,
        has_issues=bool(issues),
    )

    return {
        "masked_password": mask_password(password),
        "username": username or "",
        "length": length,
        "entropy_bits": entropy_bits,
        "compliant_nist_min": compliant_nist_min,
        "classification": classification,
        "issues": issues,
        "recommendations": recommendations,
    }


def format_text(results: list[dict[str, Any]]) -> str:
    lines = ["=== Auditoria Defensiva de Política de Senha (NIST SP 800-63B) ===", ""]
    for item in results:
        label = item.get("scenario") or f"Conta: {item['username'] or '(não informada)'}"
        status_nist = "SIM" if item["compliant_nist_min"] else "NÃO"
        lines.extend(
            [
                f"• {label}",
                f"  Senha mascarada: {item['masked_password']} | Comprimento: {item['length']} | "
                f"Entropia est.: {item['entropy_bits']} bits",
                f"  Classificação: {item['classification']} | Conforme mínimo NIST: {status_nist}",
            ]
        )
        if item["issues"]:
            lines.append("  Pontos críticos:")
            for issue in item["issues"]:
                lines.append(f"    - {issue}")
        if item["recommendations"]:
            lines.append("  Recomendações:")
            for rec in item["recommendations"]:
                lines.append(f"    - {rec}")
        lines.append("")
    return "\n".join(lines).rstrip()


def format_json(results: list[dict[str, Any]]) -> str:
    return json.dumps({"results": results}, indent=2, ensure_ascii=False)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Auditor defensivo de políticas de senha baseado na NIST SP 800-63B "
            "(sem exposição de senhas em texto claro)."
        )
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--password", type=str, help="Senha candidata a ser avaliada.")
    mode.add_argument(
        "--demo",
        action="store_true",
        help="Executa cenários sintéticos didáticos de avaliação de política.",
    )
    parser.add_argument(
        "--username",
        type=str,
        default="",
        help="Nome de usuário associado (usado para detectar inclusão contextual).",
    )
    parser.add_argument(
        "--denylist",
        type=Path,
        default=None,
        help="Arquivo opcional com lista de senhas bloqueadas (uma por linha).",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Formato de saída (padrão: text).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Arquivo opcional para gravar o relatório.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    _configure_stdout()
    args = build_parser().parse_args(argv)

    if args.denylist is not None and not args.denylist.is_file():
        print(f"Erro: arquivo denylist não encontrado: {args.denylist}", file=sys.stderr)
        return 1

    denylist = load_denylist(args.denylist)
    if args.demo:
        results = []
        for scenario_name, user, pwd in DEMO_CASES:
            evaluation = evaluate_password(pwd, username=user, denylist=denylist)
            evaluation["scenario"] = scenario_name
            results.append(evaluation)
    else:
        results = [evaluate_password(args.password, username=args.username, denylist=denylist)]

    rendered = format_json(results) if args.format == "json" else format_text(results)

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
