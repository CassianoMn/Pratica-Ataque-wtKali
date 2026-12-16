# Prática de Segurança em Autenticação — Curso de Cibersegurança (DIO)

![Curso](https://img.shields.io/badge/DIO-Ciberseguran%C3%A7a-0f172a)
![Foco](https://img.shields.io/badge/Foco-Conceitual%20%26%20Blue%20Team-1d4ed8)
![Python](https://img.shields.io/badge/Python-3.12%20Stdlib-0f766e)

Repositório desenvolvido como entrega prática do **curso de Cibersegurança da DIO (Digital Innovation One)**. O projeto reúne documentação técnica, desenho de laboratório isolado no **VirtualBox (Host-Only)**, configurações de *hardening* e utilitários defensivos em Python para compreender e mitigar ataques contra autenticação (**força bruta**, **ataque de dicionário** e **password spraying**) em serviços **FTP**, **formulários Web (DVWA)** e **SMB**.

> **Escopo do repositório**: material estritamente educacional e defensivo (*Blue Team*). Não há scripts ofensivos, automações de invasão ou listas de ataque; os scripts em Python atuam na análise de logs e auditoria de políticas de senha.

---

## O que foi praticado e documentado

- **Arquitetura de laboratório isolado**: segmentação de rede no VirtualBox usando `Host-Only` (`192.168.56.0/24`) para evitar exposição de ambientes vulneráveis (Metasploitable 2 / DVWA) na LAN ou Internet.
- **Fundamentos dos vetores de autenticação**: diferenças práticas entre força bruta vertical, dicionário, *credential stuffing* e *password spraying*, e como cada técnica se manifesta nos logs de FTP, HTTP e SMB.
- **Endurecimento de serviços (*Hardening*)**: configurações de referência comentadas para `vsftpd`, `Samba` e `Fail2Ban`, alinhadas às recomendações da OWASP e da **NIST SP 800-63B**.
- **Detecção e auditoria em Python**: ferramentas sem dependências externas para correlacionar falhas de autenticação em logs JSONL e avaliar conformidade de senhas com mascaramento nos relatórios.

---

## Topologia e Defesa em Profundidade

![Topologia de Laboratório Isolado no VirtualBox](./images/lab-topology-host-only.svg)

![Defesa em Profundidade para Autenticação](./images/defense-in-depth-auth.svg)

---

## Resumo por Serviço Analisado

| Serviço / Vetor | Riscos Principais | Sinal em Logs | Mitigação Recomendada |
| :--- | :--- | :--- | :--- |
| **FTP (TCP 21)** | Credenciais em texto claro, acesso anônimo e ausência de limite de tentativas | Rajada vertical de falhas em `(IP, usuário)` (`BRUTE_FORCE`) | Migrar para **SFTP** ou exigir FTPS/TLS 1.2+, limitar conexões por IP e aplicar Fail2Ban ([vsftpd-hardened.conf](./configs/vsftpd-hardened.conf)) |
| **Formulário Web (DVWA)** | Enumeração de usuários, falta de *rate limit* e ausência de token anti-CSRF | Sequência de falhas seguida de login bem-sucedido (`SUSPICIOUS_SUCCESS_AFTER_FAILURES`) | Mensagem de erro genérica, *backoff* progressivo, anti-CSRF, `Argon2id`/`bcrypt` e MFA ([guia de mitigação](./docs/03-mitigacoes-hardening.md)) |
| **SMB (TCP 139/445)** | SMBv1 legado, *null sessions* para enumeração e vulnerabilidade a *password spraying* | Falhas distribuídas por vários usuários a partir do mesmo IP (`PASSWORD_SPRAYING`) | Exigir SMBv2+/v3 com assinatura, `restrict anonymous = 2` e correlação por IP ([smb-hardened.conf](./configs/smb-hardened.conf)) |

---

## Estrutura do Repositório

```text
Pratica-Ataque-wtKali/
├── docs/
│   ├── 01-arquitetura-laboratorio.md         # Isolamento Host-Only no VirtualBox (192.168.56.0/24)
│   ├── 02-conceitos-ataques-autenticacao.md  # Técnicas, riscos por protocolo e indicadores em logs
│   └── 03-mitigacoes-hardening.md            # Controles OWASP, NIST SP 800-63B e Fail2Ban
├── configs/
│   ├── vsftpd-hardened.conf                  # Referência de hardening FTP/FTPS
│   ├── smb-hardened.conf                     # Referência de hardening Samba (SMBv2+/v3)
│   └── fail2ban-auth-jails.local             # Jails com banimento incremental
├── scripts/
│   ├── auth_log_detector.py                  # Detector CLI de Brute Force, Spraying e sucesso pós-falhas
│   └── password_policy_auditor.py            # Auditor CLI de conformidade NIST SP 800-63B
├── samples/
│   ├── auth_events_sample.jsonl              # Eventos sintéticos controlados (192.168.56.x)
│   └── blocked_passwords_sample.txt          # Denylist didática de termos triviais
├── tests/
│   ├── test_auth_log_detector.py             # Testes unitários do detector de logs
│   └── test_password_policy_auditor.py       # Testes unitários do auditor de políticas
└── images/
    ├── README.md                             # Índice dos diagramas técnicos
    ├── lab-topology-host-only.svg            # Topologia isolada Host-Only
    └── defense-in-depth-auth.svg             # Camadas de defesa em profundidade
```

---

## Execução Local (Python 3.12+)

Nenhuma biblioteca externa é necessária.

### Detector de Anomalias em Logs

```bash
python scripts/auth_log_detector.py --input samples/auth_events_sample.jsonl --format markdown
```

Também suporta ajuste de janela/limiares (`--window-minutes`, `--brute-threshold`, `--spray-user-threshold`) e saída estruturada com `--format json`.

### Auditor de Políticas de Senha (NIST SP 800-63B)

```bash
python scripts/password_policy_auditor.py --demo --denylist samples/blocked_passwords_sample.txt
```

Para auditar uma senha candidata específica sem expô-la em texto claro no relatório:

```bash
python scripts/password_policy_auditor.py \
  --password "exemplo-para-auditoria" \
  --username "operador" \
  --denylist samples/blocked_passwords_sample.txt \
  --format json
```

### Testes Unitários

```bash
python -m unittest discover -s tests -v
```

---

## Documentação Complementar

1. [01 — Arquitetura Isolada de Laboratório (VirtualBox Host-Only)](./docs/01-arquitetura-laboratorio.md)
2. [02 — Conceitos de Ataques contra Autenticação](./docs/02-conceitos-ataques-autenticacao.md)
3. [03 — Estratégias de Mitigação, Hardening e Detecção](./docs/03-mitigacoes-hardening.md)
4. [Índice Visual de Diagramas](./images/README.md)
