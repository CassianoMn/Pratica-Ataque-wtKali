# Segurança em Autenticação: Arquitetura de Laboratório, Análise de Riscos e Defesa (Blue Team)

![Foco](https://img.shields.io/badge/Foco-Conceitual%20%26%20Defensivo-0ea5e9)
![Python](https://img.shields.io/badge/Python-3.12%20(Stdlib)-10b981)
![Normas](https://img.shields.io/badge/Refer%C3%AAncias-OWASP%20%7C%20NIST%20800--63B-f59e0b)

Repositório de portfólio técnico dedicado ao estudo **conceitual, arquitetural e defensivo** de ataques contra mecanismos de autenticação (**força bruta**, **ataque de dicionário** e **password spraying**) em serviços **FTP**, **aplicações Web (DVWA)** e **SMB**, acompanhado de arquitetura segura de laboratório no **VirtualBox (Host-Only)**, configurações de *hardening* e ferramentas defensivas em Python com testes automatizados.

> **Aviso Ético e Escopo Educacional**: Este projeto tem finalidade estritamente educacional e defensiva (*Blue Team*). O repositório **não** contém scripts de exploração ofensiva, automações de ataque nem listas de ataque. Todo código executável aqui presente destina-se exclusivamente à **detecção de anomalias em logs**, **auditoria de políticas de senha** e **fortalecimento de serviços**.

---

## Objetivos de Aprendizagem Atendidos

- **Compreensão dos vetores de autenticação**: análise comparativa entre força bruta, dicionário, *credential stuffing* e *password spraying* nos protocolos FTP, HTTP (formulários Web/DVWA) e SMB.
- **Isolamento seguro de laboratório**: desenho de topologia *Host-Only* no VirtualBox (`192.168.56.0/24`) impedindo exposição acidental de VMs vulneráveis na rede local.
- **Hardening e prevenção**: modelos de configuração comentados para `vsftpd`, `Samba` e `Fail2Ban`, além de controles web alinhados à OWASP e política de senhas baseada na **NIST SP 800-63B**.
- **Detecção e auditoria em Python**: ferramentas CLI sem dependências externas para detectar rajadas de força bruta e *password spraying* em logs sintéticos e auditar políticas de credenciais com mascaramento seguro.

---

## Arquitetura do Ambiente e Defesa em Profundidade

### Topologia Isolada (VirtualBox Host-Only)

![Arquitetura Isolada de Laboratório no VirtualBox](./images/lab-topology-host-only.svg)

### Modelo de Defesa em Profundidade

![Defesa em Profundidade contra Ataques de Autenticação](./images/defense-in-depth-auth.svg)

---

## Matriz Resumo: Riscos, Sinais em Logs e Mitigações

| Serviço / Vetor | Principais Riscos Arquiteturais | Assinatura Observável em Logs | Mitigações Prioritárias |
| :--- | :--- | :--- | :--- |
| **FTP (TCP 21)** | Credenciais em texto claro, contas padrão e ausência nativa de limite de tentativas | Rajada vertical de falhas no mesmo `(IP, usuário)` em segundos (`BRUTE_FORCE`) | Migrar para **SFTP** ou exigir FTPS/TLS 1.2+, desativar anônimo e aplicar Fail2Ban ([modelo vsftpd](./configs/vsftpd-hardened.conf)) |
| **Formulário Web (DVWA)** | Enumeração de usuários por mensagens distintas, falta de *rate limit* e ausência de anti-CSRF | Múltiplas falhas HTTP seguidas de login bem-sucedido (`SUSPICIOUS_SUCCESS_AFTER_FAILURES`) | Mensagem genérica, *backoff* progressivo, anti-CSRF, hashing `Argon2id`/`bcrypt` e MFA ([guia de mitigação](./docs/03-mitigacoes-hardening.md)) |
| **SMB (TCP 139/445)** | Protocolo legado SMBv1, *null sessions* facilitando enumeração e *password spraying* | Falhas esparsas por conta em muitos usuários distintos da mesma origem (`PASSWORD_SPRAYING`) | Impor SMBv2+/v3, assinatura obrigatória, `restrict anonymous = 2` e correlação por IP ([modelo Samba](./configs/smb-hardened.conf)) |

---

## Estrutura do Repositório

```text
Pratica-Ataque-wtKali/
├── docs/
│   ├── 01-arquitetura-laboratorio.md         # Isolamento Host-Only no VirtualBox (192.168.56.0/24)
│   ├── 02-conceitos-ataques-autenticacao.md  # Teoria, comparação de técnicas e IoCs em logs
│   └── 03-mitigacoes-hardening.md            # Controles OWASP, NIST SP 800-63B e Fail2Ban
├── configs/
│   ├── vsftpd-hardened.conf                  # Referência comentada de hardening FTP/FTPS
│   ├── smb-hardened.conf                     # Referência comentada de hardening Samba (SMBv2+/v3)
│   └── fail2ban-auth-jails.local             # Jails defensivos com banimento incremental
├── scripts/
│   ├── auth_log_detector.py                  # Detector CLI de Brute Force, Spraying e sucesso pós-falhas
│   └── password_policy_auditor.py            # Auditor CLI de conformidade NIST SP 800-63B
├── samples/
│   ├── auth_events_sample.jsonl              # Eventos sintéticos controlados (192.168.56.x)
│   └── blocked_passwords_sample.txt          # Mini denylist didática de senhas triviais
├── tests/
│   ├── test_auth_log_detector.py             # Testes unitários do analisador de logs
│   └── test_password_policy_auditor.py       # Testes unitários do auditor de políticas
└── images/
    ├── README.md                             # Índice dos diagramas técnicos
    ├── lab-topology-host-only.svg            # Diagrama vetorial da rede isolada
    └── defense-in-depth-auth.svg             # Diagrama das 4 camadas de defesa
```

---

## Ferramentas Defensivas em Python (Execução Local)

Todas as ferramentas usam apenas a biblioteca padrão do **Python 3.12+** (nenhum pacote externo necessário).

### 1. Detector de Anomalias em Logs de Autenticação

Analisa eventos JSONL em janela deslizante configurável (`--window-minutes`), identificando `BRUTE_FORCE`, `PASSWORD_SPRAYING` e `SUSPICIOUS_SUCCESS_AFTER_FAILURES` com recomendações de resposta por serviço:

```bash
# Relatório legível em Markdown sobre os eventos sintéticos
python scripts/auth_log_detector.py --input samples/auth_events_sample.jsonl --format markdown

# Saída estruturada em JSON com limiares personalizados
python scripts/auth_log_detector.py \
  --input samples/auth_events_sample.jsonl \
  --window-minutes 5 \
  --brute-threshold 5 \
  --spray-user-threshold 4 \
  --format json
```

### 2. Auditor de Políticas de Senha (NIST SP 800-63B)

Avalia comprimento, estimativa de entropia, sequências triviais, vínculo com nome de usuário e checagem contra *denylist*, mascarando automaticamente a senha avaliada nos relatórios:

```bash
# Demonstração didática com cenários sintéticos (sem expor senhas reais)
python scripts/password_policy_auditor.py --demo --denylist samples/blocked_passwords_sample.txt

# Auditoria pontual em formato JSON
python scripts/password_policy_auditor.py \
  --password "exemplo-para-auditoria" \
  --username "operador" \
  --denylist samples/blocked_passwords_sample.txt \
  --format json
```

### 3. Execução da Suíte de Testes Unitários

```bash
python -m unittest discover -s tests -v
```

---

## Navegação da Documentação

1. [01 — Arquitetura Isolada de Laboratório (VirtualBox Host-Only)](./docs/01-arquitetura-laboratorio.md)
2. [02 — Conceitos de Ataques contra Autenticação](./docs/02-conceitos-ataques-autenticacao.md)
3. [03 — Estratégias de Mitigação, Hardening e Detecção](./docs/03-mitigacoes-hardening.md)
4. [Índice Visual de Diagramas](./images/README.md)
