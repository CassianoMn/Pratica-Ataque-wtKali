# 03 — Estratégias de Mitigação, Hardening e Detecção

A proteção eficaz contra ataques de autenticação não depende de um único controle isolado, mas da combinação de múltiplas camadas complementares (*Defesa em Profundidade*).

![Defesa em Profundidade contra Ataques de Autenticação](../images/defense-in-depth-auth.svg)

---

## 1. Controles por Serviço

### 1.1 Hardening de FTP / Migração para SFTP

- **Substituição recomendada**: sempre que possível, desative o daemon FTP e utilize **SFTP** (sobre SSH com autenticação por chaves públicas, desabilitando login por senha para contas privilegiadas).
- **Se o FTP for estritamente necessário**:
  - Desative acesso anônimo (`anonymous_enable=NO`);
  - Exija criptografia TLS 1.2+ tanto no canal de controle quanto no canal de dados (`ssl_enable=YES`, `force_local_logins_ssl=YES`, `force_local_data_ssl=YES`);
  - Isole usuários locais em seus diretórios (`chroot_local_user=YES`);
  - Limite conexões simultâneas e por IP (`max_clients`, `max_per_ip`);
  - Ative logs completos de protocolo e transferência para correlação defensiva.
- **Modelo de referência**: [`configs/vsftpd-hardened.conf`](../configs/vsftpd-hardened.conf).

### 1.2 Proteção de Formulários Web (Referência OWASP)

- **Respostas uniformes contra enumeração**: retorne sempre a mesma mensagem genérica (*"Usuário ou senha inválidos"*) e garanta tempo de processamento equivalente mesmo quando o usuário não existir.
- **Controle de taxa (*Rate Limiting*) e atraso progressivo**: aplique limites por IP, por conta e por sessão; introduza *backoff* exponencial após falhas consecutivas.
- **Proteção de formulário e sessão**: utilize tokens anti-CSRF vinculados à sessão, cookies com atributos `HttpOnly`, `Secure` e `SameSite=Strict`/`Lax`, e transporte exclusivo via HTTPS.
- **Armazenamento seguro de credenciais**: utilize funções derivadas lentas e resistentes a GPU como **Argon2id** (preferencial) ou **bcrypt** com *salt* único por usuário.
- **Autenticação Multifator (MFA)**: torne o conhecimento isolado da senha insuficiente para obter sessão válida.

### 1.3 Hardening de SMB / Samba

- **Desativar protocolos legados**: imponha `server min protocol = SMB2_10` (ou `SMB3` quando suportado por todos os clientes), eliminando SMBv1/NT1.
- **Assinatura e criptografia obrigatórias**: configure `server signing = mandatory` e `smb encrypt = desired` (ou `required`) para impedir adulteração e interceptação.
- **Bloquear *Null Sessions* e acesso convidado**: defina `map to guest = Never`, `restrict anonymous = 2` e `usershare allow guests = no`, impedindo enumeração anônima de contas e compartilhamentos.
- **Segmentação de rede**: nunca exponha portas TCP `139` e `445` para redes não confiáveis; restrinja por firewall apenas às sub-redes administrativas autorizadas.
- **Auditoria detalhada**: habilite `log level = 1 auth_audit:3` para registrar origens, usuários tentados e motivos de falha.
- **Modelo de referência**: [`configs/smb-hardened.conf`](../configs/smb-hardened.conf).

---

## 2. Política de Credenciais (Alinhamento NIST SP 800-63B)

As diretrizes modernas da **NIST SP 800-63B** priorizam comprimento e verificação contra senhas comprometidas em vez de regras arbitrárias de troca frequente:

1. **Priorize *passphrases* longas**: exija mínimo absoluto de 8 caracteres e incentive 12+ caracteres (até 64+ suportados).
2. **Bloqueie senhas comprometidas e triviais (*Denylist*)**: rejeite no cadastro e na alteração qualquer senha presente em listas públicas de vazamentos ou termos comuns (exemplificado em [`samples/blocked_passwords_sample.txt`](../samples/blocked_passwords_sample.txt)).
3. **Proíba contexto previsível**: impeça o uso do próprio nome de usuário, sequências simples (`1234`, `qwerty`) ou repetições excessivas.
4. **Validação automatizada**: utilize [`scripts/password_policy_auditor.py`](../scripts/password_policy_auditor.py) para auditar aderência sem registrar senhas em texto claro nos relatórios.

---

## 3. Bloqueio Ativo e Correlação de Logs

- **Fail2Ban com banimento incremental**: configure *jails* dedicados para `vsftpd`, autenticação web e `samba`, com incremento progressivo do tempo de bloqueio (`bantime.increment = true`) para reincidentes. Consulte [`configs/fail2ban-auth-jails.local`](../configs/fail2ban-auth-jails.local).
- **Cuidado com falso bloqueio em *Password Spraying***: regras baseadas apenas em falhas no mesmo usuário não bloqueiam um atacante que testa 1 senha por conta. Complemente o bloqueio por conta com detecção agregada por `(source_ip, service)` — implementada no script [`scripts/auth_log_detector.py`](../scripts/auth_log_detector.py).
- **Resposta imediata a `SUSPICIOUS_SUCCESS_AFTER_FAILURES`**: quando um IP gera um surto de falhas e logo depois obtém sucesso na mesma janela temporal, o playbook de resposta deve incluir revogação imediata de sessões ativas, bloqueio temporário da origem e redefinição preventiva da credencial afetada.
