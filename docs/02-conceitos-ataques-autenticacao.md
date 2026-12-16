# 02 — Conceitos de Ataques contra Autenticação

Ataques baseados em tentativa e erro exploram fraquezas na escolha de credenciais, ausência de controle de taxa (*rate limiting*) e falhas de desenho nos mecanismos de autenticação. Do ponto de vista defensivo (*Blue Team*), compreender a mecânica de cada técnica permite identificar **indicadores comportamentais em logs** e aplicar contramedidas proporcionais.

---

## 1. Taxonomia das Técnicas de Quebra de Autenticação

| Técnica | Alvo / Padrão de Tentativas | Premissa Principal | Ruído e Assinatura em Logs |
| :--- | :--- | :--- | :--- |
| **Força Bruta Pura** | Muitas combinações sequenciais contra **1 conta** específica | Espaço de caracteres pequeno ou tempo ilimitado | Volume altíssimo de falhas seguidas no mesmo usuário e IP em curto intervalo |
| **Ataque de Dicionário** | Lista estruturada de senhas comuns contra **1 ou poucas contas** | Usuários reutilizam termos previsíveis, padrões sazonais e vazamentos conhecidos | Rajadas concentradas de falhas contra contas específicas (ex.: `admin`, `root`) |
| **Credential Stuffing** | Pares `usuário:senha` vazados de outros serviços | Reutilização de senhas entre plataformas distintas | Tentativas únicas ou esparsas por conta usando combinações reais diversas |
| **Password Spraying** | **Poucas senhas comuns** testadas contra **muitos usuários** | Contorna políticas tradicionais de bloqueio por conta (*lockout*) | 1 a 2 falhas por usuário em dezenas/centenas de contas vindas da mesma origem ou bloco de IPs |

> **Por que o Password Spraying exige detecção dedicada?**
> Políticas simples que bloqueiam uma conta após 5 tentativas falhas não impedem um atacante de testar a mesma senha fraca (ex.: `Empresa2026!`) em 50 contas diferentes, gerando apenas 1 falha por usuário. Por isso, o detector defensivo [`auth_log_detector.py`](../scripts/auth_log_detector.py) correlaciona **usuários distintos por IP e janela temporal** além de rajadas por usuário único.

---

## 2. Análise de Riscos por Vetor de Serviço

### 2.1 FTP (File Transfer Protocol — TCP 21)

O FTP clássico foi projetado na década de 1970 sem foco em segurança moderna de credenciais:

- **Tráfego em texto claro**: comandos `USER` e `PASS` trafegam sem criptografia, ficando expostos a interceptação passiva na rede caso não haja camada TLS (FTPS) ou migração para SFTP.
- **Ausência de controle nativo de tentativas**: implementações padrão sem hardening permitem milhares de tentativas consecutivas por conexão ou múltiplas sessões paralelas do mesmo IP.
- **Acesso anônimo e contas de serviço**: ambientes legados frequentemente mantêm `anonymous` habilitado ou contas de integração com senhas fracas e shell ativo.
- **Assinatura em logs**: múltiplos eventos sequenciais de falha de login (`FAIL LOGIN`) para o mesmo usuário de serviço vindos de um mesmo endereço de origem em poucos segundos.

### 2.2 Formulários Web (Exemplo Conceitual: DVWA / HTTP)

Aplicações web vulneráveis (como o módulo *Brute Force* do DVWA em nível *Low*) ilustram erros clássicos de implementação em autenticação HTTP:

- **Enumeração de usuários por resposta diferenciada**: mensagens como *"Usuário não encontrado"* versus *"Senha incorreta"*, diferenças no tempo de resposta (não executar hashing quando o usuário não existe) ou códigos HTTP distintos revelam quais contas são válidas.
- **Ausência de tokens anti-CSRF e verificação de origem**: formulários que aceitam requisições diretas sem *nonce* criptográfico ou validação de sessão facilitam automação em massa.
- **Falta de *rate limiting* e atraso progressivo**: sem limitação por IP, sessão ou conta, um formulário web responde na mesma velocidade da rede, sem penalidade por falhas sucessivas.
- **Indicador crítico em resposta a incidentes**: uma sequência rápida de respostas `401`/`403` ou falhas de sessão seguida por um login bem-sucedido (`success`) a partir da mesma origem sugere fortemente comprometimento automatizado.

### 2.3 SMB (Server Message Block — TCP 139 / 445)

O protocolo SMB sustenta compartilhamento de arquivos, impressoras e autenticação em redes corporativas (Windows e Samba):

- **Protocolos legados (SMBv1 / NT1)**: além de vulnerabilidades históricas conhecidas, versões antigas negociam autenticação mais fraca e carecem de assinatura e criptografia obrigatórias.
- **Risco de Sessões Nulas (*Null Sessions*) e Enumeração**: configurações permissivas permitem consultar listas de usuários, grupos, compartilhamentos e políticas de senha via RPC/IPC$ sem autenticação prévia — fornecendo exatamente a lista de alvos necessária para um *password spraying* eficaz.
- **Impacto do Lockout sem Monitoramento**: em domínios mal configurados, tentativas repetidas contra múltiplas contas podem causar negação de serviço (bloqueio em massa de colaboradores) ou comprometer contas de serviço sem expiração de senha.
- **Assinatura em logs**: picos de eventos de falha de autenticação (`NT_STATUS_LOGON_FAILURE` no Samba ou Event ID `4625` no Windows) distribuídos horizontalmente por diversas contas num intervalo de poucos minutos.

---

## 3. Indicadores de Comprometimento (IoCs) para Monitoramento

Ao auditar logs estruturados (como os eventos sintéticos em [`samples/auth_events_sample.jsonl`](../samples/auth_events_sample.jsonl)), a equipe de defesa deve priorizar três sinais complementares:

1. **Concentração vertical (`BRUTE_FORCE`)**: alta taxa de falhas no par `(IP de origem, usuário)`.
2. **Dispersão horizontal (`PASSWORD_SPRAYING`)**: baixa taxa por usuário, porém alta cardinalidade de contas distintas tocadas pelo mesmo `(IP de origem, serviço)`.
3. **Transição falha → sucesso (`SUSPICIOUS_SUCCESS_AFTER_FAILURES`)**: autenticação bem-sucedida logo após um alerta ativo na mesma janela temporal — sinal de possível obtenção de acesso válido que exige contenção imediata.

---

## Próxima Leitura

- [03 — Estratégias de Mitigação, Hardening e Detecção](./03-mitigacoes-hardening.md)
