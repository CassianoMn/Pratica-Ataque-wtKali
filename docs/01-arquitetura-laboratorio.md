# 01 — Arquitetura Isolada de Laboratório (VirtualBox Host-Only)

Estudos práticos com sistemas propositalmente vulneráveis (como **Metasploitable 2** e **DVWA**) exigem **contenção estrita de rede**. Conectar uma máquina virtual vulnerável diretamente à rede local ou à Internet expõe serviços desatualizados e credenciais padrão a terceiros.

![Arquitetura Isolada de Laboratório no VirtualBox](../images/lab-topology-host-only.svg)

---

## 1. Comparação dos Modos de Rede no VirtualBox

| Modo de Rede | Acesso entre VMs | Acesso Host ↔ VM | Acesso à LAN / Internet | Adequação para Alvos Vulneráveis |
| :--- | :---: | :---: | :---: | :--- |
| **Host-Only Adapter** | Sim | Sim | Não | **Recomendado**: isolamento total da rede física com comunicação controlada com o host. |
| **Internal Network** | Sim | Não | Não | Adequado quando o host não precisa interagir diretamente via rede com as VMs. |
| **NAT / NAT Network** | Apenas em *NAT Network* | Limitado (port forwarding) | Saída para Internet | **Evitar em alvos vulneráveis**: permite comunicação de saída não intencional. |
| **Bridged Adapter** | Sim | Sim | Bidirecional na LAN | **Inadequado (Risco Crítico)**: expõe a VM vulnerável diretamente na rede física/Wi-Fi. |

---

## 2. Configuração do Segmento `192.168.56.0/24`

No ambiente base analisado, o VirtualBox possui a interface **`VirtualBox Host-Only Ethernet Adapter`** configurada com:

- **Endereço IPv4 do Host**: `192.168.56.1`
- **Máscara de Sub-rede**: `255.255.255.0` (`/24`)
- **DHCP do Adaptador**: Desabilitado por padrão (permitindo atribuição estática previsível)

### Opções de Endereçamento das VMs

1. **Endereçamento Estático (Recomendado para reprodutibilidade)**:
   - **Estação de Estudo (Kali Linux)**: `192.168.56.101/24` (sem gateway padrão externo);
   - **Alvo Controlado (Metasploitable 2 / DVWA)**: `192.168.56.102/24` (sem gateway padrão externo).
2. **DHCP Interno do Host-Only**:
   - Alternativamente, pode-se ativar o servidor DHCP exclusivo do adaptador Host-Only no VirtualBox (ex.: faixa `192.168.56.100` a `192.168.56.200`), mantendo as VMs sem rota para a rede externa.

> **Importante**: Remova ou mantenha desativados quaisquer adaptadores secundários (`NAT` ou `Bridged`) nas VMs durante os exercícios com serviços vulneráveis. Caso precise atualizar pacotes em uma VM de estudo, faça isso antes de conectá-la ao cenário isolado e gere um novo *snapshot*.

---

## 3. Higiene Operacional e Contenção do Host

Além do isolamento em camada de rede, boas práticas de laboratório protegem o sistema operacional hospedeiro:

- **Snapshots antes de cada experimento**: crie um ponto de restauração limpo antes de alterar arquivos de hardening (`vsftpd`, `Samba`, `Fail2Ban`) para reverter facilmente em caso de erro de configuração.
- **Desativar Pastas Compartilhadas (*Shared Folders*)**: evita que um serviço comprometido na VM alcance diretórios do sistema host.
- **Desativar Área de Transferência e Drag-and-Drop**: configure ambos como *Desabilitado* durante execuções de laboratório para impedir vazamento acidental de dados entre host e convidado.
- **Coleta segura de logs**: exporte apenas logs anonimizados ou sintéticos em JSONL para análise offline com [`auth_log_detector.py`](../scripts/auth_log_detector.py).

---

## Próxima Leitura

- [02 — Conceitos de Ataques contra Autenticação (FTP, Web/DVWA e SMB)](./02-conceitos-ataques-autenticacao.md)
