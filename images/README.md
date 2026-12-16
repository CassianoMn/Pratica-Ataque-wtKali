# Diagramas Técnicos

Esta pasta concentra os diagramas vetoriais do projeto utilizados na documentação principal.

## 1. Topologia Isolada de Laboratório (VirtualBox Host-Only)

![Arquitetura Isolada de Laboratório no VirtualBox](./lab-topology-host-only.svg)

Representa o isolamento de rede na sub-rede privada `192.168.56.0/24` via `VirtualBox Host-Only Ethernet Adapter`, separando a estação de estudo (`192.168.56.101`) e o ambiente alvo controlado (`192.168.56.102`) de qualquer interface externa ou modo *Bridged*.

## 2. Defesa em Profundidade para Autenticação

![Defesa em Profundidade contra Ataques de Autenticação](./defense-in-depth-auth.svg)

Resume as quatro camadas de proteção recomendadas para mitigar força bruta, ataques de dicionário e *password spraying* em serviços FTP, formulários Web e SMB.
