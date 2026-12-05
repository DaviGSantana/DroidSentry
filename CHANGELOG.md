# Changelog

Todas as mudanças relevantes deste projeto são registradas aqui.

O formato segue [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e o versionamento segue
[SemVer](https://semver.org/lang/pt-BR/).

## [Não publicado]

### Adicionado
- Fluxo de release no GitHub Actions: CI de testes + build e publicação de artefatos.

## [1.1.0] — 2026-12-05

### Adicionado
- **Tema claro/escuro**: alternância no rodapé da barra lateral (claro, escuro ou automático conforme o sistema),
  aplicada antes da primeira pintura da tela e memorizada entre sessões.
- **Nova aba "Relatórios"**: exporta a verificação em HTML (documento independente, pronto para virar PDF),
  JSON (dados brutos), CSV dos achados e CSV da linha do tempo.
- **Diálogo "Sobre"**: versão do programa, atalhos de teclado e reforço das regras de uso autorizado e privacidade.
- **Atalhos de teclado**: `Alt`+`1`…`9` troca de seção e `Ctrl`+`K` foca a busca de aplicativos.
- Ícones nas seções da barra lateral e indicação de contagem nos itens com pendências.
- API `/api/about` com versão, runtime e caminho dos dados graváveis.

### Corrigido
- Empacotamento não inclui mais os 150 MB de dados do usuário (`data/`): os dados graváveis passaram a ficar
  em `%APPDATA%\DroidSentry\data`, mesmo em installadores e versões portáteis.
- A interface deixa de ser empacotada em ASAR, o que resolvia a falha de inicialização do servidor Next.js
  dentro do aplicativo instalado.
- `electron-builder` atualizado para 26.18.0 e configurado no formato de esquema plano (`target`, `icon`,
  `portable`, `nsis`, `publish` no nível raiz).
- `electron/installer.nsh` reescrito usando apenas as macros suportadas (`customInit`, `customInstall`,
  `customUnInstall`); a macro `Function .onInit` quebrava a compilação do instalador.
- Repositório do auto-updater corrigido para `DaviGSantana/DroidSentry` (a verificação falhava com 404).

## [1.0.0] — 2026-12-04

### Adicionado

**Fase 0 — Estabilidade de conexão**
- Detecção de flapping de autorização ADB (3+ transições de estado em janela de 10 s).
- Período de carência de 5 s antes de declarar o aparelho ausente.
- Confirmação de presença USB via WMI do Windows para distinguir queda física de falha de consulta.
- `lib/scan.js`: helper `withStableConnection(serial, fn, { maxRetries, stableMs })` — leitura com
  espera de estabilidade e retentativa com backoff.
- Simulação automatizada de flapping em `test/flap-simulation.test.js`.

**Fase 1 — PCAPdroid**
- `lib/pcapdroid.js`: cliente PCAPdroid com parsing em tempo real (Ethernet, IPv4/IPv6, TCP/UDP).
- API `/api/pcapdroid` com início, parada e status, e encaminhamento automático via `adb forward`.
- Aba "PCAPdroid" com tabela de conexões ativas, contagem de pacotes e portas.

**Fase 2 — Caçada em tempo real**
- Correlação de `/proc/net/tcp`, `dumpsys activity` e pacotes PCAP para atribuição por aplicativo.
- Encaminhamento de pacotes do PCAPdroid para a caçada ativa.

**Fase 3 — Auditoria CIS / OWASP**
- 20+ verificações baseadas no CIS Android Benchmark e no OWASP MASVS (NETWORK, CRYPTO, CODE).
- Score de configuração ponderado (ok=1, atenção=0.5, manual=0.5, risco=0).
- Status "revisão manual" para itens que exigem verificação humana.

**Fase 4 — Bloqueio DNS e quarentena**
- Configuração de DNS local (dnsmasq, Technitium, Pi-hole) com geração de arquivo `hosts`.
- Lista de bloqueio personalizada por aparelho e bloqueio automático de domínios de ameaças.
- Quarentena com AES-GCM, extração, listagem, restauração e descarte.

**Fase 5 — Hardening e entrega**
- Log estruturado via `electron-log` com rotação e auto-updater via `electron-updater`.
- Empacotamento Electron com instalador NSIS e executável portátil.
- `lib/logger.js`: log unificado com registro de auditoria para ações sensíveis.

### Corrigido
- Monitor deixava de reportar "saiu" durante transições legítimas de estado do ADB
  (`offline → authorizing → device`).
- Quedas curtas agora aparecem no contador e no registro, sem derrubar a tela.
- Nomes de função que sombreavam o próprio parâètre em `lib/monitor.js`.

### Documentação
- README profissional com arquitetura, fluxos de trabalho e instruções de instalação.
- `CONTRIBUTING.md`, `SECURITY.md`, `LICENSE` e `CHANGELOG.md`.

[Não publicado]: https://github.com/DaviGSantana/DroidSentry/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/DaviGSantana/DroidSentry/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/DaviGSantana/DroidSentry/releases/tag/v1.0.0
