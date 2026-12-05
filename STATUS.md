# DroidSentry — Status do Desenvolvimento

Documento de acompanhamento das fases do roadmap.

---

## Fase 0 — Estabilidade de Conexão — ✅ Validada no celular

### Implementado
- [x] `lib/monitor.js`: detecção de flapping (3+ mudanças de estado em 10 s), período de carência de 5 s,
      confirmação USB via WMI do Windows
- [x] `lib/monitor.js`: timers separados de conexão e verificação; novos campos no snapshot
      (`flaps`, `usbPresent`, `state='flapping'|'reconectando'`)
- [x] `lib/diagnose.js`: `usbDevices()` exportado; casos de `conclude()` para `flapping` e `reconectando`
- [x] `lib/scan.js`: helper `withStableConnection(serial, fn, { maxRetries=3, stableMs=5000 })` aplicado a
      todas as leituras via shell
- [x] `app/connection.js`: detecção de estabilidade (5 s), retentativa para flapping (máx. 3), badge de
      instabilidade, erro claro enquanto estabiliza
- [x] `app/page.js`: rastreamento de `stableSerial`, contador `scanRetry` (máx. 3), estado de flapping no
      `STATE_HELP`, botões desabilitados durante flapping/reconectando
- [x] `test/flap-simulation.test.js`: 4 testes — flapping, queda real, USB presente, falha de consulta
- [x] `test/ameacas.test.js`: atualizado com mock de `confirmUsbGoneFn` e `checkInterval=50`

### Validação automática
- [x] Queda curta conta como instabilidade (registro e contador) sem derrubar a tela
- [x] Se o Windows vê o USB ou a consulta falha → nunca "conectado" (mantém "reconectando")
- [x] `npm run build` passa
- [x] Suíte de testes passa
- [x] `npx electron . --selftest` → exit code 0

### Validação com hardware — ✅ CONCLUÍDA
Aparelho: **realme RMX3834, Android 14** (`0P14A25I26101CF8`)

| Cenário | Duração | Amostras | Quedas | Flapping |
|---|---|---|---|---|
| DroidSentry fechado | 60 s (intervalo 2 s) | 30 | 0 | 0 |
| DroidSentry aberto | 60 s (intervalo 2 s) | 30 | 0 | 0 |

Estado `device` constante em 60/60 amostras nos dois cenários. Sem flaps, sem "ausente", sem "saiu".

---

## Fase 1 — PCAPdroid — ✅ Implementada (pendente teste com o app no aparelho)

### Implementado
- [x] `lib/pcapdroid.js`: cliente PCAPdroid com parsing PCAP em tempo real (Ethernet, IPv4, IPv6, TCP, UDP)
- [x] `app/api/pcapdroid/route.js`: rotas `start`, `stop`, `status` com `adb forward` automático
- [x] `app/views/pcapdroid.js`: UI para iniciar/parar captura, exibir conexões ativas com pacotes e portas
- [x] Integração em `app/page.js`: aba "PCAPdroid" dentro de "Investigar", acessível sem verificação
- [x] Opção "Encaminhar pacotes para a Caçada ao vivo"
- [x] Build, testes e selftest Electron passam

### Pendente
- [ ] Testar com o PCAPdroid instalado no aparelho (porta 50000)

---

## Fase 2 — Hunt em Tempo Real — ✅ Completa

### Implementado
- [x] `lib/hunt.js`: sessão de caçada amostrando `/proc/net/tcp` + `dumpsys activity`
- [x] `lib/hunt.js`: `addPcapPackets()` para integrar pacotes do PCAPdroid
- [x] `app/api/hunt/route.js`: `start`/`stop`/`status` + endpoint `pcap` para receber pacotes
- [x] `app/api/pcapdroid/route.js`: encaminhamento automático de pacotes para a caçada ativa
- [x] `app/views/pcapdroid.js`: checkbox "Encaminhar pacotes para a Caçada ao vivo"
- [x] `app/views/hunt.js`: destinos, anúncios, infraestrutura e dono via Cymru

### Validação automática
- [x] Build, testes e selftest Electron passam

---

## Fase 3 — Auditoria CIS / OWASP — ✅ Completa

### Implementado
- [x] `lib/audit.js`: 20+ checks baseados no CIS Android Benchmark e no OWASP MASVS
- [x] CIS: patch level (1.1), verified boot (1.2), encryption (1.3), lock screen (2.1), Smart Lock (2.2),
      ADB via rede (3.1), autenticação ADB (3.2), fontes desconhecidas (4.1), verificação de apps (4.2),
      timeout de tela (5.1), localização (6.1), Bluetooth (6.2), backup (7.1)
- [x] Checks existentes mantidos: root, `/data/local/tmp`, processos, campanhas, proxy, DNS,
      acessibilidade, notificações, teclado, SMS
- [x] OWASP MASVS: network security (cleartext), crypto (keystore), code quality (debuggable)
- [x] Novo status "manual" para itens que exigem revisão humana
- [x] `app/views/audit.js`: suporte ao status de revisão manual (ícone ☐, cor laranja)
- [x] Índice de configuração ponderado (ok=1, atenção=0.5, manual=0.5, risco=0, erro=0)

### Validação automática
- [x] Build, testes e selftest Electron passam

---

## Fase 4 — Bloqueio DNS + Quarentena — ✅ Completa

### Implementado
- [x] `lib/dnsblock.js`:
  - DNS local (dnsmasq / Technitium / Pi-hole) — configuração em `data/dns/local-dns.json`
  - Lista de bloqueio personalizada por serial — `data/dns/<serial>.blocklist.json`
  - Geração de arquivo `hosts` para dnsmasq (`generateHostsFile`)
  - Bloqueio automático de domínios/IPs de ameaças detectadas na caçada (`blockThreatDomains`)
- [x] `app/api/dns/route.js`: actions `local-dns`, `local-dns-get`, `block-add`, `block-remove`,
      `hosts-file`, `block-threats`
- [x] `app/views/block.js`: três seções — DNS privado do Android, DNS local, lista de bloqueio personalizada
- [x] Quarentena mantida: cifra AES-GCM, extrai, lista, remove, restaura

### Validação automática
- [x] Build, testes e selftest Electron passam

---

## Fase 5 — Hardening & Entrega — ✅ Completa

### Implementado
- [x] `package.json`: configuração `electron-builder` completa (appId, productName, files, extraResources,
      targets NSIS + portátil, publish para GitHub releases)
- [x] NSIS: `oneClick=false`, `allowToChangeInstallationDirectory`, atalho na Área de Trabalho e no Menu
      Iniciar, licença e ícone customizados
- [x] `electron/main.mjs`:
  - log estruturado com `electron-log` (JSON, rotação 5 MB, timestamps ISO)
  - auto-updater com `electron-updater` (verificação 5 s após o start, download manual, instalação no quit)
  - eventos de update logados estruturadamente
  - single instance lock e modo selftest
- [x] `lib/logger.js`: logger unificado para `lib/` e `app/api/`
  - `info`/`warn`/`error`/`debug` com metadados
  - `audit()` para ações sensíveis (uninstall, block, dns change)
  - `telemetry()` opt-in via `DROIDSENTRY_TELEMETRY=1`
- [x] `electron/license.txt`: licença em português
- [x] `electron/installer.nsh`: customizações NSIS (verifica ADB, confirma uninstall preservando dados)
- [x] Scripts de build: `npm run dist` (NSIS + portátil), `npm run dist:portable`

### Validação automática
- [x] Build, testes e selftest Electron passam
- [x] Executável portátil gerado com sucesso (`dist/DroidSentry-1.0.0-portable.exe`)
- [x] `electron-builder` atualizado para 26.18.0 (a versão 24.x falhava ao extrair `winCodeSign` no Windows
      por causa de links simbólicos de macOS sem privilégio)

---

## Fase 6 — Experiência e entrega (1.1.0) — ✅ Completa

### Interface
- [x] Tema claro/escuro com alternância (claro, escuro, automático conforme o sistema), aplicado antes da
      primeira pintura (`app/layout.js`) e memorizado em `localStorage`
- [x] Tokens de cor convertidos para variáveis CSS (`app/globals.css`), incluindo gráficos (Recharts)
- [x] Ícones em todas as seções da barra lateral e contadores de pendências
- [x] Diálogo "Sobre": versão, atalhos, regras de uso autorizado e caminho dos dados
- [x] Atalhos de teclado: `Alt`+`1`…`9` (seções) e `Ctrl`+`K` (busca de aplicativos)
- [x] Restauração da última tela usada ao abrir o programa
- [x] Nova aba **Relatórios** com exportação em HTML, JSON, CSV de achados e CSV da linha do tempo
- [x] API `/api/about` com versão, runtime e caminho dos dados graváveis

### Empacotamento
- [x] Dados graváveis separados dos recursos do aplicativo (`lib/paths.js` + `DROIDSENTRY_DATA`)
- [x] `data/` removido do pacote (150 MB a menos por build) e `extraResources` desativado
- [x] `asar: false` — necessário para o servidor Next.js de produção e o `utilityProcess.fork`
- [x] `electron-builder` 26.18.0 com esquema de configuração plano
- [x] `electron/installer.nsh` reescrito com as macros suportadas (a `Function .onInit` quebrava o build)
- [x] Repositório do auto-updater corrigido para `DaviGSantana/DroidSentry`

### Validação automática
- [x] 21/21 testes passando
- [x] `npm run build` passa
- [x] `npx electron . --selftest` → exit code 0
- [x] Instalador NSIS e versão portátil gerados e instalados; selftest do binário instalado → exit code 0

---

## Resumo Geral

| Fase | Status | Testes | Build | Electron |
|------|--------|--------|-------|----------|
| 0 — Conexão | ✅ Validada no celular | ✅ | ✅ | ✅ |
| 1 — PCAPdroid | ✅ Implementada (falta teste com o app no aparelho) | ✅ | ✅ | ✅ |
| 2 — Hunt + PCAP | ✅ Completa | ✅ | ✅ | ✅ |
| 3 — Auditoria CIS/OWASP | ✅ Completa | ✅ | ✅ | ✅ |
| 4 — DNS + Quarentena | ✅ Completa | ✅ | ✅ | ✅ |
| 5 — Hardening & Entrega | ✅ Completa | ✅ | ✅ | ✅ |
| 6 — Experiência e entrega | ✅ Completa | ✅ | ✅ | ✅ |

### Pendências conhecidas

1. **Testar a Fase 1 com o PCAPdroid instalado no aparelho** (porta 50000) — requer o app na Play Store.
2. **Assinar o executável** com certificado de Code Signing para eliminar o aviso do SmartScreen.
   O repositório já está preparado (`CSC_IDENTITY_AUTO_DISCOVERY` controlado pelo CI).
3. **Publicar a primeira release** no GitHub com tag `v1.0.0` — o workflow `.github/workflows/release.yml`
   já está configurado.
