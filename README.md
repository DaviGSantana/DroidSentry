<div align="center">

<img src="electron/icon.png" alt="DroidSentry" width="96" height="96">

# DroidSentry

**Plataforma de análise e resposta a incidentes para Android a partir do Windows, via ADB.**

Monitoramento de rede, caça a ameaças em tempo real, auditoria de conformidade (CIS / OWASP MASVS),
bloqueio de DNS e quarentena de aplicativos em uma única ferramenta desktop.

[![Electron](https://img.shields.io/badge/Electron-45-47848F?logo=electron&logoColor=9FEAF9)](https://www.electronjs.org)
[![Next.js](https://img.shields.io/badge/Next.js-16-000000?logo=next.js&logoColor=white)](https://nextjs.org)
[![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=20232A)](https://react.dev)
[![Node](https://img.shields.io/badge/Node-20%2B-5FA04E?logo=node.js&logoColor=white)](https://nodejs.org)
[![License](https://img.shields.io/badge/Licença-MIT-blue.svg)](LICENSE)
[![Plataforma](https://img.shields.io/badge/Plataforma-Windows%2010%2B-0078D4?logo=windows&logoColor=white)](https://learn.microsoft.com)

> ⚠️ **Uso autorizado apenas.** Esta ferramenta destina-se a dispositivos próprios ou a dispositivos
> sobre os quais você tenha autorização explícita e documentada do proprietário.

</div>

---

## Índice

- [Sobre](#sobre)
- [Recursos](#recursos)
- [Arquitetura](#arquitetura)
- [Instalação](#instalação)
- [Uso](#uso)
- [Desenvolvimento](#desenvolvimento)
- [Estrutura do repositório](#estrutura-do-repositório)
- [Segurança](#segurança)
- [Limitações conhecidas](#limitações-conhecidas)
- [Licença](#licença)
- [Contribuição](#contribuição)

---

## Sobre

O DroidSentry nasceu como um verificador pessoal de aparelhos Android e evoluiu para uma plataforma
completa de *endpoint detection and response* (EDR) para Android, operada a partir de uma estação
Windows através de ADB.

O diferencial é a combinação de **observação contínua** (caçada a conexões em tempo real com atribuição
por aplicativo) com **resposta ativa** (bloqueio de DNS, contenção de Overlay/Notificações, desativação
e desinstalação com quarentena cifrada).

### Decisões de arquitetura

| Decisão | Motivo |
|---|---|
| **Leitura por ADB, sem root** | O analisador roda com as permissões que qualquer usuário já tem sobre o próprio aparelho. Nenhum requisito extra de privilégio. |
| **Falha explícita, nunca silenciosa** | Comandos que alteram o aparelho (desinstalar, desativar, bloquear) **nunca** são repetidos automaticamente. Apenas leituras têm retentativa. |
| **Correlação em três fontes** | `/proc/net/tcp`, `dumpsys activity` e PCAP do PCAPdroid formam a mesma atribuição de tráfego por app. |
| **Criptografia local** | Quarentena usa AES-GCM com chave gerada por aparelho, guardada localmente. Nada é enviado a terceiros sem ação explícita. |
| **Auditoria reproduzível** | Toda ação sensível gera registro estruturado e consultável. |

---

## Recursos

### 🔍 Monitoramento

- **Monitorar → Painel**: sinais de risco por aplicativo e pontuação consolidada.
- **Monitorar → Aplicativos**: inventário completo, permissões, atividade em primeiro plano e heurísticas de publicidade invasiva.
- **Monitorar → Conexão USB**: rastreamento contínuo do ADB com **detecção de flapping** (3+ transições de
  estado em 10 s), período de carência de 5 s e confirmação de presença USB via WMI do Windows.
  Diferencia queda física, falha de consulta e simples reautorização.
- **Monitorar → Relatórios**: exporta a verificação em **HTML** (documento independente, pronto para virar PDF
  pelo navegador), JSON com os dados brutos, CSV dos achados e CSV da linha do tempo.

### 🔬 Investigação

- **Caçada ao vivo**: amostragem de conexões e tela em primeiro plano, atribuição de destinos a aplicativos,
  detecção de portas incomuns e intervalos regulares, e identificação do app responsável por cada
  anúncio de SDK conhecido.
- **PCAPdroid**: captura de pacotes em tempo real (porta 50000) com parsing de Ethernet, IPv4/IPv6,
  TCP e UDP. Encaminhamento opcional dos pacotes para a Caçada ao vivo.
- **Infraestrutura**: proprietário da rede (ASN) e DNS reverso via Team Cymru. Links diretos para
  VirusTotal, AbuseIPDB e Shodan.
- **Linha do tempo**: datas de instalação e atualização informadas pelo Android, com as mudanças entre
  verificações e capacidade sensível nos últimos 7 dias.
- **Laboratório**: manifest, APIs sensíveis por classe e método, cadeias de comportamento, ocultação,
  YARA, disassembler (bytecode Dalvik e Java aproximado) e rascunho de regra YARA. Aceita APK do
  computador, sem aparelho conectado.
- **Inteligência**: bases de stalkerware (Echap), abuse.ch, HaGeZi e IPsum.

### 🛡️ Proteção

- **Auditoria**: 20+ verificações baseadas no **CIS Android Benchmark** e no **OWASP MASVS**
  (NETWORK, CRYPTO, CODE), incluindo patch level, verified boot, criptografia, tela de bloqueio,
  ADB via rede, fontes desconhecidas, proxy, acessibilidade, teclado, SMS e backup.
- **Bloqueio**: DNS privado do Android (reversível), DNS local (dnsmasq / Technitium / Pi-hole) com
  geração de arquivo `hosts`, lista de bloqueio personalizada por aparelho e bloqueio automático de
  domínios de ameaças confirmados na caçada.
- **Quarentena**: extração cifrada (AES-GCM) de APKs removidos, com listagem, restauração e
  descarte definitivo.

### 🧪 Sandbox e mensuração

- Relatórios de comportamento do VirusTotal (requer chave própria).
- Envio de APK é opcional, pede confirmação e torna o arquivo disponível a terceiros.
- `python python/avaliar.py <legitimos> <amostras>` mede falsos positivos e detecções.

---

## Arquitetura

```
┌─────────────────────────────────────────────────────────────────┐
│  Electron (main.mjs)                                            │
│  ├── Structured logging (electron-log, JSON, rotação 5 MB)      │
│  ├── Auto-updater (electron-updater, verificação não bloqueante)│
│  └── Single instance lock                                        │
├─────────────────────────────────────────────────────────────────┤
│  Next.js 16 (server.mjs)  — 127.0.0.1, porta efêmera           │
│  └── App Router + API Routes (/api/*)                           │
├─────────────────────────────────────────────────────────────────┤
│  lib/ — núcleo de análise                                       │
│  ├── monitor.js    ADB track-devices + flapping + USB WMI       │
│  ├── scan.js       leitura com withStableConnection (retry)     │
│  ├── hunt.js       caçada ao vivo + correlação de pacotes       │
│  ├── pcapdroid.js  parsing PCAP em tempo real                   │
│  ├── audit.js      checks CIS / MASVS com score ponderado       │
│  ├── dnsblock.js   DNS privado, local, blocklists, hosts        │
│  ├── quarantine.js AES-GCM                                      │
│  └── logger.js     log estruturado + auditoria + telemetria opt-in│
├─────────────────────────────────────────────────────────────────┤
│  ADB  ──►  Android (shell, dumpsys, /proc/net/tcp)              │
│  TCP  ──►  PCAPdroid (porta 50000, adb forward)                 │
└─────────────────────────────────────────────────────────────────┘
```

### Fluxo de uma investigação típica

```
1. Dispositivo conecta ──► monitor.js confirma estado `device`
2. 5 s de estabilidade ──► scan.js habilita leituras
3. Caçada inicia ──────► /proc/net/tcp + dumpsys activity (1–2 s)
4. PCAPdroid captura ──► pcapdroid.js faz o parse dos pacotes
5. Correlação ─────────► hunt.js associa destino ↔ app ↔ sessão TLS
6. Auditoria roda ─────► audit.js gera score ponderado CIS/MASVS
7. Resposta ───────────► dnsblock.js / quarantine.js agem
8. Tudo é registrado ──► logger.js + data/historico
```

---

## Instalação

### Opção A — Executável pronto (recomendado)

Baixe o instalador na seção **Releases** e execute. Ele cria:

- Atalho na **Área de Trabalho**
- Atalho no **Menu Iniciar**
- Entrada em "Aplicativos instalados" do Windows

O instalador também verifica a presença do ADB e orienta a instalação quando necessário.

### Opção B — A partir do código

**Pré-requisitos:** Windows 10+, Node.js 20+, Python 3.11+ e um aparelho Android com depuração USB
habilitada.

```bash
git clone https://github.com/DaviGSantana/DroidSentry.git
cd DroidSentry
npm install
npm run iocs          # baixa as bases públicas de indicadores
npm run build         # build de produção do front-end
```

No Windows, `install.bat` faz a preparação completa (Node, Python, ADB do Google, atalho).

### Preparar o aparelho

1. Em **Configurações → Sobre o telefone**, toque 7 vezes em **Número da versão**.
2. Ative **Depuração USB** em **Opções do desenvolvedor**.
3. Conecte o cabo, escolha **Transferência de arquivos** e aceite a chave RSA.
4. Instale o driver USB do fabricante (Samsung, Motorola, etc.; Pixel usa o Google USB Driver).

> Desative a depuração USB ao concluir.

---

## Uso

```bash
npm run dev        # servidor de desenvolvimento em 127.0.0.1:3000
npm run app        # abre a interface Electron
npm run build      # build de produção
npm run dist       # instalador NSIS + executável portátil
npm test           # suíte de testes
npm run iocs       # atualiza as bases de indicadores
```

Na interface, o fluxo habitual é:

1. **Monitorar → Conexão USB** para confirmar que o aparelho está estável.
2. **Monitorar → Aplicativos** para uma varredura inicial e a pontuação.
3. **Investigar → Caçada ao vivo** durante o uso do aparelho para correlacionar tráfego.
4. **Proteger → Auditoria** para o relatório de conformidade.
5. **Proteger → Bloqueio** para aplicar as contramedidas.
6. **Monitorar → Relatórios** para exportar o resultado (HTML, JSON ou CSV).

### Interface

- **Tema claro/escuro**: o botão no rodapé da barra lateral alterna entre claro, escuro e automático
  (segue o sistema). A escolha fica memorizada.
- **Atalhos de teclado**: `Alt`+`1`…`9` vai direto para uma seção, `Ctrl`+`K` foca a busca de aplicativos e
  `Esc` fecha o painel de detalhes. O botão **Sobre** mostra a lista completa.
- A última tela usada é restaurada ao abrir o programa.

### Chaves de API

| Serviço | Onde salvar | Observação |
|---|---|---|
| VirusTotal | `data/vt.key` ou `VT_API_KEY` | Chave gratuita. Apenas o hash é enviado. A API pública não permite uso comercial. |

---

## Desenvolvimento

### Testes

```bash
npm test                                        # suíte completa
node --test test/flap-simulation.test.js        # simulação de flapping do ADB
npx electron . --selftest                       # smoke test do empacotamento Electron
```

A suíte cobre parsing, heurísticas, detecção de flapping e comportamento de queda de conexão.

### Estrutura do repositório

```
DroidSentry/
├── app/                    # Interface (React + Next.js App Router)
│   ├── api/                # API Routes: scan, audit, hunt, dns, pcapdroid, …
│   ├── views/              # Telas: dashboard, hunt, audit, block, pcapdroid, …
│   ├── page.js             # Orquestração de estado e navegação
│   └── globals.css         # Design system
├── lib/                    # Núcleo de análise (Node.js puro, testável)
├── electron/               # Processo principal, log, auto-update, ícone, licença
├── python/                 # Motor de análise estática, YARA, avaliação de falsos positivos
├── rules/                  # Regras YARA e campanhas conhecidas
├── iocs/                   # Indicadores próprios (txt) + bases baixadas (json)
├── scripts/                # Atualizador de bases e instalador PowerShell
├── test/                   # Testes automatizados (node:test)
├── data/                   # Dados de execução (não versionado)
└── tools/                  # ADB e dependências externas (não versionado)
```

### Convenções

- Código, nomes de função e mensagens de log em **inglês**; interface e documentação em **português**.
- Nenhum módulo de `lib/` importa de `app/` — o núcleo é testável de forma isolada.
- Toda alteração em `lib/` precisa de teste correspondente em `test/`.
- Ações destrutivas (desinstalar, desativar, bloquear) nunca recebem retentativa automática.

---

## Segurança

- O servidor local escuta **apenas** em `127.0.0.1`, com porta efêmera.
- O `BrowserWindow` usa `contextIsolation: true`, `sandbox: true` e `nodeIntegration: false`.
- Requisições de permissão do renderer são **negadas por padrão**.
- Navegação para fora da origem local é bloqueada; links externos abrem no navegador.
- A telemetria é **opt-in** (`DROIDSENTRY_TELEMETRY=1`) e está desligada por padrão.
- Registro de ações sensíveis em formato estruturado, com metadados.
- O executável não é assinado por padrão. O Windows pode exibir o aviso do SmartScreen; use
  **"Executar assim mesmo"** se trust no binário.

### Relato de vulnerabilidade

Não abra issues públicas para falhas de segurança. Escreva para
`cyberdgsecurity20@proton.me` com passos de reprodução e impacto.

---

## Limitações conhecidas

Estão documentadas de forma deliberada e fazem parte do escopo do produto:

- **Não há proteção em tempo real** sem o aparelho conectado. O bloqueio por DNS, porém, persiste.
- **Código empacotado não é desempacotado.** O programa avisa quando só viu a casca do APK.
- **Sem root** não há leitura de dados privados nem de memória de processos.
- **A caçada amostra a cada 1–2 segundos**: conexões e telas muito rápidas escapam.
- **URLs montadas ou cifradas em tempo de execução** não aparecem na análise estática.
- **A auditoria não enxerga firmware** nem apps com privilégio de sistema.
- **"Sem indícios fortes" não significa limpo.** Nenhum antivírus detecta tudo.
- **O APK não é desempacotado nem ofuscado** nos casos de código nativo — a análise para em strings e YARA.
- **A captura do PCAPdroid ainda não foi validada com o aplicativo instalado no aparelho** (porta 50000);
  o restante da integração está implementado e documentado em [STATUS.md](STATUS.md).
- **O instalador não é assinado com certificado de Code Signing**, então o Windows exibe o aviso do SmartScreen.

---

## Licença

Distribuído sob a licença MIT. Veja [LICENSE](LICENSE).

O uso desta ferramenta em dispositivos de terceiros **sem autorização explícita** pode ser ilegal,
dependendo da jurisdição. A responsabilidade é de quem opera a ferramenta.

---

## Contribuição

Contribuições são bem-vindas. Leia [CONTRIBUTING.md](CONTRIBUTING.md) antes de abrir um PR.

- Mantenha o estilo do código existente e escreva testes para qualquer mudança em `lib/`.
- Descreva o comportamento esperado antes da implementação, quando a mudança for relevante.
- Nunca inclua dados de Apparatus reais, chaves de API ou logs com informação identificável.

<p align="center">
  Feito com atenção por <a href="https://github.com/DaviGSantana">DaviGSantana</a>
</p>
