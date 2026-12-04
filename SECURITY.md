# Política de Segurança

## Versões suportadas

| Versão | Recebe correções de segurança |
|---------|-------------------------------|
| 1.0.x  | ✅ Sim                        |

## Relato de vulnerabilidade

**Não abra issue pública para falhas de segurança.** Issues são visíveis para todos e podem ser
exploradas antes de uma correção existir.

Escreva para `cyberdgsecurity20@proton.me` com:

- Descrição do problema e impacto
- Passos de reprodução (idealmente um APK de teste ou comandos ADB)
- Versão do DroidSentry e do sistema operacional
- Versão do Android e modelo do aparelho, se aplicável

Você receberá confirmação de recebimento em até 72 horas. A correção será publicada em uma
release, e o relato será creditado no changelog, salvo se preferir o contrário.

## Escopo

O que conta como vulnerabilidade:

- Escalada de privilégio no host a partir do DroidSentry
- Execução de código arbitrário no host via entrada do usuário
- Vazamento de dados do aparelho para terceiros sem consentimento
- Bypass das proteções de conexão/estabilidade que exponha o aparelho
- Falha na criptografia da quarentena (AES-GCM)

O que **não** conta:

- O produto não ser um antivírus completo (limite documentado)
- Ausência de análise de apps de sistema sem root (limite documentado)
- Falsos positivos de heurística — reporte como issue normal
- Comportamento de terceiros (VirusTotal, Cymru, abuse.ch)

## Práticas já implementadas

- Servidor local restrito a `127.0.0.1` com porta efêmera
- `contextIsolation: true`, `sandbox: true`, `nodeIntegration: false`
- Permissões do renderer negadas por padrão
- Navegação externa bloqueada; links abertos no navegador do sistema
- Telemetria opt-in (`DROIDSENTRY_TELEMETRY=1`), desligada por padrão
- Quarentena cifrada com AES-GCM, chave local por aparelho
- Retentativa automática restrita a operações de leitura
