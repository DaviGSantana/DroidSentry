// Regras iniciais, genéricas. Indicam algo a investigar, não confirmam malware.
rule bot_telegram_embutido
{
  meta:
    description = "Chamada à API de bot do Telegram com token no código (usada para exfiltrar dados; há usos legítimos)"
    points = 25
  strings:
    $url = /api\.telegram\.org\/bot[0-9]{6,12}:[A-Za-z0-9_-]{30,}/
  condition:
    $url
}

rule webhook_discord_embutido
{
  meta:
    description = "Webhook do Discord no código"
    points = 20
  strings:
    $url = /discord(app)?\.com\/api\/webhooks\/[0-9]{10,}\/[A-Za-z0-9_-]{30,}/
  condition:
    $url
}

rule ferramentas_de_root
{
  meta:
    description = "Referências a obtenção de root e remontagem do sistema"
    points = 15
  strings:
    $a = "mount -o remount,rw /system"
    $b = "chmod 6755"
    $c = "/system/xbin/su"
    $d = "pm install -r -d"
  condition:
    2 of them
}
