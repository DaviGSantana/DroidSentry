# Instalador do DroidSentry (Windows 10/11). Texto sem acentos para funcionar no PowerShell 5.1.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root

function Step($t) { Write-Host "`n== $t" -ForegroundColor Cyan }

function Refresh-Path {
  $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User') + ";$env:ProgramFiles\nodejs"
}

# Roda um programa e para tudo se ele falhar (o PowerShell nao faz isso sozinho).
function Run($exe, [string[]]$params) {
  & $exe @params
  if ($LASTEXITCODE -ne 0) { throw "Falhou: $exe $($params -join ' ') (codigo $LASTEXITCODE)" }
}

function Test-Node {
  $cmd = Get-Command node -ErrorAction SilentlyContinue
  if (-not $cmd) { return $false }
  $v = [version]((& node -v).TrimStart('v'))
  return $v -ge [version]'22.12.0'
}

function Find-Python {
  $list = @()
  foreach ($v in '3.13', '3.12', '3.11') {
    $n = $v.Replace('.', '')
    $list += "$env:LOCALAPPDATA\Programs\Python\Python$n\python.exe"
    $list += "$env:ProgramFiles\Python$n\python.exe"
  }
  $cmd = Get-Command python -ErrorAction SilentlyContinue
  if ($cmd) { $list += $cmd.Source }
  foreach ($p in $list) {
    if (-not (Test-Path -LiteralPath $p)) { continue }
    # o atalho da Microsoft Store existe mas nao executa
    try { & $p -c "import sys; sys.exit(0 if (3,11) <= sys.version_info < (3,14) else 1)" 2>$null } catch { continue }
    if ($LASTEXITCODE -eq 0) { return $p }
  }
  return $null
}

function Winget-Install($id) {
  if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
    throw "O winget nao foi encontrado. Instale o 'Instalador de Aplicativo' pela Microsoft Store, ou instale manualmente: Node.js LTS e Python 3.12."
  }
  Run winget @('install', '--id', $id, '--exact', '--source', 'winget', '--accept-package-agreements', '--accept-source-agreements')
  Refresh-Path
}

try {
  Write-Host 'Este instalador vai preparar o DroidSentry. Ele precisa de internet e pode pedir permissao de administrador.'
  Write-Host 'Sera baixado, se faltar: Node.js LTS, Python 3.12, Android Platform Tools (Google) e bibliotecas.'
  Write-Host 'Ao continuar, voce aceita os termos desses programas, incluindo os do Android SDK:'
  Write-Host '  https://developer.android.com/studio/terms'
  if ((Read-Host 'Continuar? (S/N)') -notmatch '^[sS]') { exit 1 }

  Refresh-Path
  Step 'Node.js'
  if (-not (Test-Node)) { Winget-Install 'OpenJS.NodeJS.LTS' }
  # versao antiga instalada: winget install nao atualiza
  if (-not (Test-Node) -and (Get-Command winget -ErrorAction SilentlyContinue)) { & winget upgrade --id OpenJS.NodeJS.LTS --exact --source winget --accept-package-agreements --accept-source-agreements; Refresh-Path }
  if (-not (Test-Node)) { throw 'Node.js 22.12 ou superior nao encontrado. Atualize o Node.js e rode de novo.' }
  Write-Host "OK $(& node -v)"

  Step 'Python'
  $python = Find-Python
  if (-not $python) { Winget-Install 'Python.Python.3.12'; $python = Find-Python }
  if (-not $python) { throw 'Python 3.11 a 3.13 nao encontrado.' }
  Write-Host "OK $python"

  Step 'Android Platform Tools (adb)'
  $adb = Join-Path $root 'tools\platform-tools\adb.exe'
  if (-not (Test-Path -LiteralPath $adb)) {
    $zip = Join-Path $env:TEMP "platform-tools-$PID.zip"
    Invoke-WebRequest -UseBasicParsing -Uri 'https://dl.google.com/android/repository/platform-tools-latest-windows.zip' -OutFile $zip
    New-Item -ItemType Directory -Force -Path (Join-Path $root 'tools') | Out-Null
    Expand-Archive -LiteralPath $zip -DestinationPath (Join-Path $root 'tools') -Force
    Remove-Item -LiteralPath $zip
  }
  $sig = Get-AuthenticodeSignature -LiteralPath $adb
  if ($sig.Status -ne 'Valid') { Write-Host "Aviso: assinatura digital do adb.exe nao verificada ($($sig.Status))." -ForegroundColor Yellow }
  Run $adb @('version')

  Step 'Bibliotecas Python'
  $venvPython = Join-Path $root '.venv\Scripts\python.exe'
  if (-not (Test-Path -LiteralPath $venvPython)) { Run $python @('-m', 'venv', '.venv') }
  Run $venvPython @('-m', 'pip', 'install', '--disable-pip-version-check', '-r', 'python\requirements.txt')
  # testa o que o motor realmente usa; o YARA e opcional
  & $venvPython -I -X utf8 python\engine.py selftest | Tee-Object -Variable selftest | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'O motor de analise nao carregou. Veja o erro acima.' }
  if ("$selftest" -match '"yara": false') {
    Write-Host 'Aviso: o Windows bloqueou o YARA (politica de controle de aplicativos).' -ForegroundColor Yellow
    Write-Host 'O DroidSentry funciona sem ele, mas as regras YARA nao serao aplicadas.' -ForegroundColor Yellow
  }

  # arquivos em uso travam a reinstalacao
  Get-Process electron -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($root, [StringComparison]::OrdinalIgnoreCase) } | Stop-Process -Force

  Step 'Bibliotecas da interface'
  Run npm.cmd @('ci', '--no-audit', '--no-fund')

  Step 'Indicadores de ameacas'
  & npm.cmd run iocs
  if ($LASTEXITCODE -ne 0) { Write-Host 'Aviso: nao foi possivel baixar os indicadores agora. Rode "npm run iocs" depois.' -ForegroundColor Yellow }

  Step 'Compilando a interface'
  # rota de versoes anteriores: sobra ao extrair por cima e quebra a compilacao
  $old = Join-Path $root 'app\api\live'
  if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Recurse -Force }
  & npm.cmd run build
  if ($LASTEXITCODE -ne 0) {
    # se o compilador nativo for bloqueado, o webpack funciona com a versao WebAssembly
    Write-Host 'Tentando o compilador alternativo...' -ForegroundColor Yellow
    Run npm.cmd @('run', 'build', '--', '--webpack')
  }

  Step 'Janela do programa'
  $electron = Join-Path $root 'node_modules\electron\dist\electron.exe'
  $desktopOk = $false
  try {
    Run npm.cmd @('exec', '--no', '--', 'install-electron')
    # abre o motor sem janela: confirma que o Windows nao bloqueia o programa
    $test = Start-Process -FilePath $electron -ArgumentList "`"$root`"", '--selftest' -PassThru
    $null = $test.Handle  # sem isto o PowerShell 5.1 nao informa o codigo de saida
    if (-not $test.WaitForExit(120000)) { $test.Kill(); throw 'o teste passou de 2 minutos' }
    if ($test.ExitCode -ne 0) { throw "o teste terminou com codigo $($test.ExitCode)" }
    $desktopOk = $true
    Write-Host 'OK'
  } catch {
    Write-Host "Aviso: a janela propria nao funcionou neste PC ($($_.Exception.Message))." -ForegroundColor Yellow
    Write-Host 'O DroidSentry vai abrir numa janela do Microsoft Edge, com as mesmas funcoes.' -ForegroundColor Yellow
  }
  # o iniciar.bat le este arquivo para saber como abrir
  Set-Content -LiteralPath (Join-Path $root 'modo.txt') -Value $(if ($desktopOk) { 'janela' } else { 'edge' }) -Encoding ASCII

  Step 'Atalhos'
  try {
    $shell = New-Object -ComObject WScript.Shell
    foreach ($folder in 'Desktop', 'Programs') {
      $link = $shell.CreateShortcut((Join-Path ([Environment]::GetFolderPath($folder)) 'DroidSentry.lnk'))
      if ($desktopOk) { $link.TargetPath = $electron; $link.Arguments = "`"$root`"" }
      else { $link.TargetPath = Join-Path $root 'iniciar.bat' }
      $link.WorkingDirectory = $root
      $link.IconLocation = Join-Path $root 'electron\icon.ico'
      $link.Save()
    }
  } catch { Write-Host 'Aviso: atalho nao criado. Use o iniciar.bat.' -ForegroundColor Yellow }

  Write-Host "`nInstalacao concluida." -ForegroundColor Green
  Write-Host 'No celular, uma vez: Configuracoes > Sobre o telefone > toque 7 vezes em "Numero da versao";'
  Write-Host 'depois Opcoes do desenvolvedor > ative "Depuracao USB". Conecte o cabo, aceite a chave e abra o DroidSentry (atalho na area de trabalho ou no menu Iniciar).'
} catch {
  Write-Host "`nA instalacao parou: $($_.Exception.Message)" -ForegroundColor Red
  exit 1
}
