; NSIS customizations for DroidSentry installer

!macro customPreInit
; Verificar se ADB está disponível
!insertmacro ExecShell "open" "$SYSDIR\cmd.exe" "/c where adb >nul 2>&1 || echo ADB nao encontrado"
!macroend

!macro customPostInstall
; Criar atalho na área de trabalho se solicitado
; Nada extra necessário - electron-builder já faz isso
!macroend

!macro customUninstallConfirm
MessageBox MB_YESNO|MB_ICONQUESTION "Tem certeza que deseja desinstalar o DroidSentry?$\n$\nOs dados de quarentena e logs NÃO serão removidos." IDYES +2
Abort
!macroend

Function .onInit
  ; Verificar se está rodando como administrador (não necessário, mas avisamos)
  UserInfo::GetAccountType
  Pop $0
  StrCmp $0 "Admin" 0 NotAdmin
  MessageBox MB_ICONINFORMATION "Detectado modo administrador. O DroidSentry funciona melhor sem privilégios elevados."
  NotAdmin:
FunctionEnd