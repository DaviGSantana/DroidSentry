; Customizações NSIS do instalador do DroidSentry
;
; Macros suportados pelo electron-builder:
;   customInit       - executado dentro de .onInit (antes da interface)
;   customInstall    - executado ao final da instalação
;   customUnInstall  - executado durante a desinstalação
;   customRemoveFiles- controle sobre a remoção de arquivos
;
; Não definir "Function .onInit" aqui: o electron-builder já define e isso quebra a compilação.

!macro customInit
  ; O DroidSentry funciona melhor sem privilégios elevados.
  ; Avisar, mas não impedir a instalação.
  UserInfo::GetAccountType
  Pop $0
  ${If} $0 == "Admin"
    MessageBox MB_ICONINFORMATION|MB_OK "Detectado modo administrador.$\n$\nO DroidSentry funciona melhor sem privilégios elevados:$\ndesative a execução como administrador antes de abrir o programa."
  ${EndIf}
!macroend

!macro customInstall
  ; Confirma a instalação e lembra onde o atalho foi criado.
  WriteRegStr HKCU "Software\DroidSentry" "InstallPath" "$INSTDIR"
  WriteRegStr HKCU "Software\DroidSentry" "Version" "${VERSION}"
!macroend

!macro customUnInstall
  ; Os dados de quarentena, histórico e logs NÃO são removidos na desinstalação.
  ; O usuário pode apagá-los manualmente em %APPDATA%\DroidSentry.
  MessageBox MB_YESNO|MB_ICONQUESTION "Deseja remover também os dados do DroidSentry?$\n$\n(Quarentena, histórico e logs em %APPDATA%\DroidSentry)$\n$\nEscolha 'Não' para manter os dados." IDYES RemoveData
  Goto Done
  RemoveData:
    RMDir /r "$APPDATA\DroidSentry"
  Done:
!macroend
