Unicode true
!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"
!include "FileFunc.nsh"
!include "nsDialogs.nsh"

!ifdef NSIS_WIN32_MAKENSIS
  !define COMPILER_PATH_SEPARATOR "\"
!else
  !define COMPILER_PATH_SEPARATOR "/"
!endif
!searchreplace INSTALLER_LANGUAGES "${__FILEDIR__}/../translations/windows/nsis" "/" "${COMPILER_PATH_SEPARATOR}"
!searchreplace INSTALLER_ICON "${__FILEDIR__}/../resources/icons/app.ico" "/" "${COMPILER_PATH_SEPARATOR}"

!ifndef APP_VERSION
!define APP_VERSION "0.5.2-dev.1"
!endif
!ifndef APP_NUMERIC_VERSION
!define APP_NUMERIC_VERSION "0.5.2.0"
!endif
!ifndef APP_ARCH
!define APP_ARCH "x64"
!endif
!ifndef PAYLOAD
  !define PAYLOAD "../bundle"
!endif
!ifndef OUTPUT
  !define OUTPUT "../dist/Peko-${APP_VERSION}-windows-${APP_ARCH}-setup.exe"
!endif
!searchreplace OUTPUT_FILE "${OUTPUT}" "/" "${COMPILER_PATH_SEPARATOR}"
!searchreplace LICENSE_FILE "${PAYLOAD}/LICENSE" "/" "${COMPILER_PATH_SEPARATOR}"
  !define PRODUCT_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Peko"
  !define LEGACY_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\ClashOfRust"
  !define APP_MUTEX "Local\Peko.Desktop"
  !define LEGACY_APP_MUTEX "Local\ClashOfRust.Desktop"
  !define APP_EXIT_EVENT "Local\Peko.Exit"
  !define LEGACY_APP_EXIT_EVENT "Local\ClashOfRust.Exit"

  !define PRODUCT_HIVE HKLM
  RequestExecutionLevel admin

Name "Peko"
OutFile "${OUTPUT_FILE}"
InstallDir "$PROGRAMFILES64\Peko"
InstallDirRegKey ${PRODUCT_HIVE} "${PRODUCT_KEY}" "InstallLocation"
SetCompressor /SOLID lzma
!if "${APP_ARCH}" == "arm64"
  SetCompressorDictSize 64
!else
  SetCompressorDictSize 128
!endif
ShowInstDetails show
ShowUninstDetails show
VIProductVersion "${APP_NUMERIC_VERSION}"

!macro InstallerVersionInfo LANGUAGE DESCRIPTION
  VIAddVersionKey "/LANG=${LANGUAGE}" "ProductName" "Peko"
  VIAddVersionKey "/LANG=${LANGUAGE}" "FileDescription" "${DESCRIPTION}"
  VIAddVersionKey "/LANG=${LANGUAGE}" "FileVersion" "${APP_VERSION}"
  VIAddVersionKey "/LANG=${LANGUAGE}" "ProductVersion" "${APP_VERSION}"
  VIAddVersionKey "/LANG=${LANGUAGE}" "LegalCopyright" "Peko contributors · GPL-3.0-only"
!macroend

!define MUI_ABORTWARNING
!define MUI_ICON "${INSTALLER_ICON}"
!define MUI_UNICON "${INSTALLER_ICON}"
!define MUI_LANGDLL_ALLLANGUAGES
!define MUI_LANGDLL_WINDOWTITLE "Peko"
!define MUI_LANGDLL_INFO "请选择安装语言 / Please select a language."
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "${LICENSE_FILE}"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
  !define MUI_FINISHPAGE_RUN
  !define MUI_FINISHPAGE_RUN_FUNCTION LaunchClient
  !define MUI_FINISHPAGE_RUN_TEXT "$(InstallerLaunch)"
  !define MUI_FINISHPAGE_SHOWREADME ""
  !define MUI_FINISHPAGE_SHOWREADME_TEXT "$(InstallerAddShortcuts)"
  !define MUI_FINISHPAGE_SHOWREADME_FUNCTION CreateShortcuts
  !define MUI_FINISHPAGE_NOREBOOTSUPPORT
  !define MUI_PAGE_CUSTOMFUNCTION_SHOW ShowCliPathOption
  !define MUI_PAGE_CUSTOMFUNCTION_LEAVE SaveCliPathOption
!insertmacro MUI_PAGE_FINISH
UninstPage custom un.DataOptions un.DataOptionsLeave
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH
Var ExistingDir
Var LegacyClashDir
Var LegacyClashHive
Var TargetDir
Var ResultCode
Var KeepAutostart
Var UpdateMode
Var UpdateBackup
Var UpdateUiBackup
Var UpdateCoreBackup
Var UpdateDriverBackup
Var UpdateManifestBackup
Var UpdateLauncherBackup
Var UpdateUninstallerBackup
Var UpdateNetworkInstalled
Var WaitDirectory
Var WaitPid
Var DeleteUserData
Var UserDataDir
Var DataOptionsDialog
Var DeleteDataCheckbox
Var InstallStage
Var InstallFile
Var InstallTarget
Var InstallWin32Error
Var InstallFailureCode
Var CliPathCheckbox
Var CliPathSelected

!include /CHARSET=UTF8 "${INSTALLER_LANGUAGES}${COMPILER_PATH_SEPARATOR}en.nsh"
!include /CHARSET=UTF8 "${INSTALLER_LANGUAGES}${COMPILER_PATH_SEPARATOR}zh-CN.nsh"
!insertmacro MUI_RESERVEFILE_LANGDLL

!macro Payload ACTION
  !insertmacro ${ACTION} "${PAYLOAD}/peko.exe" "." "peko.exe"
  !insertmacro ${ACTION} "${PAYLOAD}/peko-desktop-ui.exe" "." "peko-desktop-ui.exe"
  !insertmacro ${ACTION} "${PAYLOAD}/peko-cli.exe" "." "peko-cli.exe"
  !insertmacro ${ACTION} "${PAYLOAD}/peko-tun-launcher.exe" "." "peko-tun-launcher.exe"
  !insertmacro ${ACTION} "${PAYLOAD}/LICENSE" "." "LICENSE"
  !insertmacro ${ACTION} "${INSTALLER_ICON}" "resources" "peko-${APP_VERSION}.ico"
  !insertmacro ${ACTION} "${PAYLOAD}/resources/meow.exe" "resources" "meow.exe"
  !insertmacro ${ACTION} "${PAYLOAD}/resources/wintun.dll" "resources" "wintun.dll"
  !insertmacro ${ACTION} "${PAYLOAD}/resources/Meow-LICENSE.txt" "resources" "Meow-LICENSE.txt"
  !insertmacro ${ACTION} "${PAYLOAD}/resources/Wintun-LICENSE.txt" "resources" "Wintun-LICENSE.txt"
  !insertmacro ${ACTION} "${PAYLOAD}/resources/GeoIP.dat" "resources" "GeoIP.dat"
  !insertmacro ${ACTION} "${PAYLOAD}/resources/GeoSite.dat" "resources" "GeoSite.dat"
  !insertmacro ${ACTION} "${PAYLOAD}/resources/Country.mmdb" "resources" "Country.mmdb"
  !insertmacro ${ACTION} "${PAYLOAD}/resources/ASN.mmdb" "resources" "ASN.mmdb"
  !insertmacro ${ACTION} "${PAYLOAD}/resources/geodata.json" "resources" "geodata.json"
  !insertmacro ${ACTION} "${PAYLOAD}/resources/core.json" "resources" "core.json"
  !insertmacro ${ACTION} "${PAYLOAD}/resources/default.yaml" "resources" "default.yaml"
  !insertmacro ${ACTION} "${PAYLOAD}/resources/settings-defaults.json" "resources" "settings-defaults.json"
  !insertmacro ${ACTION} "${PAYLOAD}/resources/THIRD-PARTY-NOTICES.txt" "resources" "THIRD-PARTY-NOTICES.txt"
  !insertmacro ${ACTION} "${__FILEDIR__}/../resources/fonts/LICENSE.txt" "resources" "SourceHanSans-LICENSE.txt"
  !insertmacro ${ACTION} "${__FILEDIR__}/../resources/fonts/LICENSE-NotoEmoji.txt" "resources" "NotoEmoji-LICENSE.txt"
  !insertmacro ${ACTION} "${__FILEDIR__}/../resources/countries/LICENSE-Unicode.txt" "resources" "Unicode-LICENSE.txt"
  !insertmacro ${ACTION} "${PAYLOAD}/resources/ip-check/LICENSE" "resources/ip-check" "LICENSE"
  !insertmacro ${ACTION} "${PAYLOAD}/resources/ip-check/SOURCE.md" "resources/ip-check" "SOURCE.md"
!macroend

!macro PreflightFile SOURCE DIRECTORY NAME
  StrCpy $InstallFile "${DIRECTORY}/${NAME}"
  !searchreplace NATIVE_DIRECTORY "${DIRECTORY}" "/" "\"
  StrCpy $InstallTarget "$INSTDIR\${NATIVE_DIRECTORY}\${NAME}"
  ClearErrors
  CreateDirectory "$INSTDIR\${NATIVE_DIRECTORY}"
  !undef NATIVE_DIRECTORY
  ${If} ${Errors}
    StrCpy $InstallWin32Error 0
    Call FailInstallWrite
  ${EndIf}
  Call ProbeWritable
!macroend

!macro ExtractFile SOURCE DIRECTORY NAME
  StrCpy $InstallFile "${DIRECTORY}/${NAME}"
  StrCpy $InstallWin32Error 0
  ClearErrors
  !searchreplace NATIVE_DIRECTORY "${DIRECTORY}" "/" "\"
  SetOutPath "$INSTDIR\${NATIVE_DIRECTORY}"
  !undef NATIVE_DIRECTORY
  ${If} ${Errors}
    Call FailInstallWrite
  ${EndIf}
  !searchreplace SOURCE_FILE "${SOURCE}" "/" "${COMPILER_PATH_SEPARATOR}"
  File "/oname=${NAME}" "${SOURCE_FILE}"
  !undef SOURCE_FILE
  ${If} ${Errors}
    Call FailInstallWrite
  ${EndIf}
!macroend

!macro BackupUpdateFile NAME STATE
  ${If} ${FileExists} "$INSTDIR\${NAME}"
    ClearErrors
    Rename "$INSTDIR\${NAME}" "$INSTDIR\${NAME}.update-backup"
    ${If} ${Errors}
      Call RestoreUpdate
      SetErrorLevel 6
      Abort
    ${EndIf}
    StrCpy ${STATE} 1
  ${Else}
    StrCpy ${STATE} 2
  ${EndIf}
!macroend

!macro RestoreUpdateFile NAME STATE
  ${If} ${STATE} == 1
    Delete "$INSTDIR\${NAME}"
    Rename "$INSTDIR\${NAME}.update-backup" "$INSTDIR\${NAME}"
  ${ElseIf} ${STATE} == 2
    Delete "$INSTDIR\${NAME}"
  ${EndIf}
  StrCpy ${STATE} 0
!macroend

Function SaveInstallFailure
  Push $0
  ClearErrors
  FileOpen $0 "$EXEDIR\installer-failure.json" w
  ${IfNot} ${Errors}
    FileWrite $0 '{"schema":1,"stage":"$InstallStage","file":"$InstallFile","win32_error":$InstallWin32Error,"exit_code":$InstallFailureCode}$\r$\n'
    FileClose $0
  ${EndIf}
  Pop $0
FunctionEnd

Function FailInstallWrite
  Call SaveInstallFailure
  Call RestoreUpdate
  SetErrorLevel $InstallFailureCode
  IfSilent write_failed_silent
    MessageBox MB_OK|MB_ICONSTOP "$(InstallerWriteFailed)"
  write_failed_silent:
  Abort
FunctionEnd

Function ProbeWritable
  Push $0
  Push $1
  Push $2
  Push $3
  StrCpy $2 0
  probe_write_retry:
    StrCpy $3 0
    System::Call 'kernel32::CreateFileW(w "$InstallTarget", i 0x40010000, i 7, p 0, i 3, i 0, p 0) p.r0 ?e'
    Pop $InstallWin32Error
    ${If} $0 == -1
    ${AndIf} $InstallWin32Error == 2
      System::Call 'kernel32::CreateFileW(w "$InstallTarget", i 0x40010000, i 7, p 0, i 1, i 0x100, p 0) p.r0 ?e'
      Pop $InstallWin32Error
      ${If} $0 != -1
        StrCpy $3 1
      ${EndIf}
    ${EndIf}
    ${If} $0 != -1
      System::Call 'kernel32::CloseHandle(p r0)'
      ${If} $3 == 1
        Delete "$InstallTarget"
      ${EndIf}
      Pop $3
      Pop $2
      Pop $1
      Pop $0
      Return
    ${EndIf}
    ${If} $InstallWin32Error == 32
    ${OrIf} $InstallWin32Error == 33
      ${If} $2 < 50
        IntOp $2 $2 + 1
        Sleep 100
        Goto probe_write_retry
      ${EndIf}
    ${EndIf}
    Pop $3
    Pop $2
    Pop $1
    Pop $0
    Call FailInstallWrite
FunctionEnd

Function LaunchClient
  ; Give the ordinary desktop process the foreground, not the elevated wizard.
  IfSilent launch_done
  ${If} $UpdateMode == 1
    Return
  ${EndIf}
  HideWindow
  ClearErrors
  ExecWait '"$INSTDIR\peko.exe" --launch-after-install' $ResultCode
  ${If} ${Errors}
    StrCpy $ResultCode 1
  ${EndIf}
  ${If} $ResultCode != 0
    MessageBox MB_OK|MB_ICONINFORMATION "$(InstallerLaunchFromStart)"
  ${EndIf}
  launch_done:
FunctionEnd

Function ShowCliPathOption
  ${NSD_SetState} $mui.FinishPage.Run ${BST_CHECKED}
  ; Match MUI2 Finish.nsh (Run at 90u and ShowReadme at 110u, both 120u x 195u x 10u)
  ; using native dialog units rather than repositioning controls before nsDialogs::Show.
  ${NSD_CreateCheckbox} 120u 130u 195u 10u "$(InstallerAddCliPath)"
  Pop $CliPathCheckbox
  SetCtlColors $CliPathCheckbox "${MUI_TEXTCOLOR}" "${MUI_BGCOLOR}"
  ${NSD_SetState} $CliPathCheckbox $CliPathSelected
FunctionEnd

Function SaveCliPathOption
  ${NSD_GetState} $CliPathCheckbox $CliPathSelected
  Call ApplyCliPathOption
FunctionEnd

Function ApplyCliPathOption
  ${If} $CliPathSelected == ${BST_CHECKED}
    StrCpy $1 "--windows-cli-path-add"
  ${Else}
    StrCpy $1 "--windows-cli-path-remove"
  ${EndIf}
  ClearErrors
  StrCpy $ResultCode 1
  ExecWait '"$INSTDIR\peko-tun-launcher.exe" $1' $ResultCode
  ${IfNot} ${Errors}
  ${AndIf} $ResultCode == 0
    WriteRegDWORD ${PRODUCT_HIVE} "${PRODUCT_KEY}" "CliPathEnabled" $CliPathSelected
    Return
  ${EndIf}
  DetailPrint "$(InstallerCliPathFailed)"
  IfSilent path_done
  MessageBox MB_OK|MB_ICONEXCLAMATION "$(InstallerCliPathFailed)"
  path_done:
FunctionEnd

!macro CheckRunningFor MUTEX PREFIX
  System::Call 'kernel32::OpenMutexW(i 0x100000, i 0, w "${MUTEX}") p.r0'
  ${If} $0 != 0
    System::Call 'kernel32::CloseHandle(p r0)'
    IfSilent ${PREFIX}silent ${PREFIX}interactive
    ${PREFIX}interactive:
      MessageBox MB_OK|MB_ICONEXCLAMATION "$(InstallerClientRunning)"
    ${PREFIX}silent:
      SetErrorLevel 3
      Abort
  ${EndIf}
!macroend

!macro CheckRunning PREFIX
  !insertmacro CheckRunningFor "${APP_MUTEX}" "${PREFIX}"
  !insertmacro CheckRunningFor "${LEGACY_APP_MUTEX}" "${PREFIX}legacy_"
!macroend

Function .onInit
!if "${APP_ARCH}" == "arm64"
  ${IfNot} ${IsNativeARM64}
    MessageBox MB_OK|MB_ICONSTOP "$(InstallerRequiresArm64)"
    SetErrorLevel 4
    Abort
  ${EndIf}
!else if "${APP_ARCH}" == "x64"
  ${IfNot} ${RunningX64}
    MessageBox MB_OK|MB_ICONSTOP "$(InstallerRequiresX64)"
    SetErrorLevel 4
    Abort
  ${EndIf}
!else
  !error "APP_ARCH must be x64 or arm64"
!endif
  SetRegView 64
    SetShellVarContext all
  StrCpy $ExistingDir ""
  StrCpy $LegacyClashDir ""
  StrCpy $LegacyClashHive 0
  StrCpy $TargetDir ""
  StrCpy $KeepAutostart 0
  StrCpy $UpdateMode 0
  StrCpy $UpdateBackup 0
  StrCpy $UpdateUiBackup 0
  ClearErrors
  ReadRegDWORD $CliPathSelected ${PRODUCT_HIVE} "${PRODUCT_KEY}" "CliPathEnabled"
  ${If} ${Errors}
    ClearErrors
    ReadRegDWORD $CliPathSelected ${PRODUCT_HIVE} "${LEGACY_KEY}" "CliPathEnabled"
    ${If} ${Errors}
      ClearErrors
      ReadRegDWORD $CliPathSelected HKCU "${LEGACY_KEY}" "CliPathEnabled"
      ${If} ${Errors}
        StrCpy $CliPathSelected ${BST_CHECKED}
      ${EndIf}
    ${EndIf}
  ${EndIf}
  ${GetParameters} $0
  ClearErrors
  ${GetOptions} $0 "/UPDATE" $1
  ${IfNot} ${Errors}
    StrCpy $UpdateMode 1
  ${EndIf}
  StrCpy $WaitDirectory ""
  StrCpy $WaitPid ""
  ${GetOptions} $0 "/PEKOWAITDIR=" $WaitDirectory
  ${If} $WaitDirectory == ""
    ${GetOptions} $0 "/CORWAITDIR=" $WaitDirectory
  ${EndIf}
  ${GetOptions} $0 "/PEKOWAITPID=" $WaitPid
  ${If} $WaitPid == ""
    ${GetOptions} $0 "/CORWAITPID=" $WaitPid
  ${EndIf}
  ClearErrors
  Call WaitForHandoff
  ${If} $UpdateMode == 0
    !insertmacro MUI_LANGDLL_DISPLAY
  ${EndIf}
  ReadRegStr $ExistingDir ${PRODUCT_HIVE} "${PRODUCT_KEY}" "InstallLocation"
  ReadRegStr $LegacyClashDir ${PRODUCT_HIVE} "${LEGACY_KEY}" "InstallLocation"
  ${If} $LegacyClashDir != ""
    StrCpy $LegacyClashHive 2
  ${Else}
    ReadRegStr $LegacyClashDir HKCU "${LEGACY_KEY}" "InstallLocation"
    ${If} $LegacyClashDir != ""
      StrCpy $LegacyClashHive 1
    ${EndIf}
  ${EndIf}
  ${If} $ExistingDir != ""
    StrCpy $INSTDIR $ExistingDir
    StrCpy $TargetDir $ExistingDir
    Call CheckAutostartForTarget
    ${If} $LegacyClashDir != ""
    ${AndIf} $KeepAutostart == 0
      StrCpy $TargetDir $LegacyClashDir
      Call CheckAutostartForTarget
    ${EndIf}
    ; Clicking Update in the client authorizes this specific upgrade.
    ${If} $UpdateMode == 1
      Goto uninstall_existing
    ${EndIf}
    ; Ordinary silent reinstallation still requires explicit confirmation.
    IfSilent reinstall_silent reinstall_prompt
    reinstall_silent:
      SetErrorLevel 2
      Abort
    reinstall_prompt:
      MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "$(InstallerConfirmReplace)" IDYES uninstall_existing
      SetErrorLevel 2
      Abort
    uninstall_existing:
      ; Close the old version only once the user actually starts installation.
      Goto init_done
  ${EndIf}
  ${If} $LegacyClashDir != ""
    ${If} $UpdateMode == 1
      ; Preserve in-place directory when upgrading directly from Clash of Rust.
      StrCpy $INSTDIR $LegacyClashDir
    ${EndIf}
    StrCpy $TargetDir $LegacyClashDir
    Call CheckAutostartForTarget
    ${If} $UpdateMode == 1
      Goto migrate_legacy
    ${EndIf}
    IfSilent reinstall_silent legacy_prompt
    legacy_prompt:
      MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON1 "$(InstallerConfirmMigrateLegacy)" IDYES migrate_legacy
      SetErrorLevel 2
      Abort
    migrate_legacy:
      Goto init_done
  ${EndIf}
  ${If} $UpdateMode == 1
    ; Never let an update silently turn into a new unrelated installation.
    SetErrorLevel 2
    Abort
  ${EndIf}
  !insertmacro CheckRunning init_
  init_done:
FunctionEnd

Function CheckAutostartForTarget
  ${If} $TargetDir == ""
    Return
  ${EndIf}
  ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Peko"
  ${If} $0 == '"$TargetDir\peko.exe" --background'
    StrCpy $KeepAutostart 1
  ${EndIf}
  ReadRegStr $0 HKCU "Software\Peko\Autostart" "Executable"
  ${If} $0 == "$TargetDir\peko.exe"
    ${If} ${FileExists} "$0"
      ClearErrors
      ; Query the task so an intentionally disabled task stays disabled.
      ExecWait '"$0" --autostart-status' $0
      ${IfNot} ${Errors}
      ${AndIf} $0 == 0
        StrCpy $KeepAutostart 1
      ${EndIf}
    ${EndIf}
  ${EndIf}
  ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "ClashOfRust"
  ${If} $0 == '"$TargetDir\peko.exe" --background'
  ${OrIf} $0 == '"$TargetDir\clash-of-rust.exe" --background'
    StrCpy $KeepAutostart 1
  ${EndIf}
  ReadRegStr $0 HKCU "Software\ClashOfRust\Autostart" "Executable"
  ${If} $0 == "$TargetDir\peko.exe"
  ${OrIf} $0 == "$TargetDir\clash-of-rust.exe"
    ${If} ${FileExists} "$0"
      ClearErrors
      ; Query the task so an intentionally disabled task stays disabled.
      ExecWait '"$0" --autostart-status' $0
      ${IfNot} ${Errors}
      ${AndIf} $0 == 0
        StrCpy $KeepAutostart 1
      ${EndIf}
    ${EndIf}
  ${EndIf}
FunctionEnd

Function WaitForHandoff
  ${If} $WaitDirectory == ""
  ${AndIf} $WaitPid == ""
    Return
  ${EndIf}
  ${If} $UpdateMode != 1
  ${OrIf} $WaitDirectory == ""
  ${OrIf} $WaitPid < 2
    Goto handoff_failed
  ${EndIf}
  StrCpy $2 0
  handoff_wait:
    IfFileExists "$WaitDirectory\plan.json" 0 handoff_failed
    IfFileExists "$WaitDirectory\cancel" handoff_cancelled 0
    IfFileExists "$WaitDirectory\commit" 0 handoff_pending
    System::Call 'kernel32::OpenProcess(i 0x100000, i 0, i $WaitPid) p.r0 ?e'
    Pop $1
    ${If} $0 == 0
      ${If} $1 == 87
        Return
      ${EndIf}
      Goto handoff_failed
    ${EndIf}
    System::Call 'kernel32::WaitForSingleObject(p r0, i 0) i.r1'
    System::Call 'kernel32::CloseHandle(p r0)'
    ${If} $1 == 0
      Return
    ${EndIf}
    ${If} $1 != 258
      Goto handoff_failed
    ${EndIf}
  handoff_pending:
    IntOp $2 $2 + 1
    ${If} $2 >= 450
      Goto handoff_failed
    ${EndIf}
    Sleep 100
    Goto handoff_wait
  handoff_cancelled:
    SetErrorLevel 2
    Abort
  handoff_failed:
    SetErrorLevel 67
    Abort
FunctionEnd

!macro SignalShutdownFor MUTEX EXIT_EVENT LABEL_PREFIX
  System::Call 'kernel32::OpenMutexW(i 0x100000, i 0, w "${MUTEX}") p.r0 ?e'
  Pop $1
  ${If} $0 == 0
    ${If} $1 != 2
      Goto shutdown_failed
    ${EndIf}
  ${Else}
    System::Call 'kernel32::CloseHandle(p r0)'
    System::Call 'kernel32::OpenEventW(i 2, i 0, w "${EXIT_EVENT}") p.r0'
    ${If} $0 == 0
      Goto shutdown_failed
    ${EndIf}
    System::Call 'kernel32::SetEvent(p r0) i.r1'
    System::Call 'kernel32::CloseHandle(p r0)'
    ${If} $1 == 0
      Goto shutdown_failed
    ${EndIf}
    StrCpy $2 0
    ${LABEL_PREFIX}wait:
      System::Call 'kernel32::OpenMutexW(i 0x100000, i 0, w "${MUTEX}") p.r0 ?e'
      Pop $1
      ${If} $0 == 0
        ${If} $1 == 2
          Goto ${LABEL_PREFIX}done
        ${EndIf}
        Goto shutdown_failed
      ${EndIf}
      System::Call 'kernel32::CloseHandle(p r0)'
      Sleep 250
      IntOp $2 $2 + 1
      IntCmp $2 60 shutdown_failed ${LABEL_PREFIX}wait shutdown_failed
    ${LABEL_PREFIX}done:
  ${EndIf}
!macroend

!macro StopCliProcessesFor TARGET_DIR LABEL_PREFIX
  System::Call 'kernel32::OpenEventW(i 2, i 0, w "Local\Peko.BrowserHost.Exit") p.r0'
  ${If} $0 != 0
    System::Call 'kernel32::SetEvent(p r0)'
    System::Call 'kernel32::CloseHandle(p r0)'
    Sleep 150
  ${EndIf}
  IfFileExists "${TARGET_DIR}\peko-tun-launcher.exe" 0 ${LABEL_PREFIX}fallback
    nsExec::Exec '"${TARGET_DIR}\peko-tun-launcher.exe" --windows-stop-cli "${TARGET_DIR}"'
    Pop $0
    ${If} $0 == 0
      Goto ${LABEL_PREFIX}done
    ${EndIf}
  ${LABEL_PREFIX}fallback:
    IfFileExists "${TARGET_DIR}\peko-cli.exe" ${LABEL_PREFIX}run_fallback 0
    IfFileExists "${TARGET_DIR}\cor.exe" ${LABEL_PREFIX}run_fallback ${LABEL_PREFIX}done
    ${LABEL_PREFIX}run_fallback:
      System::Call 'kernel32::SetEnvironmentVariableW(w "PEKO_STOP_DIR", w "${TARGET_DIR}")'
      nsExec::Exec 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$d = ([string]$$env:PEKO_STOP_DIR).TrimEnd([char]92); if ($$d) { Get-CimInstance Win32_Process | Where-Object { $$_.ExecutablePath -eq ($$d + [char]92 + $\'peko-cli.exe$\') -or $$_.ExecutablePath -eq ($$d + [char]92 + $\'cor.exe$\') } | ForEach-Object { Stop-Process -Id $$_.ProcessId -Force -ErrorAction SilentlyContinue } }"'
      Pop $0
      System::Call 'kernel32::SetEnvironmentVariableW(w "PEKO_STOP_DIR", p 0)'
  ${LABEL_PREFIX}done:
!macroend

Function ShutdownTargetDir
  ${If} $TargetDir == ""
    Return
  ${EndIf}
  ; Request normal exit. The GUI restores its proxy and stops its own core.
  ; Never extract/run a second GUI executable or force-kill other processes.
  IfFileExists "$TargetDir\peko-cli.exe" 0 no_peko_cli_shutdown
    nsExec::Exec '"$TargetDir\peko-cli.exe" --quiet --timeout 15 stop'
    Pop $0
  no_peko_cli_shutdown:
  IfFileExists "$TargetDir\cor.exe" 0 no_cli_shutdown
    nsExec::Exec '"$TargetDir\cor.exe" --quiet --timeout 15 stop'
    Pop $0
  no_cli_shutdown:
  !insertmacro SignalShutdownFor "${APP_MUTEX}" "${APP_EXIT_EVENT}" "shutdown_peko_"
  !insertmacro SignalShutdownFor "${LEGACY_APP_MUTEX}" "${LEGACY_APP_EXIT_EVENT}" "shutdown_legacy_"
  !insertmacro StopCliProcessesFor "$TargetDir" "shutdown_cli_"
  Return
  shutdown_failed:
    IfSilent shutdown_silent shutdown_prompt
    shutdown_prompt:
      MessageBox MB_OK|MB_ICONSTOP "$(InstallerShutdownFailed)"
    shutdown_silent:
    SetErrorLevel 5
    Abort
FunctionEnd

Function RemoveExisting
  ${If} $ExistingDir != ""
      IfFileExists "$ExistingDir\uninstall.exe" 0 uninstall_failed
      ClearErrors
      ExecWait '"$ExistingDir\uninstall.exe" /S _?=$ExistingDir' $ResultCode
      IfErrors uninstall_failed
      ${If} $ResultCode != 0
        Goto uninstall_failed
      ${EndIf}
      ReadRegStr $0 ${PRODUCT_HIVE} "${PRODUCT_KEY}" "InstallLocation"
      ${If} $0 != ""
        Goto uninstall_failed
      ${EndIf}
      Delete "$ExistingDir\uninstall.exe"
      RMDir "$ExistingDir"
      Goto removal_done
    uninstall_failed:
      MessageBox MB_OK|MB_ICONSTOP "$(InstallerRemoveOldFailed)"
      SetErrorLevel 5
      Abort
  ${EndIf}
  removal_done:
FunctionEnd

Function RemoveLegacyClashOfRust
  ${If} $LegacyClashDir == ""
  ${OrIf} $LegacyClashDir == $ExistingDir
    Return
  ${EndIf}
  IfFileExists "$LegacyClashDir\uninstall.exe" 0 legacy_missing_uninstaller
    ClearErrors
    ExecWait '"$LegacyClashDir\uninstall.exe" /S _?=$LegacyClashDir' $ResultCode
    IfErrors legacy_uninstall_failed
    ${If} $ResultCode != 0
      Goto legacy_uninstall_failed
    ${EndIf}
    ${If} $LegacyClashHive == 1
      ReadRegStr $0 HKCU "${LEGACY_KEY}" "InstallLocation"
    ${Else}
      ReadRegStr $0 ${PRODUCT_HIVE} "${LEGACY_KEY}" "InstallLocation"
    ${EndIf}
    ${If} $0 != ""
      Goto legacy_uninstall_failed
    ${EndIf}
    Delete "$LegacyClashDir\uninstall.exe"
    RMDir "$LegacyClashDir"
    Return
  legacy_missing_uninstaller:
    IfFileExists "$LegacyClashDir\cor.exe" 0 legacy_no_cor
      nsExec::Exec '"$LegacyClashDir\cor.exe" --quiet --timeout 30 stop'
      Pop $0
      nsExec::Exec '"$LegacyClashDir\cor.exe" --quiet --yes service remove'
      Pop $0
    legacy_no_cor:
    IfFileExists "$LegacyClashDir\clash-tun-launcher.exe" 0 legacy_no_launcher
      ExecWait '"$LegacyClashDir\clash-tun-launcher.exe" --windows-service-uninstall' $ResultCode
      ExecWait '"$LegacyClashDir\clash-tun-launcher.exe" --windows-cli-path-remove' $ResultCode
    legacy_no_launcher:
    DeleteRegKey ${PRODUCT_HIVE} "${LEGACY_KEY}"
    DeleteRegKey HKCU "${LEGACY_KEY}"
    Return
  legacy_uninstall_failed:
    MessageBox MB_OK|MB_ICONSTOP "$(InstallerRemoveOldFailed)"
    SetErrorLevel 5
    Abort
FunctionEnd

Function MigrateLegacyUserData
  GetKnownFolderPath $0 {F1B32785-6FBA-4FCF-9D55-7B8E7F157091} ; FOLDERID_LocalAppData
  ${If} $0 == ""
    Return
  ${EndIf}
  StrCpy $1 "$0\clash-of-rust\ClashOfRust"
  StrCpy $2 "$0\peko\Peko"
  IfFileExists "$1\data\*.*" 0 migrate_data_done
  IfFileExists "$2\data\settings.json" migrate_data_done 0
  IfFileExists "$2\data\profiles.json" migrate_data_done 0
  CreateDirectory "$0\peko"
  IfFileExists "$2\*.*" copy_legacy_data 0
  ClearErrors
  Rename "$1" "$2"
  ${IfNot} ${Errors}
    RMDir "$0\clash-of-rust"
    Return
  ${EndIf}
  copy_legacy_data:
  ClearErrors
  CreateDirectory "$2"
  CopyFiles /SILENT "$1\*.*" "$2"
  ${IfNot} ${Errors}
    RMDir /r "$1"
    RMDir "$0\clash-of-rust"
  ${EndIf}
  migrate_data_done:
FunctionEnd

Section "Peko" MainSection
  ${If} $ExistingDir != ""
    StrCpy $TargetDir $ExistingDir
    Call ShutdownTargetDir
  ${EndIf}
  ${If} $LegacyClashDir != ""
  ${AndIf} $LegacyClashDir != $ExistingDir
    StrCpy $TargetDir $LegacyClashDir
    Call ShutdownTargetDir
  ${EndIf}
  !insertmacro CheckRunning pre_replace_
  ${If} $UpdateMode == 0
    Call RemoveExisting
    Call RemoveLegacyClashOfRust
  ${EndIf}
  Call MigrateLegacyUserData
  !insertmacro CheckRunning install_
  StrCpy $InstallStage "preflight"
  StrCpy $InstallFailureCode 68
  !insertmacro Payload PreflightFile
  !insertmacro PreflightFile "" "." "uninstall.exe"
  ${If} $UpdateMode == 1
    ${If} ${FileExists} "$INSTDIR\peko.exe"
      ClearErrors
      Rename "$INSTDIR\peko.exe" "$INSTDIR\peko.update-backup.exe"
      ${If} ${Errors}
        SetErrorLevel 61
        Abort
      ${EndIf}
      StrCpy $UpdateBackup 1
    ${ElseIf} ${FileExists} "$INSTDIR\clash-of-rust.exe"
      ClearErrors
      Rename "$INSTDIR\clash-of-rust.exe" "$INSTDIR\clash-of-rust.update-backup.exe"
      ${If} ${Errors}
        SetErrorLevel 61
        Abort
      ${EndIf}
      StrCpy $UpdateBackup 2
    ${Else}
      StrCpy $UpdateBackup 3
    ${EndIf}
    ; A failed update must restore the matching owner and renderer together.
    ; Older releases have no separate renderer; remove the new helper on rollback.
    StrCpy $UpdateUiBackup 3
    ${If} ${FileExists} "$INSTDIR\peko-desktop-ui.exe"
      ClearErrors
      Rename "$INSTDIR\peko-desktop-ui.exe" "$INSTDIR\peko-desktop-ui.update-backup.exe"
      ${If} ${Errors}
        StrCpy $UpdateUiBackup 0
        Call RestoreUpdate
        SetErrorLevel 62
        Abort
      ${EndIf}
      StrCpy $UpdateUiBackup 1
    ${ElseIf} ${FileExists} "$INSTDIR\clash-desktop-ui.exe"
      ClearErrors
      Rename "$INSTDIR\clash-desktop-ui.exe" "$INSTDIR\clash-desktop-ui.update-backup.exe"
      ${If} ${Errors}
        StrCpy $UpdateUiBackup 0
        Call RestoreUpdate
        SetErrorLevel 62
        Abort
      ${EndIf}
      StrCpy $UpdateUiBackup 2
    ${EndIf}
    !insertmacro BackupUpdateFile "peko-tun-launcher.exe" $UpdateLauncherBackup
    !insertmacro BackupUpdateFile "resources\core.json" $UpdateManifestBackup
    !insertmacro BackupUpdateFile "resources\meow.exe" $UpdateCoreBackup
    !insertmacro BackupUpdateFile "resources\wintun.dll" $UpdateDriverBackup
    !insertmacro BackupUpdateFile "uninstall.exe" $UpdateUninstallerBackup
  ${EndIf}
  SetErrorLevel 6
  StrCpy $InstallStage "extract"
  StrCpy $InstallFailureCode 6
  SetRegView 64
    SetShellVarContext all
  SetOverwrite try
  !insertmacro Payload ExtractFile
  SetOutPath "$INSTDIR"
  StrCpy $InstallStage "uninstaller"
  StrCpy $InstallFile "./uninstall.exe"
  StrCpy $InstallWin32Error 0
  StrCpy $InstallFailureCode 64
  ClearErrors
  WriteUninstaller "$INSTDIR\uninstall.exe"
  ${If} ${Errors}
    Call FailInstallWrite
  ${EndIf}
  ; The installer's existing administrator grant registers the demand-start
  ; service once. Ordinary GUI launches and TUN switches never elevate it.
  ClearErrors
  StrCpy $0 1
  ExecWait '"$INSTDIR\peko-tun-launcher.exe" --windows-service-install' $0
  ${If} ${Errors}
  ${OrIf} $0 != 0
    Call RestoreUpdate
    SetErrorLevel 65
    Abort
  ${EndIf}
  ${If} $UpdateMode == 1
    StrCpy $UpdateNetworkInstalled 1
  ${EndIf}
    ${If} $KeepAutostart == 1
      ; Native helper registers a least-privilege user logon task. It preserves
      ; a Run fallback if scheduling is disabled or unavailable.
      ExecWait '"$INSTDIR\peko.exe" --autostart-enable' $0
    ${EndIf}
  WriteRegStr ${PRODUCT_HIVE} "${PRODUCT_KEY}" "DisplayName" "Peko"
  WriteRegStr ${PRODUCT_HIVE} "${PRODUCT_KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr ${PRODUCT_HIVE} "${PRODUCT_KEY}" "Publisher" "Peko contributors"
  WriteRegStr ${PRODUCT_HIVE} "${PRODUCT_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr ${PRODUCT_HIVE} "${PRODUCT_KEY}" "DisplayIcon" "$INSTDIR\resources\peko-${APP_VERSION}.ico"
  WriteRegStr ${PRODUCT_HIVE} "${PRODUCT_KEY}" "UninstallString" '$\"$INSTDIR\uninstall.exe$\"'
  WriteRegStr ${PRODUCT_HIVE} "${PRODUCT_KEY}" "QuietUninstallString" '$\"$INSTDIR\uninstall.exe$\" /S'
  WriteRegDWORD ${PRODUCT_HIVE} "${PRODUCT_KEY}" "NoModify" 1
  WriteRegDWORD ${PRODUCT_HIVE} "${PRODUCT_KEY}" "NoRepair" 1
  WriteRegStr ${PRODUCT_HIVE} "${PRODUCT_KEY}" "InstallerLanguage" "$LANGUAGE"
  ${If} ${Errors}
    Call RestoreUpdate
    SetErrorLevel 66
    Abort
  ${EndIf}
  ${If} $UpdateMode == 1
    DeleteRegKey ${PRODUCT_HIVE} "${LEGACY_KEY}"
    DeleteRegKey HKCU "${LEGACY_KEY}"
    ; Refresh existing links to use the new version's icon.
    Call CreateShortcuts
  ${EndIf}
  ${If} $UpdateBackup != 0
    Delete "$INSTDIR\peko.update-backup.exe"
    Delete "$INSTDIR\clash-of-rust.update-backup.exe"
    Delete "$INSTDIR\clash-of-rust.exe"
    ${If} $UpdateUiBackup == 1
      Delete "$INSTDIR\peko-desktop-ui.update-backup.exe"
    ${ElseIf} $UpdateUiBackup == 2
      Delete "$INSTDIR\clash-desktop-ui.update-backup.exe"
      Delete "$INSTDIR\clash-desktop-ui.exe"
    ${EndIf}
    Delete "$INSTDIR\peko-tun-launcher.exe.update-backup"
    Delete "$INSTDIR\clash-tun-launcher.exe"
    Delete "$INSTDIR\cor.exe"
    Delete "$INSTDIR\resources\core.json.update-backup"
    Delete "$INSTDIR\resources\meow.exe.update-backup"
    Delete "$INSTDIR\resources\wintun.dll.update-backup"
    Delete "$INSTDIR\uninstall.exe.update-backup"
    StrCpy $UpdateBackup 0
    StrCpy $UpdateUiBackup 0
  ${EndIf}
  ; Keep the previous core available until the new service and app are installed.
  Delete "$INSTDIR\resources\mihomo.exe"
  IfSilent apply_silent_cli_path cli_path_ready
  apply_silent_cli_path:
    Call ApplyCliPathOption
  cli_path_ready:
  SetErrorLevel 0
SectionEnd

Function RestoreUpdate
  ${If} $UpdateBackup != 0
    !insertmacro RestoreUpdateFile "uninstall.exe" $UpdateUninstallerBackup
    !insertmacro RestoreUpdateFile "resources\wintun.dll" $UpdateDriverBackup
    !insertmacro RestoreUpdateFile "resources\meow.exe" $UpdateCoreBackup
    !insertmacro RestoreUpdateFile "resources\core.json" $UpdateManifestBackup
    !insertmacro RestoreUpdateFile "peko-tun-launcher.exe" $UpdateLauncherBackup
    ${If} $UpdateUiBackup != 0
      Delete "$INSTDIR\peko-desktop-ui.exe"
      ${If} $UpdateUiBackup == 1
        Rename "$INSTDIR\peko-desktop-ui.update-backup.exe" "$INSTDIR\peko-desktop-ui.exe"
      ${ElseIf} $UpdateUiBackup == 2
        Rename "$INSTDIR\clash-desktop-ui.update-backup.exe" "$INSTDIR\clash-desktop-ui.exe"
      ${EndIf}
      StrCpy $UpdateUiBackup 0
    ${EndIf}
    Delete "$INSTDIR\peko.exe"
    ${If} $UpdateBackup == 1
      Rename "$INSTDIR\peko.update-backup.exe" "$INSTDIR\peko.exe"
    ${ElseIf} $UpdateBackup == 2
      Rename "$INSTDIR\clash-of-rust.update-backup.exe" "$INSTDIR\clash-of-rust.exe"
    ${EndIf}
    StrCpy $UpdateBackup 0
    ${If} $UpdateNetworkInstalled == 1
    ${AndIf} ${FileExists} "$INSTDIR\peko-tun-launcher.exe"
      ExecWait '"$INSTDIR\peko-tun-launcher.exe" --windows-service-install' $0
      StrCpy $UpdateNetworkInstalled 0
    ${EndIf}
  ${EndIf}
FunctionEnd

Function .onInstFailed
  Call RestoreUpdate
FunctionEnd

Function un.onInit
  SetRegView 64
  ReadRegStr $0 ${PRODUCT_HIVE} "${PRODUCT_KEY}" "InstallerLanguage"
  ${If} $0 != ""
    StrCpy $LANGUAGE $0
  ${EndIf}
  ; Neither upgrades nor ordinary silent uninstall opt into deleting data.
  StrCpy $DeleteUserData ${BST_UNCHECKED}
  StrCpy $UserDataDir ""
    SetShellVarContext all
    ; Unlike shell variables, this is not redirected to ProgramData by the
    ; all-users shortcut context. Match Store::discover's ProjectDirs path.
    GetKnownFolderPath $0 {F1B32785-6FBA-4FCF-9D55-7B8E7F157091} ; FOLDERID_LocalAppData
    ${If} $0 != ""
      StrCpy $UserDataDir "$0\peko\Peko"
    ${EndIf}
  !insertmacro CheckRunning uninit_
FunctionEnd

Function un.DataOptions
  !insertmacro MUI_HEADER_TEXT "$(InstallerDataTitle)" "$(InstallerDataDescription)"
  nsDialogs::Create 1018
  Pop $DataOptionsDialog
  ${If} $DataOptionsDialog == error
    Abort
  ${EndIf}
  ${NSD_CreateCheckbox} 0 12u 100% 14u "$(InstallerDeleteData)"
  Pop $DeleteDataCheckbox
  ${NSD_SetState} $DeleteDataCheckbox $DeleteUserData
  ${NSD_CreateLabel} 0 40u 100% 14u "$(InstallerDeleteDirectory)"
  Pop $0
  ${If} $UserDataDir == ""
    EnableWindow $DeleteDataCheckbox 0
    ${NSD_CreateLabel} 0 62u 100% 24u "$(InstallerKeepUnknownDirectory)"
    Pop $0
  ${Else}
    ${NSD_CreateLabel} 0 62u 100% 24u "$UserDataDir"
    Pop $0
  ${EndIf}
  nsDialogs::Show
FunctionEnd

Function un.DataOptionsLeave
  ${NSD_GetState} $DeleteDataCheckbox $DeleteUserData
FunctionEnd

Function un.RemoveUserData
  ${If} $DeleteUserData != ${BST_CHECKED}
    Return
  ${EndIf}
  ${If} $UserDataDir == ""
    Return
  ${EndIf}
  ; Only this application's fixed per-user directory is eligible. Never use
  ; an environment override or recursively remove the installation directory.
  IfFileExists "$UserDataDir" 0 data_removed
  ClearErrors
  RMDir /r "$UserDataDir"
  ${If} ${Errors}
    IfSilent data_remove_failed data_remove_prompt
    data_remove_prompt:
      MessageBox MB_OK|MB_ICONSTOP "$(InstallerDeleteDataFailed)"
    data_remove_failed:
      SetErrorLevel 7
      Abort
  ${EndIf}
  data_removed:
FunctionEnd

!macro DeleteUninstallShortcuts
  Delete "$SMPROGRAMS\Peko\${INSTALLER_UNINSTALL_SHORTCUT_EN}.lnk"
  Delete "$SMPROGRAMS\Peko\${INSTALLER_UNINSTALL_SHORTCUT_ZH_CN}.lnk"
  Delete "$SMPROGRAMS\Clash of Rust\${INSTALLER_UNINSTALL_SHORTCUT_EN}.lnk"
  Delete "$SMPROGRAMS\Clash of Rust\${INSTALLER_UNINSTALL_SHORTCUT_ZH_CN}.lnk"
  Delete "$SMPROGRAMS\Clash of Rust\Uninstall Clash of Rust.lnk"
  Delete "$SMPROGRAMS\Clash of Rust\卸载 Clash of Rust.lnk"
!macroend

Function CreateShortcuts
  SetShellVarContext all
  Delete "$SMPROGRAMS\Clash of Rust\Clash of Rust.lnk"
  Delete "$DESKTOP\Clash of Rust.lnk"
  !insertmacro DeleteUninstallShortcuts
  RMDir "$SMPROGRAMS\Clash of Rust"
  CreateDirectory "$SMPROGRAMS\Peko"
  CreateShortcut "$SMPROGRAMS\Peko\Peko.lnk" "$INSTDIR\peko.exe" "" "$INSTDIR\resources\peko-${APP_VERSION}.ico" 0
  CreateShortcut "$SMPROGRAMS\Peko\$(InstallerUninstallShortcut).lnk" "$INSTDIR\uninstall.exe" "" "$INSTDIR\resources\peko-${APP_VERSION}.ico" 0
  CreateShortcut "$DESKTOP\Peko.lnk" "$INSTDIR\peko.exe" "" "$INSTDIR\resources\peko-${APP_VERSION}.ico" 0
  System::Call 'shell32::SHChangeNotify(l 0x08000000, i 0, p 0, p 0)'
FunctionEnd

Section "Uninstall"
  SetRegView 64
    SetShellVarContext all
  ; Always check again: the app could have started while the wizard was open.
  !insertmacro CheckRunning unsection_
  ; Delete only files owned by this package. Data deletion requires opt-in.
  IfFileExists "$INSTDIR\peko-cli.exe" 0 check_legacy_cli_uninstall
    nsExec::Exec '"$INSTDIR\peko-cli.exe" --quiet --timeout 30 stop'
    Pop $0
    ${If} $0 != 0
      MessageBox MB_OK|MB_ICONSTOP "$(InstallerStopCliFailed)"
      SetErrorLevel 6
      Abort
    ${EndIf}
    nsExec::Exec '"$INSTDIR\peko-cli.exe" --quiet --yes service remove'
    Pop $0
    ${If} $0 != 0
      MessageBox MB_OK|MB_ICONSTOP "$(InstallerRemoveCliAutostartFailed)"
      SetErrorLevel 6
      Abort
    ${EndIf}
  check_legacy_cli_uninstall:
  IfFileExists "$INSTDIR\cor.exe" 0 cli_removed
    nsExec::Exec '"$INSTDIR\cor.exe" --quiet --timeout 30 stop'
    Pop $0
    ${If} $0 != 0
      MessageBox MB_OK|MB_ICONSTOP "$(InstallerStopCliFailed)"
      SetErrorLevel 6
      Abort
    ${EndIf}
    nsExec::Exec '"$INSTDIR\cor.exe" --quiet --yes service remove'
    Pop $0
    ${If} $0 != 0
      MessageBox MB_OK|MB_ICONSTOP "$(InstallerRemoveCliAutostartFailed)"
      SetErrorLevel 6
      Abort
    ${EndIf}
  cli_removed:
  IfFileExists "$INSTDIR\peko-tun-launcher.exe" 0 check_legacy_service_uninstall
    ExecWait '"$INSTDIR\peko-tun-launcher.exe" --windows-service-uninstall' $0
    ${If} $0 != 0
      MessageBox MB_OK|MB_ICONSTOP "$(InstallerRemoveNetworkHelperFailed)"
      SetErrorLevel 6
      Abort
    ${EndIf}
  check_legacy_service_uninstall:
  IfFileExists "$INSTDIR\clash-tun-launcher.exe" 0 service_removed
    ExecWait '"$INSTDIR\clash-tun-launcher.exe" --windows-service-uninstall' $0
    ${If} $0 != 0
      MessageBox MB_OK|MB_ICONSTOP "$(InstallerRemoveNetworkHelperFailed)"
      SetErrorLevel 6
      Abort
    ${EndIf}
  service_removed:
    ReadRegStr $0 HKCU "Software\Peko\Autostart" "Executable"
    ${If} $0 == "$INSTDIR\peko.exe"
      ExecWait '"$INSTDIR\peko.exe" --autostart-remove' $0
      ${If} $0 != 0
        MessageBox MB_OK|MB_ICONSTOP "$(InstallerRemoveAutostartFailed)"
        SetErrorLevel 6
        Abort
      ${EndIf}
    ${EndIf}
    ReadRegStr $0 HKCU "Software\ClashOfRust\Autostart" "Executable"
    ${If} $0 == "$INSTDIR\peko.exe"
    ${OrIf} $0 == "$INSTDIR\clash-of-rust.exe"
      ExecWait '"$INSTDIR\peko.exe" --autostart-remove' $0
      ${If} $0 != 0
        MessageBox MB_OK|MB_ICONSTOP "$(InstallerRemoveAutostartFailed)"
        SetErrorLevel 6
        Abort
      ${EndIf}
    ${EndIf}
  ReadRegStr $0 ${PRODUCT_HIVE} "${PRODUCT_KEY}" "CliPathOwned"
  ${If} $0 != ""
    ClearErrors
    StrCpy $0 1
    IfFileExists "$INSTDIR\peko-tun-launcher.exe" 0 legacy_cli_path_remove
      ExecWait '"$INSTDIR\peko-tun-launcher.exe" --windows-cli-path-remove' $0
      Goto cli_path_remove_checked
    legacy_cli_path_remove:
      ExecWait '"$INSTDIR\clash-tun-launcher.exe" --windows-cli-path-remove' $0
    cli_path_remove_checked:
    ${If} ${Errors}
    ${OrIf} $0 != 0
      IfSilent cli_path_error
      MessageBox MB_OK|MB_ICONSTOP "$(InstallerRemoveCliPathFailed)"
      cli_path_error:
      DetailPrint "$(InstallerRemoveCliPathFailed)"
      SetErrorLevel 6
      Abort
    ${EndIf}
  ${EndIf}
  !insertmacro StopCliProcessesFor "$INSTDIR" "un_stop_cli_"
  ClearErrors
  Delete "$INSTDIR\peko.exe"
  IfErrors uninstall_locked
  Delete "$INSTDIR\clash-of-rust.exe"
  IfErrors uninstall_locked
  Delete "$INSTDIR\peko-desktop-ui.exe"
  IfErrors uninstall_locked
  Delete "$INSTDIR\clash-desktop-ui.exe"
  IfErrors uninstall_locked
  Delete "$INSTDIR\peko-cli.exe"
  IfErrors uninstall_locked
  Delete "$INSTDIR\cor.exe"
  IfErrors uninstall_locked
  Delete "$INSTDIR\peko-tun-launcher.exe"
  IfErrors uninstall_locked
  Delete "$INSTDIR\clash-tun-launcher.exe"
  IfErrors uninstall_locked
  Delete "$INSTDIR\resources\mihomo.exe"
  IfErrors uninstall_locked
  Delete "$INSTDIR\resources\meow.exe"
  IfErrors uninstall_locked
  Delete "$INSTDIR\resources\wintun.dll"
  IfErrors uninstall_locked
  Delete "$INSTDIR\resources\Meow-LICENSE.txt"
  Delete "$INSTDIR\resources\Wintun-LICENSE.txt"
  Delete "$INSTDIR\resources\GeoIP.dat"
  Delete "$INSTDIR\resources\GeoSite.dat"
  Delete "$INSTDIR\resources\Country.mmdb"
  Delete "$INSTDIR\resources\ASN.mmdb"
  Delete "$INSTDIR\resources\geodata.json"
  Delete "$INSTDIR\resources\core.json"
  Delete "$INSTDIR\resources\default.yaml"
  Delete "$INSTDIR\resources\settings-defaults.json"
  Delete "$INSTDIR\resources\THIRD-PARTY-NOTICES.txt"
  Delete "$INSTDIR\resources\SourceHanSans-LICENSE.txt"
  Delete "$INSTDIR\resources\NotoEmoji-LICENSE.txt"
  Delete "$INSTDIR\resources\Twemoji-LICENSE.txt"
  Delete "$INSTDIR\resources\Unicode-LICENSE.txt"
  RMDir /r "$INSTDIR\resources\ip-check"
  Delete "$INSTDIR\resources\peko-*.ico"
  Delete "$INSTDIR\resources\clash-of-rust-*.ico"
  RMDir "$INSTDIR\resources"
  Delete "$INSTDIR\LICENSE"
  ; Clean up the README shipped by older versions.
  Delete "$INSTDIR\README.md"
    Delete "$DESKTOP\Peko.lnk"
    Delete "$DESKTOP\Clash of Rust.lnk"
    DeleteRegKey HKCU "Software\Classes\AppUserModelId\org.peko.desktop"
    DeleteRegKey HKCU "Software\Classes\peko-notification"
    DeleteRegKey HKCU "Software\Classes\AppUserModelId\org.clashofrust.desktop"
    DeleteRegKey HKCU "Software\Classes\clash-of-rust-notification"
    ; The runtime's per-user notification shortcut also exists for portable use.
    SetShellVarContext current
    Delete "$SMPROGRAMS\Peko\Peko.lnk"
    RMDir "$SMPROGRAMS\Peko"
    Delete "$SMPROGRAMS\Clash of Rust\Clash of Rust.lnk"
    RMDir "$SMPROGRAMS\Clash of Rust"
    SetShellVarContext all
    ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Peko"
    ${If} $0 == '"$INSTDIR\peko.exe" --background'
      DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Peko"
    ${EndIf}
    ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "ClashOfRust"
    ${If} $0 == '"$INSTDIR\peko.exe" --background'
    ${OrIf} $0 == '"$INSTDIR\clash-of-rust.exe" --background'
      DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "ClashOfRust"
    ${EndIf}
    Delete "$SMPROGRAMS\Peko\Peko.lnk"
    Delete "$SMPROGRAMS\Clash of Rust\Clash of Rust.lnk"
    !insertmacro DeleteUninstallShortcuts
    RMDir "$SMPROGRAMS\Peko"
    RMDir "$SMPROGRAMS\Clash of Rust"
  Call un.RemoveUserData
  DeleteRegKey ${PRODUCT_HIVE} "${PRODUCT_KEY}"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  SetErrorLevel 0
  Goto uninstall_done
  uninstall_locked:
    IfSilent uninstall_locked_silent uninstall_locked_prompt
    uninstall_locked_prompt:
      MessageBox MB_OK|MB_ICONSTOP "$(InstallerFilesInUse)"
    uninstall_locked_silent:
      SetErrorLevel 3
      Abort
  uninstall_done:
SectionEnd
