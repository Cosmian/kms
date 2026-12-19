; Set the compression algorithm.
!if "{{compression}}" == ""
  SetCompressor /SOLID lzma
!else
  SetCompressor /SOLID "{{compression}}"
!endif

Unicode true

!include MUI2.nsh
!include FileFunc.nsh
!include x64.nsh
!include WordFunc.nsh
!include "FileAssociation.nsh"
!include "StrFunc.nsh"
!include "StrFunc.nsh"
${StrCase}
${StrLoc}

!define MANUFACTURER "{{manufacturer}}"
!define PRODUCTNAME "{{product_name}}"
!define VERSION "{{version}}"
!define VERSIONWITHBUILD "{{version_with_build}}"
!define SHORTDESCRIPTION "{{short_description}}"
!define INSTALLMODE "{{install_mode}}"
!define LICENSE "{{license}}"
!define INSTALLERICON "{{installer_icon}}"
!define SIDEBARIMAGE "{{sidebar_image}}"
!define HEADERIMAGE "{{header_image}}"
!define MAINBINARYNAME "{{main_binary_name}}"
!define MAINBINARYSRCPATH "{{main_binary_path}}"
!define IDENTIFIER "{{identifier}}"
!define COPYRIGHT "{{copyright}}"
!define OUTFILE "{{out_file}}"
!define ARCH "{{arch}}"
!define PLUGINSPATH "{{additional_plugins_path}}"
!define ALLOWDOWNGRADES "{{allow_downgrades}}"
!define DISPLAYLANGUAGESELECTOR "{{display_language_selector}}"
!define UNINSTKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${PRODUCTNAME}"
!define MANUPRODUCTKEY "Software\${MANUFACTURER}\${PRODUCTNAME}"
!define UNINSTALLERSIGNCOMMAND "{{uninstaller_sign_cmd}}"
!define ESTIMATEDSIZE "{{estimated_size}}"

; Windows service name
!define SERVICENAME "CosmianKMS"
!define SERVICEDISPLAYNAME "Cosmian KMS Server"
!define SERVICEDESCRIPTION "Cosmian Key Management System server"

Name "${PRODUCTNAME}"
BrandingText "${COPYRIGHT}"
OutFile "${OUTFILE}"

VIProductVersion "${VERSIONWITHBUILD}"
VIAddVersionKey "ProductName" "${PRODUCTNAME}"
VIAddVersionKey "FileDescription" "${SHORTDESCRIPTION}"
VIAddVersionKey "LegalCopyright" "${COPYRIGHT}"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"

; Plugins path, currently exists for linux only
!if "${PLUGINSPATH}" != ""
    !addplugindir "${PLUGINSPATH}"
!endif

!if "${UNINSTALLERSIGNCOMMAND}" != ""
  !uninstfinalize '${UNINSTALLERSIGNCOMMAND}'
!endif

; Handle install mode, `perUser`, `perMachine` or `both`
!if "${INSTALLMODE}" == "perMachine"
  RequestExecutionLevel highest
!endif

!if "${INSTALLMODE}" == "currentUser"
  RequestExecutionLevel user
!endif

!if "${INSTALLMODE}" == "both"
  !define MULTIUSER_MUI
  !define MULTIUSER_INSTALLMODE_INSTDIR "${PRODUCTNAME}"
  !define MULTIUSER_INSTALLMODE_COMMANDLINE
  !if "${ARCH}" == "x64"
    !define MULTIUSER_USE_PROGRAMFILES64
  !else if "${ARCH}" == "arm64"
    !define MULTIUSER_USE_PROGRAMFILES64
  !endif
  !define MULTIUSER_INSTALLMODE_DEFAULT_REGISTRY_KEY "${UNINSTKEY}"
  !define MULTIUSER_INSTALLMODE_DEFAULT_REGISTRY_VALUENAME "CurrentUser"
  !define MULTIUSER_INSTALLMODEPAGE_SHOWUSERNAME
  !define MULTIUSER_INSTALLMODE_FUNCTION RestorePreviousInstallLocation
  !define MULTIUSER_EXECUTIONLEVEL Highest
  !include MultiUser.nsh
!endif

; installer icon
!if "${INSTALLERICON}" != ""
  !define MUI_ICON "${INSTALLERICON}"
!endif

; installer sidebar image
!if "${SIDEBARIMAGE}" != ""
  !define MUI_WELCOMEFINISHPAGE_BITMAP "${SIDEBARIMAGE}"
!endif

; installer header image
!if "${HEADERIMAGE}" != ""
  !define MUI_HEADERIMAGE
  !define MUI_HEADERIMAGE_BITMAP  "${HEADERIMAGE}"
!endif

; Define registry key to store installer language
!define MUI_LANGDLL_REGISTRY_ROOT "HKCU"
!define MUI_LANGDLL_REGISTRY_KEY "${MANUPRODUCTKEY}"
!define MUI_LANGDLL_REGISTRY_VALUENAME "Installer Language"

; Installer pages, must be ordered as they appear
; 1. Welcome Page
!define MUI_PAGE_CUSTOMFUNCTION_PRE SkipIfPassive
!insertmacro MUI_PAGE_WELCOME

; 2. License Page (if defined)
!if "${LICENSE}" != ""
  !define MUI_PAGE_CUSTOMFUNCTION_PRE SkipIfPassive
  !insertmacro MUI_PAGE_LICENSE "${LICENSE}"
!endif

; 3. Install mode (if it is set to `both`)
!if "${INSTALLMODE}" == "both"
  !define MUI_PAGE_CUSTOMFUNCTION_PRE SkipIfPassive
  !insertmacro MULTIUSER_PAGE_INSTALLMODE
!endif


; 4. Custom page to ask user if he wants to reinstall/uninstall
;    only if a previous installation was detected
Var ReinstallPageCheck
; Directory holding the kms.toml, data and logs saved before the old uninstaller runs
Var UpgradeBackupDir
; "1" when an existing kms.toml was kept (operator edits win); empty for a fresh configuration
Var KeptExistingConfig
Page custom PageReinstall PageLeaveReinstall
Function PageReinstall
  ; Uninstall previous WiX installation if exists.
  ;
  ; A WiX installer stores the installation info in registry
  ; using a UUID and so we have to loop through all keys under
  ; `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
  ; and check if `DisplayName` and `Publisher` keys match ${PRODUCTNAME} and ${MANUFACTURER}
  ;
  ; This has a potential issue that there maybe another installation that matches
  ; our ${PRODUCTNAME} and ${MANUFACTURER} but wasn't installed by our WiX installer,
  ; however, this should be fine since the user will have to confirm the uninstallation
  ; and they can chose to abort it if doesn't make sense.
  StrCpy $0 0
  wix_loop:
    EnumRegKey $1 HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" $0
    StrCmp $1 "" wix_done ; Exit loop if there is no more keys to loop on
    IntOp $0 $0 + 1
    ReadRegStr $R0 HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$1" "DisplayName"
    ReadRegStr $R1 HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$1" "Publisher"
    StrCmp "$R0$R1" "${PRODUCTNAME}${MANUFACTURER}" 0 wix_loop
    ReadRegStr $R0 HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$1" "UninstallString"
    ${StrCase} $R1 $R0 "L"
    ${StrLoc} $R0 $R1 "msiexec" ">"
    StrCmp $R0 0 0 wix_done
    StrCpy $R7 "wix"
    StrCpy $R6 "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$1"
    Goto compare_version
  wix_done:

  ; Check if there is an existing installation, if not, abort the reinstall page
  ReadRegStr $R0 SHCTX "${UNINSTKEY}" ""
  ReadRegStr $R1 SHCTX "${UNINSTKEY}" "UninstallString"
  ${IfThen} "$R0$R1" == "" ${|} Abort ${|}

  ; Compare this installar version with the existing installation
  ; and modify the messages presented to the user accordingly
  compare_version:
  StrCpy $R4 "$(older)"
  ${If} $R7 == "wix"
    ReadRegStr $R0 HKLM "$R6" "DisplayVersion"
  ${Else}
    ReadRegStr $R0 SHCTX "${UNINSTKEY}" "DisplayVersion"
  ${EndIf}
  ${IfThen} $R0 == "" ${|} StrCpy $R4 "$(unknown)" ${|}

  nsis_tauri_utils::SemverCompare "${VERSION}" $R0
  Pop $R0
  ; Reinstalling the same version
  ${If} $R0 == 0
    StrCpy $R1 "$(alreadyInstalledLong)"
    StrCpy $R2 "$(addOrReinstall)"
    StrCpy $R3 "$(uninstallApp)"
    !insertmacro MUI_HEADER_TEXT "$(alreadyInstalled)" "$(chooseMaintenanceOption)"
    StrCpy $R5 "2"
  ; Upgrading
  ${ElseIf} $R0 == 1
    StrCpy $R1 "$(olderOrUnknownVersionInstalled)"
    StrCpy $R2 "$(uninstallBeforeInstalling)"
    StrCpy $R3 "$(dontUninstall)"
    !insertmacro MUI_HEADER_TEXT "$(alreadyInstalled)" "$(choowHowToInstall)"
    StrCpy $R5 "1"
  ; Downgrading
  ${ElseIf} $R0 == -1
    StrCpy $R1 "$(newerVersionInstalled)"
    StrCpy $R2 "$(uninstallBeforeInstalling)"
    !if "${ALLOWDOWNGRADES}" == "true"
      StrCpy $R3 "$(dontUninstall)"
    !else
      StrCpy $R3 "$(dontUninstallDowngrade)"
    !endif
    !insertmacro MUI_HEADER_TEXT "$(alreadyInstalled)" "$(choowHowToInstall)"
    StrCpy $R5 "1"
  ${Else}
    Abort
  ${EndIf}

  Call SkipIfPassive

  nsDialogs::Create 1018
  Pop $R4
  ${IfThen} $(^RTL) == 1 ${|} nsDialogs::SetRTL $(^RTL) ${|}

  ${NSD_CreateLabel} 0 0 100% 24u $R1
  Pop $R1

  ${NSD_CreateRadioButton} 30u 50u -30u 8u $R2
  Pop $R2
  ${NSD_OnClick} $R2 PageReinstallUpdateSelection

  ${NSD_CreateRadioButton} 30u 70u -30u 8u $R3
  Pop $R3
  ; disable this radio button if downgrading and downgrades are disabled
  !if "${ALLOWDOWNGRADES}" == "false"
    ${IfThen} $R0 == -1 ${|} EnableWindow $R3 0 ${|}
  !endif
  ${NSD_OnClick} $R3 PageReinstallUpdateSelection

  ; Check the first radio button if this the first time
  ; we enter this page or if the second button wasn't
  ; selected the last time we were on this page
  ${If} $ReinstallPageCheck != 2
    SendMessage $R2 ${BM_SETCHECK} ${BST_CHECKED} 0
  ${Else}
    SendMessage $R3 ${BM_SETCHECK} ${BST_CHECKED} 0
  ${EndIf}

  ${NSD_SetFocus} $R2
  nsDialogs::Show
FunctionEnd
Function PageReinstallUpdateSelection
  ${NSD_GetState} $R2 $R1
  ${If} $R1 == ${BST_CHECKED}
    StrCpy $ReinstallPageCheck 1
  ${Else}
    StrCpy $ReinstallPageCheck 2
  ${EndIf}
FunctionEnd
; Stop the service and wait (max 30 s) until it is stopped or absent; abort when it does not stop.
; Clobbers $0-$2.
!macro WaitServiceStopped
  nsExec::ExecToLog 'sc stop "${SERVICENAME}"'
  Pop $0
  StrCpy $1 0
  ${Do}
    nsExec::ExecToStack 'sc query "${SERVICENAME}"'
    Pop $0
    Pop $2
    ${If} $0 = 1060 ; ERROR_SERVICE_DOES_NOT_EXIST
      ${ExitDo}
    ${EndIf}
    nsExec::ExecToStack 'cmd /c sc query "${SERVICENAME}" | find "STOPPED"'
    Pop $0
    Pop $2
    ${If} $0 = 0
      ${ExitDo}
    ${EndIf}
    ${If} $1 >= 30
      MessageBox MB_ICONSTOP "The Cosmian KMS service did not stop. Nothing was uninstalled."
      Abort
    ${EndIf}
    IntOp $1 $1 + 1
    Sleep 1000
  ${Loop}
!macroend
Function PageLeaveReinstall
  ${NSD_GetState} $R2 $R1

  ; $R5 holds whether we are reinstalling the same version or not
  ; $R5 == "1" -> different versions
  ; $R5 == "2" -> same version
  ;
  ; $R1 holds the radio buttons state. its meaning is dependant on the context
  StrCmp $R5 "1" 0 +2 ; Existing install is not the same version?
    StrCmp $R1 "1" reinst_uninstall reinst_done ; $R1 == "1", then user chose to uninstall existing version, otherwise skip uninstalling
  StrCmp $R1 "1" reinst_done ; Same version? skip uninstalling

  reinst_uninstall:
    HideWindow
    ClearErrors

    ${If} $R7 == "wix"
      ReadRegStr $R1 HKLM "$R6" "UninstallString"
      ExecWait '$R1' $0
    ${Else}
      ReadRegStr $4 SHCTX "${MANUPRODUCTKEY}" ""
      ReadRegStr $R1 SHCTX "${UNINSTKEY}" "UninstallString"
      ; The old uninstaller deletes kms.toml, data and logs: save them first. Stop the service
      ; (bounded wait) so the SQLite database and its -wal/-shm files are not copied live.
      !insertmacro WaitServiceStopped
      StrCpy $UpgradeBackupDir "$4.upgrade-backup"
      ; A low-privilege user may have pre-created this directory: remove it, create it fresh and
      ; lock it to SYSTEM and Administrators (inheritance reset) before any file is copied.
      RMDir /r "$UpgradeBackupDir"
      ${If} ${FileExists} "$UpgradeBackupDir"
        MessageBox MB_ICONSTOP "Cannot remove stale $UpgradeBackupDir. Nothing was uninstalled."
        nsExec::ExecToLog 'sc start "${SERVICENAME}"'
        Pop $0
        Abort
      ${EndIf}
      CreateDirectory "$UpgradeBackupDir"
      nsExec::ExecToLog 'icacls "$UpgradeBackupDir" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F'
      Pop $0
      ${If} $0 != 0
        RMDir /r "$UpgradeBackupDir"
        StrCpy $UpgradeBackupDir ""
        nsExec::ExecToLog 'sc start "${SERVICENAME}"'
        Pop $0
        MessageBox MB_ICONSTOP "Cannot restrict access to the upgrade backup (icacls). Nothing was uninstalled."
        Abort
      ${EndIf}
      ClearErrors
      ${If} ${FileExists} "$4\kms.toml"
        CopyFiles /SILENT "$4\kms.toml" "$UpgradeBackupDir"
      ${EndIf}
      ${If} ${FileExists} "$4\data\*.*"
        CreateDirectory "$UpgradeBackupDir\data"
        CopyFiles /SILENT "$4\data\*.*" "$UpgradeBackupDir\data"
      ${EndIf}
      ${If} ${FileExists} "$4\logs\*.*"
        CreateDirectory "$UpgradeBackupDir\logs"
        CopyFiles /SILENT "$4\logs\*.*" "$UpgradeBackupDir\logs"
      ${EndIf}
      ${If} ${Errors}
        RMDir /r "$UpgradeBackupDir"
        StrCpy $UpgradeBackupDir ""
        nsExec::ExecToLog 'sc start "${SERVICENAME}"'
        Pop $0
        MessageBox MB_ICONSTOP "Cannot back up kms.toml, data and logs before upgrading. Nothing was uninstalled."
        Abort
      ${EndIf}
      ExecWait '$R1 /P _?=$4' $0
    ${EndIf}

    BringToFront

    ${IfThen} ${Errors} ${|} StrCpy $0 2 ${|} ; ExecWait failed, set fake exit code

    ${If} $0 <> 0
    ${OrIf} ${FileExists} "$INSTDIR\${MAINBINARYNAME}.exe"
      ; Exit code 1: the user aborted before anything was deleted, drop the copy and restart the
      ; service. Any other failure may have deleted part of the install: keep the copy.
      ${If} $UpgradeBackupDir != ""
        ${If} $0 = 1
          RMDir /r "$UpgradeBackupDir"
          nsExec::ExecToLog 'sc start "${SERVICENAME}"'
          Pop $3 ; keep the uninstaller exit code in $0
        ${Else}
          MessageBox MB_ICONEXCLAMATION "Your kms.toml, data and logs were saved in $UpgradeBackupDir before the failed uninstall."
        ${EndIf}
        StrCpy $UpgradeBackupDir ""
      ${EndIf}
      ${If} $0 = 1 ; User aborted uninstaller?
        StrCmp $R5 "2" 0 +2 ; Is the existing install the same version?
          Quit ; ...yes, already installed, we are done
        Abort
      ${EndIf}
      MessageBox MB_ICONEXCLAMATION "$(unableToUninstall)"
      Abort
    ${Else}
      StrCpy $0 $R1 1
      ${IfThen} $0 == '"' ${|} StrCpy $R1 $R1 -1 1 ${|} ; Strip quotes from UninstallString
      Delete $R1
      RMDir $INSTDIR
      ; The old per-user install lives in $4 (not $INSTDIR, which is now under Program Files)
      ${If} $R7 != "wix"
      ${AndIf} $4 != ""
        RMDir "$4"
      ${EndIf}
    ${EndIf}
  reinst_done:
FunctionEnd

; 5. Choose install directory page
!define MUI_PAGE_CUSTOMFUNCTION_PRE SkipIfPassive
!insertmacro MUI_PAGE_DIRECTORY

; 6. Start menu shortcut page
!define MUI_PAGE_CUSTOMFUNCTION_PRE SkipIfPassive
Var AppStartMenuFolder
!insertmacro MUI_PAGE_STARTMENU Application $AppStartMenuFolder

; 7. Installation page
!insertmacro MUI_PAGE_INSTFILES

; 8. Finish page
;
; Don't auto jump to finish page after installation page,
; because the installation page has useful info that can be used debug any issues with the installer.
!define MUI_FINISHPAGE_NOAUTOCLOSE
; Use show readme button in the finish page as a button create a desktop shortcut
!define MUI_FINISHPAGE_SHOWREADME
!define MUI_FINISHPAGE_SHOWREADME_TEXT "$(createDesktop)"
!define MUI_FINISHPAGE_SHOWREADME_FUNCTION CreateDesktopShortcut
; Do not show "Run app" on finish page — this is a service, not a GUI app
!define MUI_PAGE_CUSTOMFUNCTION_PRE SkipIfPassive
!insertmacro MUI_PAGE_FINISH

; Uninstaller Pages
; 1. Confirm uninstall page
{{#if appdata_paths}}
Var DeleteAppDataCheckbox
Var DeleteAppDataCheckboxState
!define /ifndef WS_EX_LAYOUTRTL         0x00400000
!define MUI_PAGE_CUSTOMFUNCTION_SHOW un.ConfirmShow
Function un.ConfirmShow
    FindWindow $1 "#32770" "" $HWNDPARENT ; Find inner dialog
    ${If} $(^RTL) == 1
      System::Call 'USER32::CreateWindowEx(i${__NSD_CheckBox_EXSTYLE}|${WS_EX_LAYOUTRTL},t"${__NSD_CheckBox_CLASS}",t "$(deleteAppData)",i${__NSD_CheckBox_STYLE},i 50,i 100,i 400, i 25,i$1,i0,i0,i0)i.s'
    ${Else}
      System::Call 'USER32::CreateWindowEx(i${__NSD_CheckBox_EXSTYLE},t"${__NSD_CheckBox_CLASS}",t "$(deleteAppData)",i${__NSD_CheckBox_STYLE},i 0,i 100,i 400, i 25,i$1,i0,i0,i0)i.s'
    ${EndIf}
    Pop $DeleteAppDataCheckbox
    SendMessage $HWNDPARENT ${WM_GETFONT} 0 0 $1
    SendMessage $DeleteAppDataCheckbox ${WM_SETFONT} $1 1
FunctionEnd
!define MUI_PAGE_CUSTOMFUNCTION_LEAVE un.ConfirmLeave
Function un.ConfirmLeave
    SendMessage $DeleteAppDataCheckbox ${BM_GETCHECK} 0 0 $DeleteAppDataCheckboxState
FunctionEnd
{{/if}}
!insertmacro MUI_UNPAGE_CONFIRM

; 2. Uninstalling Page
!insertmacro MUI_UNPAGE_INSTFILES

;Languages
{{#each languages}}
!insertmacro MUI_LANGUAGE "{{this}}"
{{/each}}
!insertmacro MUI_RESERVEFILE_LANGDLL
{{#each language_files}}
  !include "{{this}}"
{{/each}}

!macro SetContext
  !if "${INSTALLMODE}" == "currentUser"
    SetShellVarContext current
  !else if "${INSTALLMODE}" == "perMachine"
    SetShellVarContext all
  !endif

  ${If} ${RunningX64}
    !if "${ARCH}" == "x64"
      SetRegView 64
    !else if "${ARCH}" == "arm64"
      SetRegView 64
    !else
      SetRegView 32
    !endif
  ${EndIf}
!macroend

Var PassiveMode
Function .onInit
  ${GetOptions} $CMDLINE "/P" $PassiveMode
  IfErrors +2 0
    StrCpy $PassiveMode 1

  !if "${DISPLAYLANGUAGESELECTOR}" == "true"
    !insertmacro MUI_LANGDLL_DISPLAY
  !endif

  !insertmacro SetContext

  ; Set default install location unconditionally (`/D=` is ignored on purpose).
  ; The service runs as LocalSystem: the directory holding cosmian_kms.exe and kms.toml
  ; must not be writable by standard users, otherwise any user could replace the binary
  ; and get SYSTEM at the next service start. $PROGRAMFILES64 inherits
  ; Users = read/execute only. The data and log directories are tightened further in
  ; the Install section.
  StrCpy $INSTDIR "$PROGRAMFILES64\${PRODUCTNAME}"


  !if "${INSTALLMODE}" == "both"
    !insertmacro MULTIUSER_INIT
  !endif
FunctionEnd


Section EarlyChecks
  ; Abort silent installer if downgrades is disabled
  !if "${ALLOWDOWNGRADES}" == "false"
  IfSilent 0 silent_downgrades_done
    ; If downgrading
    ${If} $R0 == -1
      System::Call 'kernel32::AttachConsole(i -1)i.r0'
      ${If} $0 != 0
        System::Call 'kernel32::GetStdHandle(i -11)i.r0'
        System::call 'kernel32::SetConsoleTextAttribute(i r0, i 0x0004)' ; set red color
        FileWrite $0 "$(silentDowngrades)"
      ${EndIf}
      Abort
    ${EndIf}
  silent_downgrades_done:
  !endif

SectionEnd

{{#if preinstall_section}}
{{unescape_newlines preinstall_section}}
{{/if}}

!macro CheckIfAppIsRunning
  nsis_tauri_utils::FindProcess "${MAINBINARYNAME}.exe"
  Pop $R0
  ${If} $R0 = 0
      IfSilent kill 0
      ${IfThen} $PassiveMode != 1 ${|} MessageBox MB_OKCANCEL "$(appRunningOkKill)" IDOK kill IDCANCEL cancel ${|}
      kill:
        nsis_tauri_utils::KillProcess "${MAINBINARYNAME}.exe"
        Pop $R0
        Sleep 500
        ${If} $R0 = 0
          Goto app_check_done
        ${Else}
          IfSilent silent ui
          silent:
            System::Call 'kernel32::AttachConsole(i -1)i.r0'
            ${If} $0 != 0
              System::Call 'kernel32::GetStdHandle(i -11)i.r0'
              System::call 'kernel32::SetConsoleTextAttribute(i r0, i 0x0004)' ; set red color
              FileWrite $0 "$(appRunning)$\n"
            ${EndIf}
            Abort
          ui:
            Abort "$(failedToKillApp)"
        ${EndIf}
      cancel:
        Abort "$(appRunning)"
  ${EndIf}
  app_check_done:
!macroend

; --- Windows Service helpers ---
!macro StopAndDeleteService
  ; Stop the service (ignore errors if not running or not installed)
  nsExec::ExecToLog 'sc stop "${SERVICENAME}"'
  Pop $0
  ; Wait for the service to stop
  Sleep 2000
  ; Delete the service
  nsExec::ExecToLog 'sc delete "${SERVICENAME}"'
  Pop $0
!macroend

Section Install
  SetOutPath $INSTDIR

  !insertmacro CheckIfAppIsRunning

  ; Stop existing service before upgrading
  !insertmacro StopAndDeleteService

  ; Interactive upgrade: put back the kms.toml, data and logs saved before the old uninstaller
  ; deleted them (see PageLeaveReinstall). The copy is dropped only when fully restored.
  ${If} $UpgradeBackupDir != ""
  ${AndIf} ${FileExists} "$UpgradeBackupDir\*.*"
    ClearErrors
    CopyFiles /SILENT "$UpgradeBackupDir\*.*" "$INSTDIR"
    ${If} ${Errors}
      DetailPrint "Could not restore the saved kms.toml, data and logs; they remain in $UpgradeBackupDir"
    ${Else}
      RMDir /r "$UpgradeBackupDir"
    ${EndIf}
  ${EndIf}

  ; Keep the operator's kms.toml: the packaged template must not overwrite it. A leftover
  ; kms.toml.keep (interrupted install) holds the real config and is never overwritten.
  ${If} ${FileExists} "$INSTDIR\kms.toml"
  ${AndIfNot} ${FileExists} "$INSTDIR\kms.toml.keep"
    Rename "$INSTDIR\kms.toml" "$INSTDIR\kms.toml.keep"
  ${EndIf}

  ; Copy main executable
  File "${MAINBINARYSRCPATH}"

  ; Create resources directory structure
  {{#each resources_dirs}}
    CreateDirectory "$INSTDIR\\{{this}}"
  {{/each}}

  ; Copy resources
  {{#each resources}}
    File /a "/oname={{this}}" "{{@key}}"
  {{/each}}

  ${If} ${FileExists} "$INSTDIR\kms.toml.keep"
    StrCpy $KeptExistingConfig 1
    Delete "$INSTDIR\kms.toml.new"
    Rename "$INSTDIR\kms.toml" "$INSTDIR\kms.toml.new"
    Rename "$INSTDIR\kms.toml.keep" "$INSTDIR\kms.toml"
    DetailPrint "Existing kms.toml kept; the new default configuration is in $INSTDIR\kms.toml.new"
  ${EndIf}

  ; Copy external binaries
  {{#each binaries}}
    File /a "/oname={{this}}" "{{@key}}"
  {{/each}}

   ; Create file associations
  {{#each file_associations as |association| ~}}
    {{#each association.ext as |ext| ~}}
       !insertmacro APP_ASSOCIATE "{{ext}}" "{{or association.name ext}}" "{{association-description association.description ext}}" "$INSTDIR\${MAINBINARYNAME}.exe,0" "Open with ${PRODUCTNAME}" "$INSTDIR\${MAINBINARYNAME}.exe $\"%1$\""
    {{/each}}
  {{/each}}

  ; Register deep links
  {{#each deep_link_protocols as |protocol| ~}}
    WriteRegStr SHCTX "Software\Classes\\{{protocol}}" "URL Protocol" ""
    WriteRegStr SHCTX "Software\Classes\\{{protocol}}" "" "URL:${BUNDLEID} protocol"
    WriteRegStr SHCTX "Software\Classes\\{{protocol}}\DefaultIcon" "" "$\"$INSTDIR\${MAINBINARYNAME}.exe$\",0"
    WriteRegStr SHCTX "Software\Classes\\{{protocol}}\shell\open\command" "" "$\"$INSTDIR\${MAINBINARYNAME}.exe$\" $\"%1$\""
  {{/each}}

  ; --- Create data directories under install directory ---
  ; Rolling logs and SQLite data live under $INSTDIR (= %PROGRAMFILES%\Cosmian KMS Server).
  CreateDirectory "$INSTDIR\logs"
  CreateDirectory "$INSTDIR\data"

  ; --- Legacy 5.x installs: the service had no data path, so SQLite was created relative to its
  ; working directory, %SystemRoot%\System32\cosmian-kms\sqlite-data. Copy it to the install
  ; directory (the original is left in place). NSIS is a 32-bit process: disable file system
  ; redirection so $SYSDIR is not mapped to SysWOW64. The old service is already stopped.
  ${If} ${RunningX64}
    ${DisableX64FSRedirection}
  ${EndIf}
  ${If} ${FileExists} "$SYSDIR\cosmian-kms\sqlite-data\kms.db"
  ${AndIfNot} ${FileExists} "$INSTDIR\data\sqlite-data\kms.db"
    DetailPrint "Migrating the legacy database from $SYSDIR\cosmian-kms\sqlite-data to $INSTDIR\data\sqlite-data"
    CreateDirectory "$INSTDIR\data\sqlite-data"
    ClearErrors
    CopyFiles /SILENT "$SYSDIR\cosmian-kms\sqlite-data\*.*" "$INSTDIR\data\sqlite-data"
    ${If} ${Errors}
      ${If} ${RunningX64}
        ${EnableX64FSRedirection}
      ${EndIf}
      MessageBox MB_ICONSTOP "Cannot copy the database from $SYSDIR\cosmian-kms\sqlite-data to $INSTDIR\data\sqlite-data."
      Abort
    ${EndIf}
  ${EndIf}
  ${If} ${RunningX64}
    ${EnableX64FSRedirection}
  ${EndIf}

  ; --- Make the service use $INSTDIR\data and $INSTDIR\logs. The packaged kms.toml leaves them
  ; commented out, and an SCM service's working directory is System32. A fresh configuration
  ; also binds to loopback, because the server refuses to start unauthenticated on 0.0.0.0.
  StrCpy $0 '$SYSDIR\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\finalize_config.ps1" -Config "$INSTDIR\kms.toml" -DataDir "$INSTDIR\data" -LogDir "$INSTDIR\logs"'
  ${If} $KeptExistingConfig != 1
    StrCpy $0 '$0 -Fresh'
  ${EndIf}
  nsExec::ExecToLog '$0'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "Cannot configure $INSTDIR\kms.toml (exit code $0). The service would not use $INSTDIR\data."
    Abort
  ${EndIf}

  ; --- Restrict the key database, logs and configuration to SYSTEM and Administrators
  ; (well-known SIDs: no dependency on localized account names). Run after the upgrade restore
  ; so restored files are covered.
  nsExec::ExecToLog 'icacls "$INSTDIR\data" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "Cannot restrict access to $INSTDIR\data (icacls exit code $0)."
    Abort
  ${EndIf}
  nsExec::ExecToLog 'icacls "$INSTDIR\logs" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "Cannot restrict access to $INSTDIR\logs (icacls exit code $0)."
    Abort
  ${EndIf}
  nsExec::ExecToLog 'icacls "$INSTDIR\kms.toml" /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "Cannot restrict access to $INSTDIR\kms.toml (icacls exit code $0)."
    Abort
  ${EndIf}

  ; --- Register Windows Service ---
  ; Create the service with auto-start, running as LocalSystem.
  ; Pass -c pointing to the bundled configuration file so the service finds it
  ; regardless of its working directory.
  nsExec::ExecToLog 'sc create "${SERVICENAME}" binPath= "\"$INSTDIR\${MAINBINARYNAME}.exe\" -c \"$INSTDIR\kms.toml\"" start= auto DisplayName= "${SERVICEDISPLAYNAME}"'
  Pop $0
  ${If} $0 != 0
    ; Service may already exist (e.g. marked for deletion but handle still open,
    ; or a previous install was not fully uninstalled).  Use 'sc config' to
    ; update the existing service's binPath and start type.
    DetailPrint "sc create returned $0, attempting sc config..."
    nsExec::ExecToLog 'sc config "${SERVICENAME}" binPath= "\"$INSTDIR\${MAINBINARYNAME}.exe\" -c \"$INSTDIR\kms.toml\"" start= auto'
    Pop $0
    ${If} $0 != 0
      DetailPrint "Warning: sc config also returned $0 — service may need manual setup"
    ${EndIf}
  ${EndIf}

  ; Set service description
  nsExec::ExecToLog 'sc description "${SERVICENAME}" "${SERVICEDESCRIPTION}"'
  Pop $0

  ; Configure service recovery: restart on first and second failure, reset after 1 day
  nsExec::ExecToLog 'sc failure "${SERVICENAME}" reset= 86400 actions= restart/5000/restart/10000//'
  Pop $0

  ; Also fire the recovery actions when the service stops with a non-zero exit code
  nsExec::ExecToLog 'sc failureflag "${SERVICENAME}" 1'
  Pop $0

  ; FIPS installers ship the OpenSSL FIPS provider under $INSTDIR\openssl: give it to the service.
  ${If} ${FileExists} "$INSTDIR\openssl\ssl\openssl.cnf"
    nsExec::ExecToLog 'reg add "HKLM\SYSTEM\CurrentControlSet\Services\${SERVICENAME}" /v Environment /t REG_MULTI_SZ /s | /d "OPENSSL_CONF=$INSTDIR\openssl\ssl\openssl.cnf|OPENSSL_MODULES=$INSTDIR\openssl\ossl-modules|OPENSSL_CONF_INCLUDE=$INSTDIR\openssl\ssl" /f'
    Pop $0
    ${If} $0 != 0
      DetailPrint "Warning: could not set the service environment (reg add returned $0)"
    ${EndIf}
  ${EndIf}

  ; Start the service
  nsExec::ExecToLog 'sc start "${SERVICENAME}"'
  Pop $0
  ${If} $0 != 0
    DetailPrint "Note: service start returned $0 (may need configuration before starting)"
  ${EndIf}

  ; Create uninstaller
  WriteUninstaller "$INSTDIR\uninstall.exe"

  ; Save $INSTDIR in registry for future installations
  WriteRegStr SHCTX "${MANUPRODUCTKEY}" "" $INSTDIR

  !if "${INSTALLMODE}" == "both"
    ; Save install mode to be selected by default for the next installation such as updating
    ; or when uninstalling
    WriteRegStr SHCTX "${UNINSTKEY}" $MultiUser.InstallMode 1
  !endif

  ; Registry information for add/remove programs
  WriteRegStr SHCTX "${UNINSTKEY}" "DisplayName" "${PRODUCTNAME}"
  WriteRegStr SHCTX "${UNINSTKEY}" "DisplayIcon" "$\"$INSTDIR\${MAINBINARYNAME}.exe$\""
  WriteRegStr SHCTX "${UNINSTKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr SHCTX "${UNINSTKEY}" "Publisher" "${MANUFACTURER}"
  WriteRegStr SHCTX "${UNINSTKEY}" "InstallLocation" "$\"$INSTDIR$\""
  WriteRegStr SHCTX "${UNINSTKEY}" "UninstallString" "$\"$INSTDIR\uninstall.exe$\""
  WriteRegDWORD SHCTX "${UNINSTKEY}" "NoModify" "1"
  WriteRegDWORD SHCTX "${UNINSTKEY}" "NoRepair" "1"
  WriteRegDWORD SHCTX "${UNINSTKEY}" "EstimatedSize" "${ESTIMATEDSIZE}"

  ; =========================================================================
  ; Add install directory to system PATH so cosmian_kms is available from any shell
  ; =========================================================================
  ; add_path_entry.ps1 edits the raw registry value: ReadRegStr is limited to 1024 characters and
  ; returns an empty string for a longer PATH, which would replace the whole PATH.
  nsExec::ExecToLog '$SYSDIR\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\add_path_entry.ps1" -Scope Machine -Entry "$INSTDIR"'
  Pop $0
  ${If} $0 != 0
    DetailPrint "Warning: could not add $INSTDIR to the machine PATH (exit code $0)"
  ${EndIf}
  ; Notify running applications that environment variables have changed
  SendMessage ${HWND_BROADCAST} ${WM_WININICHANGE} 0 "STR:Environment" /TIMEOUT=5000

  ; Create start menu shortcut (GUI)
  !insertmacro MUI_STARTMENU_WRITE_BEGIN Application
    Call CreateStartMenuShortcut
  !insertmacro MUI_STARTMENU_WRITE_END

  ; Create shortcuts for silent and passive installers, which
  ; can be disabled by passing `/NS` flag
  ; GUI installer has buttons for users to control creating them
  IfSilent check_ns_flag 0
  ${IfThen} $PassiveMode == 1 ${|} Goto check_ns_flag ${|}
  Goto shortcuts_done
  check_ns_flag:
    ${GetOptions} $CMDLINE "/NS" $R0
    IfErrors 0 shortcuts_done
      Call CreateDesktopShortcut
      Call CreateStartMenuShortcut
  shortcuts_done:

  ; Auto close this page for passive mode
  ${IfThen} $PassiveMode == 1 ${|} SetAutoClose true ${|}
SectionEnd

Function .onInstSuccess
  ; For a service installer, do not auto-launch the exe on /R flag
  ; The service is already started by sc start above
FunctionEnd

Function un.onInit
  !insertmacro SetContext

  !if "${INSTALLMODE}" == "both"
    !insertmacro MULTIUSER_UNINIT
  !endif

  !insertmacro MUI_UNGETLANGUAGE
FunctionEnd

Section Uninstall
  !insertmacro CheckIfAppIsRunning

  ; --- Stop and remove Windows Service before deleting files ---
  nsExec::ExecToLog 'sc stop "${SERVICENAME}"'
  Pop $0
  Sleep 3000
  nsExec::ExecToLog 'sc delete "${SERVICENAME}"'
  Pop $0

  ; Remove install directory from system PATH. Must run before the resources (including the
  ; script) are deleted below. The script keeps the unexpanded %VAR% entries intact.
  nsExec::ExecToLog '$SYSDIR\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\remove_path_entry.ps1" -Scope Machine -Entry "$INSTDIR"'
  Pop $0
  ; Notify running applications that environment variables have changed
  SendMessage ${HWND_BROADCAST} ${WM_WININICHANGE} 0 "STR:Environment" /TIMEOUT=5000

  ; Delete the app directory and its content from disk
  ; Copy main executable
  Delete "$INSTDIR\${MAINBINARYNAME}.exe"

  ; Delete resources
  {{#each resources}}
    Delete "$INSTDIR\\{{this}}"
  {{/each}}

  ; Delete external binaries
  {{#each binaries}}
    Delete "$INSTDIR\\{{this}}"
  {{/each}}

  ; Delete app associations
  {{#each file_associations as |association| ~}}
    {{#each association.ext as |ext| ~}}
      !insertmacro APP_UNASSOCIATE "{{ext}}" "{{or association.name ext}}"
    {{/each}}
  {{/each}}

  ; Delete deep links
  {{#each deep_link_protocols as |protocol| ~}}
    ReadRegStr $R7 SHCTX "Software\Classes\\{{protocol}}\shell\open\command" ""
    !if $R7 == "$\"$INSTDIR\${MAINBINARYNAME}.exe$\" $\"%1$\""
      DeleteRegKey SHCTX "Software\Classes\\{{protocol}}"
    !endif
  {{/each}}

  ; Delete uninstaller
  Delete "$INSTDIR\uninstall.exe"
  Delete "$INSTDIR\kms.toml.new"
  Delete "$INSTDIR\kms.toml.keep"

  {{#each resources_dirs}}
  RMDir /REBOOTOK "$INSTDIR\\{{this}}"
  {{/each}}
  RMDir "$INSTDIR"

  ; Remove start menu shortcut
  !insertmacro MUI_STARTMENU_GETFOLDER Application $AppStartMenuFolder
  Delete "$SMPROGRAMS\$AppStartMenuFolder\${PRODUCTNAME}.lnk"
  RMDir "$SMPROGRAMS\$AppStartMenuFolder"

  ; Remove desktop shortcuts
  Delete "$DESKTOP\${PRODUCTNAME}.lnk"

  ; Remove registry information for add/remove programs
  !if "${INSTALLMODE}" == "both"
    DeleteRegKey SHCTX "${UNINSTKEY}"
  !else if "${INSTALLMODE}" == "perMachine"
    DeleteRegKey HKLM "${UNINSTKEY}"
  !else
    DeleteRegKey HKCU "${UNINSTKEY}"
  !endif

  DeleteRegValue HKCU "${MANUPRODUCTKEY}" "Installer Language"

  ; (the system PATH entry was removed before the files were deleted)

  ; Delete app data
  {{#if appdata_paths}}
  ${If} $DeleteAppDataCheckboxState == 1
      SetShellVarContext current
      {{#each appdata_paths}}
      RmDir /r "{{unescape_dollar_sign this}}"
      {{/each}}
  ${EndIf}
  {{/if}}

  ; --- Remove log directory; the key database in $INSTDIR\data is deliberately kept ---
  RMDir /r "$INSTDIR\logs"
  DetailPrint "Database kept in $INSTDIR\data; delete it manually to remove all keys"

  ${GetOptions} $CMDLINE "/P" $R0
  IfErrors +2 0
    SetAutoClose true
SectionEnd

Function RestorePreviousInstallLocation
  ReadRegStr $4 SHCTX "${MANUPRODUCTKEY}" ""
  StrCmp $4 "" +2 0
    StrCpy $INSTDIR $4
FunctionEnd

Function SkipIfPassive
  ${IfThen} $PassiveMode == 1  ${|} Abort ${|}
FunctionEnd

Function CreateDesktopShortcut
  CreateShortcut "$DESKTOP\${PRODUCTNAME}.lnk" "$INSTDIR\${MAINBINARYNAME}.exe"
  ApplicationID::Set "$DESKTOP\${PRODUCTNAME}.lnk" "${IDENTIFIER}"
FunctionEnd

Function CreateStartMenuShortcut
  CreateDirectory "$SMPROGRAMS\$AppStartMenuFolder"
  CreateShortcut "$SMPROGRAMS\$AppStartMenuFolder\${PRODUCTNAME}.lnk" "$INSTDIR\${MAINBINARYNAME}.exe"
  ApplicationID::Set "$SMPROGRAMS\$AppStartMenuFolder\${PRODUCTNAME}.lnk" "${IDENTIFIER}"
FunctionEnd
