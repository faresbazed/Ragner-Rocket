; Ragnar-Rocket Windows installer (NSIS 3).
; Built by scripts/installer.py, which passes the paths and version below.
;
; Bundled: Ragnar-Rocket.exe (with the engine bundle embedded inside it) and
; the official signed Wintun 0.14.1 amd64 wintun.dll.
; Checked at install time, never bundled: Microsoft Edge (the dashboard's app
; window; the default browser is the fallback) and VCRUNTIME140.dll (needed
; only by the optional Slipstream engine). WebView2 is not used by the app.

!ifndef APP_VERSION
  !define APP_VERSION "0.5.2"
!endif
!ifndef APP_VERSION_4
  !define APP_VERSION_4 "0.5.2.0"
!endif
!ifndef ADAPTER_ID
  !define ADAPTER_ID "SWD\WINTUN\{47a85a79-73ba-3f43-4299-94f4ea33c357}"
!endif
!ifndef SOURCE_EXE
  !error "SOURCE_EXE is required"
!endif
!ifndef SOURCE_WINTUN
  !error "SOURCE_WINTUN is required"
!endif
!ifndef SOURCE_WINTUN_LICENSE
  !error "SOURCE_WINTUN_LICENSE is required"
!endif
!ifndef SOURCE_STOP_PS1
  !error "SOURCE_STOP_PS1 is required"
!endif
!ifndef APP_ICON
  !error "APP_ICON is required"
!endif
!ifndef OUTPUT_EXE
  !define OUTPUT_EXE "ragnar-rocket-setup-amd64.exe"
!endif

Unicode True
SetCompressor /SOLID lzma
Name "Ragnar-Rocket ${APP_VERSION}"
Caption "Installing Ragnar-Rocket ${APP_VERSION}"
BrandingText "Ragnar-Rocket ${APP_VERSION}"
OutFile "${OUTPUT_EXE}"
InstallDir "$PROGRAMFILES64\Ragnar-Rocket"
InstallDirRegKey HKLM "Software\Ragnar-Rocket" "InstallDir"
RequestExecutionLevel admin
ShowInstDetails show
ShowUnInstDetails show

!include "MUI2.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"

!define MUI_ABORTWARNING
!define MUI_ICON "${APP_ICON}"
!define MUI_UNICON "${APP_ICON}"
!define MUI_FINISHPAGE_RUN "$INSTDIR\Ragnar-Rocket.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Launch Ragnar-Rocket now (already elevated, ready to connect)"
!define MUI_FINISHPAGE_LINK "Ragnar-Rocket on GitHub"
!define MUI_FINISHPAGE_LINK_LOCATION "https://github.com/faresbazed/Ragner-Rocket"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

VIProductVersion "${APP_VERSION_4}"
VIAddVersionKey /LANG=${LANG_ENGLISH} "ProductName" "Ragnar-Rocket"
VIAddVersionKey /LANG=${LANG_ENGLISH} "FileDescription" "Ragnar-Rocket installer"
VIAddVersionKey /LANG=${LANG_ENGLISH} "FileVersion" "${APP_VERSION}"
VIAddVersionKey /LANG=${LANG_ENGLISH} "ProductVersion" "${APP_VERSION}"
VIAddVersionKey /LANG=${LANG_ENGLISH} "CompanyName" "Fares Bazed"
VIAddVersionKey /LANG=${LANG_ENGLISH} "LegalCopyright" "Ragnar-Rocket contributors"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_OK|MB_ICONSTOP "Ragnar-Rocket requires 64-bit Windows."
    Abort
  ${EndIf}
  SetRegView 64
FunctionEnd

; Stop the app and only its own engine copies, then remove the app's stale
; Wintun adapter. Runs before files are overwritten and before uninstall.
Function StopRocketProcesses
  InitPluginsDir
  File /oname=$PLUGINSDIR\stop-processes.ps1 "${SOURCE_STOP_PS1}"
  nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\stop-processes.ps1" -AdapterId "${ADAPTER_ID}"'
  Pop $0
  ; Fallback for the app itself if PowerShell is restricted by policy.
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /IM Ragnar-Rocket.exe'
  Pop $0
FunctionEnd

; Check what is genuinely required and offer official downloads when missing.
; Nothing unverified is downloaded or bundled.
Function CheckPrerequisites
  SetRegView 64

  ; 1. Microsoft Edge hosts the dashboard in its own app window
  ;    (msedge.exe --app=...). Without it the app opens the default browser,
  ;    which still works; offer the official Edge download.
  ClearErrors
  ReadRegStr $0 HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe" ""
  IfErrors 0 edge_found
  StrCpy $0 ""
  ${If} ${FileExists} "$PROGRAMFILES\Microsoft\Edge\Application\msedge.exe"
    StrCpy $0 "$PROGRAMFILES\Microsoft\Edge\Application\msedge.exe"
  ${ElseIf} ${FileExists} "$PROGRAMFILES64\Microsoft\Edge\Application\msedge.exe"
    StrCpy $0 "$PROGRAMFILES64\Microsoft\Edge\Application\msedge.exe"
  ${EndIf}
  ${If} $0 == ""
    DetailPrint "Microsoft Edge not found: the dashboard will open in the default browser."
    MessageBox MB_YESNO|MB_ICONINFORMATION "Microsoft Edge was not found. Ragnar-Rocket opens its dashboard in a Microsoft Edge app window and otherwise uses your default browser.$\r$\n$\r$\nOpen the official Microsoft Edge download page now?" IDNO edge_found
    ExecShell "open" "https://www.microsoft.com/edge"
  ${EndIf}
edge_found:

  ; 2. WebView2 Runtime is not used by Ragnar-Rocket (its interface is served
  ;    locally and opened in Edge --app or the default browser), so it is only
  ;    reported, never required.
  ClearErrors
  ReadRegStr $0 HKLM "SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" "pv"
  ${If} $0 == ""
    ReadRegStr $0 HKCU "Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" "pv"
  ${EndIf}
  ${If} $0 == ""
    DetailPrint "WebView2 Runtime: not required by Ragnar-Rocket (dashboard uses Edge app mode or the default browser)."
  ${Else}
    DetailPrint "WebView2 Runtime present: $0 (not required by Ragnar-Rocket)."
  ${EndIf}

  ; 3. VCRUNTIME140.dll is imported only by the optional Slipstream engine
  ;    (slipstream-client.exe). Ragnar-Rocket.exe, sing-box.exe, xray.exe and
  ;    dnstt-client.exe are static Go binaries without that dependency.
  ${IfNot} ${FileExists} "$WINDIR\System32\vcruntime140.dll"
  ${AndIfNot} ${FileExists} "$WINDIR\Sysnative\vcruntime140.dll"
  ${AndIfNot} ${FileExists} "$WINDIR\SysWOW64\vcruntime140.dll"
    DetailPrint "VCRUNTIME140.dll not found (only the optional Slipstream engine needs it)."
    MessageBox MB_YESNO|MB_ICONINFORMATION "The optional Slipstream tunnel engine needs the Microsoft Visual C++ 2015-2022 x64 Redistributable (VCRUNTIME140.dll), which was not found. All other modes work without it.$\r$\n$\r$\nOpen the official Microsoft download page now?" IDNO vc_done
    ExecShell "open" "https://aka.ms/vs/17/release/vc_redist.x64.exe"
  ${EndIf}
vc_done:

  ; 4. Wintun: sing-box 1.12.14 embeds the Wintun 0.14.1 driver DLL and loads
  ;    it itself, so no separate driver installation is needed. The official
  ;    signed wintun.dll is installed beside the app for repair and reference.
  DetailPrint "Wintun adapter driver: bundled (sing-box embeds Wintun 0.14.1; wintun.dll installed for reference)."
FunctionEnd

Section "Ragnar-Rocket" SecMain
  SectionIn RO
  SetShellVarContext all
  SetRegView 64
  Call StopRocketProcesses

  SetOutPath "$INSTDIR"
  File /oname=Ragnar-Rocket.exe "${SOURCE_EXE}"
  File /oname=wintun.dll "${SOURCE_WINTUN}"
  File /oname=LICENSE-Wintun.txt "${SOURCE_WINTUN_LICENSE}"
  File /oname=stop-processes.ps1 "${SOURCE_STOP_PS1}"
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; The Windows VPN adapter needs elevation: make Windows prompt for UAC on
  ; every launch of the installed exe (shortcuts inherit it).
  WriteRegStr HKLM "Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers" "$INSTDIR\Ragnar-Rocket.exe" "~ RUNASADMIN"

  WriteRegStr HKLM "Software\Ragnar-Rocket" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "Software\Ragnar-Rocket" "Version" "${APP_VERSION}"

  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Ragnar-Rocket" "DisplayName" "Ragnar-Rocket"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Ragnar-Rocket" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Ragnar-Rocket" "Publisher" "Fares Bazed"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Ragnar-Rocket" "DisplayIcon" "$INSTDIR\Ragnar-Rocket.exe,0"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Ragnar-Rocket" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Ragnar-Rocket" "URLInfoAbout" "https://github.com/faresbazed/Ragner-Rocket"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Ragnar-Rocket" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Ragnar-Rocket" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Ragnar-Rocket" "NoModify" 1
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Ragnar-Rocket" "NoRepair" 1

  CreateDirectory "$SMPROGRAMS\Ragnar-Rocket"
  CreateShortCut "$SMPROGRAMS\Ragnar-Rocket\Ragnar-Rocket.lnk" "$INSTDIR\Ragnar-Rocket.exe" "" "$INSTDIR\Ragnar-Rocket.exe" 0
  CreateShortCut "$SMPROGRAMS\Ragnar-Rocket\Uninstall Ragnar-Rocket.lnk" "$INSTDIR\Uninstall.exe" "" "$INSTDIR\Uninstall.exe" 0
  CreateShortCut "$SMPROGRAMS\Ragnar-Rocket\Ragnar-Rocket on GitHub.lnk" "https://github.com/faresbazed/Ragner-Rocket"
  CreateShortCut "$DESKTOP\Ragnar-Rocket.lnk" "$INSTDIR\Ragnar-Rocket.exe" "" "$INSTDIR\Ragnar-Rocket.exe" 0

  Call CheckPrerequisites
SectionEnd

Section "Uninstall"
  SetRegView 64
  SetShellVarContext all
  Call un.StopRocketProcesses

  ; Saved profiles are user data: keep them unless explicitly asked to delete.
  SetShellVarContext current
  MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "Also delete the saved Ragnar-Rocket configurations in $APPDATA\Ragnar-Rocket?" IDNO keep_profiles
  Delete "$APPDATA\Ragnar-Rocket\profiles.dat"
  RMDir "$APPDATA\Ragnar-Rocket"
keep_profiles:
  SetShellVarContext all

  Delete "$DESKTOP\Ragnar-Rocket.lnk"
  Delete "$SMPROGRAMS\Ragnar-Rocket\Ragnar-Rocket.lnk"
  Delete "$SMPROGRAMS\Ragnar-Rocket\Uninstall Ragnar-Rocket.lnk"
  Delete "$SMPROGRAMS\Ragnar-Rocket\Ragnar-Rocket on GitHub.lnk"
  RMDir "$SMPROGRAMS\Ragnar-Rocket"

  DeleteRegValue HKLM "Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers" "$INSTDIR\Ragnar-Rocket.exe"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Ragnar-Rocket"
  DeleteRegKey HKLM "Software\Ragnar-Rocket"

  Delete "$INSTDIR\Ragnar-Rocket.exe"
  Delete "$INSTDIR\wintun.dll"
  Delete "$INSTDIR\LICENSE-Wintun.txt"
  Delete "$INSTDIR\stop-processes.ps1"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
SectionEnd

Function un.StopRocketProcesses
  InitPluginsDir
  File /oname=$PLUGINSDIR\stop-processes.ps1 "${SOURCE_STOP_PS1}"
  nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\stop-processes.ps1" -AdapterId "${ADAPTER_ID}"'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /IM Ragnar-Rocket.exe'
  Pop $0
  Sleep 300
FunctionEnd
