; ProtoDeck Windows Setup Installer Script (NSIS Modern UI 2)
; Registers cleanly in Windows Control Panel (Programs & Features) and Windows 11 Installed Apps
; with Publisher / Distributor metadata, icon, shortcuts, and clean Uninstaller.

Unicode true

!define APP_NAME "ProtoDeck"
!define APP_PUBLISHER "Elzerl Studio"
!define APP_VERSION "1.0.8"
!define APP_VERSION_FULL "1.0.8.0"
!define APP_EXE "protodeck.exe"
!define APP_URL "https://github.com/elzerl/protodeck"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\ProtoDeck"
!define STARTUP_KEY "Software\Microsoft\Windows\CurrentVersion\Run"
!define STARTUP_APPROVED_KEY "Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"

!include "MUI2.nsh"
!include "FileFunc.nsh"

Name "${APP_NAME} ${APP_VERSION}"
OutFile "..\dist\ProtoDeck-Setup.exe"
InstallDir "$LOCALAPPDATA\Programs\${APP_NAME}"
InstallDirRegKey HKCU "${UNINSTALL_KEY}" "InstallLocation"
RequestExecutionLevel user
SetCompressor /SOLID lzma

; PE Version Metadata on ProtoDeck-Setup.exe (shown in Windows Properties & UAC/SmartScreen details)
VIProductVersion "${APP_VERSION_FULL}"
VIAddVersionKey "ProductName" "${APP_NAME}"
VIAddVersionKey "CompanyName" "${APP_PUBLISHER}"
VIAddVersionKey "LegalCopyright" "Copyright (c) 2026 ${APP_PUBLISHER}"
VIAddVersionKey "FileDescription" "${APP_NAME} Setup Installer — Multi-Protocol File Server"
VIAddVersionKey "FileVersion" "${APP_VERSION_FULL}"
VIAddVersionKey "ProductVersion" "${APP_VERSION}"
VIAddVersionKey "OriginalFilename" "ProtoDeck-Setup.exe"

; Modern UI configuration
!define MUI_ICON "..\assets\protodeck.ico"
!define MUI_UNICON "..\assets\protodeck.ico"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\${APP_EXE}"
!define MUI_FINISHPAGE_RUN_TEXT "Jalankan ${APP_NAME} sekarang"
!define MUI_FINISHPAGE_LINK "Kunjungi GitHub ${APP_NAME}"
!define MUI_FINISHPAGE_LINK_LOCATION "${APP_URL}"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "Indonesian"

Section "${APP_NAME} Core (Wajib)" SecCore
  SectionIn RO

  ; Stop any running ProtoDeck instance cleanly before overwriting executable
  nsExec::ExecToStack 'taskkill /IM "${APP_EXE}" /F'
  Pop $0
  Pop $1
  Sleep 400

  SetOutPath "$INSTDIR"
  File "..\dist\${APP_EXE}"

  ; Write Uninstaller
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; Start Menu Shortcuts
  CreateDirectory "$SMPROGRAMS\${APP_NAME}"
  CreateShortCut "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
  CreateShortCut "$SMPROGRAMS\${APP_NAME}\Uninstall ${APP_NAME}.lnk" "$INSTDIR\Uninstall.exe" "" "$INSTDIR\Uninstall.exe" 0

  ; If user already had ProtoDeck registered in Windows Startup, update path to new $INSTDIR
  ReadRegStr $R0 HKCU "${STARTUP_KEY}" "${APP_NAME}"
  StrCmp $R0 "" skip_existing_startup
    WriteRegStr HKCU "${STARTUP_KEY}" "${APP_NAME}" '"$INSTDIR\${APP_EXE}"'
    WriteRegBin HKCU "${STARTUP_APPROVED_KEY}" "${APP_NAME}" 020000000000000000000000
  skip_existing_startup:

  ; Calculate installed size in KB for Control Panel
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0

  ; Register in Windows Control Panel -> Programs and Features & Win11 Settings -> Apps
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\${APP_EXE},0"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "${UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegStr HKCU "${UNINSTALL_KEY}" "URLInfoAbout" "${APP_URL}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "HelpLink" "${APP_URL}"
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "EstimatedSize" "$0"
SectionEnd

Section "Shortcut Desktop" SecDesktop
  CreateShortCut "$DESKTOP\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
SectionEnd

Section /o "Jalankan otomatis saat Windows Startup" SecStartup
  WriteRegStr HKCU "${STARTUP_KEY}" "${APP_NAME}" '"$INSTDIR\${APP_EXE}" --minimized'
  WriteRegBin HKCU "${STARTUP_APPROVED_KEY}" "${APP_NAME}" 020000000000000000000000
SectionEnd

Section "Uninstall"
  ; Stop running ProtoDeck before removing binary
  nsExec::ExecToStack 'taskkill /IM "${APP_EXE}" /F'
  Pop $0
  Pop $1
  Sleep 400

  ; Remove files
  Delete "$INSTDIR\${APP_EXE}"
  Delete "$INSTDIR\${APP_EXE}.new"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  ; Remove shortcuts
  Delete "$DESKTOP\${APP_NAME}.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}\Uninstall ${APP_NAME}.lnk"
  RMDir "$SMPROGRAMS\${APP_NAME}"

  ; Remove Control Panel Uninstall & Startup entries
  DeleteRegKey HKCU "${UNINSTALL_KEY}"
  DeleteRegValue HKCU "${STARTUP_KEY}" "${APP_NAME}"
  DeleteRegValue HKCU "${STARTUP_APPROVED_KEY}" "${APP_NAME}"
SectionEnd
