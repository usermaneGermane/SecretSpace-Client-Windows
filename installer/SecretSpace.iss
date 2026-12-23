; SecretSpace installer - compiled by the SecretSpace Builder (builder\build.py)
; with Inno Setup 6:
;     ISCC.exe /DAppVersion=2.1.0 installer\SecretSpace.iss
;
; Installs for the current user only (no admin prompt), by default into
; %LOCALAPPDATA%\Programs\SecretSpace, with a Start Menu entry, an optional
; desktop shortcut and an uninstaller in Settings > Apps.
;
; The vaults are NOT in the program folder. The "installed" marker file makes
; SecretSpace keep them in %APPDATA%\SecretSpace (see vault.get_home_dir), so an
; upgrade or an uninstall never touches them. A copy installed before the
; rename (as PassMan) has them in %APPDATA%\PassMan: the app renames that
; folder at its next start (vault.settle_home); see DataHome below.
;
; Silent install, e.g. for testing:
;     SecretSpace-Client-Installer.exe /VERYSILENT /DIR="C:\somewhere" /TASKS="desktopicon"
;                       /MOVEVAULTS="E:\old\SecretSpace"

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
; Four plain numbers: a test version's AppVersion (3.0.0-alpha.1) is not
; one, so the builder passes 3.0.0.1 here as well.
#ifndef FileVersion
  #define FileVersion "0.0.0.0"
#endif

[Setup]
; Never change AppId: it is how an upgrade finds the copy it replaces.
AppId={{2142690B-93AA-41F8-9056-BE62EE0426B4}
AppName=SecretSpace
AppVersion={#AppVersion}
AppVerName=SecretSpace {#AppVersion}
VersionInfoVersion={#FileVersion}
DefaultDirName={autopf}\SecretSpace
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
; Windows 10 and 11 only (11 reports itself as 10.0.22000+). Older Windows
; gets a clear "needs Windows 10" message instead of a broken install.
MinVersion=10.0
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..
OutputBaseFilename=SecretSpace-Client-Installer
SetupIconFile=..\sourceFiles\SecretSpace-logo.ico
UninstallDisplayIcon={app}\SecretSpace.exe
UninstallDisplayName=SecretSpace
WizardStyle=modern
; The pictures come from make_wizard_images.py: 100%, 150% and 200% scaling.
WizardImageFile=wizard-large-100.bmp,wizard-large-150.bmp,wizard-large-200.bmp
WizardSmallImageFile=wizard-small-100.bmp,wizard-small-150.bmp,wizard-small-200.bmp
; The GPL needs no "I accept": a page that says what it allows, and the
; full text installed beside the program.
InfoBeforeFile=licence-notice.txt
Compression=lzma2
SolidCompression=yes
; The PATH task below.
ChangesEnvironment=yes
; Close a running SecretSpace before replacing its files.
CloseApplications=yes
; The vault move below writes to the user's own profile on purpose.
UsedUserAreasWarning=no

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Shortcuts:"
Name: "clipath"; Description: "Make the &command line (secretspace-cli) available in every terminal"; GroupDescription: "Command line:"; Flags: unchecked

[InstallDelete]
; An upgrade must not leave the previous version's libraries behind:
; PyInstaller's folder (4.2.0 and earlier) and what Nuitka writes beside
; SecretSpace.exe (4.3.0 and newer): their folders, by name only; {app} is a folder
; the user chose, so nothing else in it is touched. A DLL a newer build no
; longer has may stay behind; nothing loads it.
Type: filesandordirs; Name: "{app}\_internal"
Type: filesandordirs; Name: "{app}\tcl"
Type: filesandordirs; Name: "{app}\tcl8"
Type: filesandordirs; Name: "{app}\tk"
Type: filesandordirs; Name: "{app}\PIL"
Type: filesandordirs; Name: "{app}\cryptography"
Type: filesandordirs; Name: "{app}\customtkinter"
Type: filesandordirs; Name: "{app}\cli"
; Nor the program and shortcuts of the name before SecretSpace. An upgrade
; keeps the folder it was installed in, even if that folder has the old name.
Type: files; Name: "{app}\PassMan.exe"
Type: files; Name: "{autoprograms}\PassMan.lnk"
Type: files; Name: "{autodesktop}\PassMan.lnk"

[Files]
Source: "..\build\installer\SecretSpace.dist\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\build\installer\SecretSpace-CLI.dist\*"; DestDir: "{app}\cli"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "installed"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
; Browser autofill: the browsers' host manifests, beside the command line
; that is the helper they start (their "path" is relative to them).
Source: "browser\*.json"; DestDir: "{app}\cli"; Flags: ignoreversion

[Icons]
; The app id is the one the app takes at start (win_notify.APP_ID): Windows
; shows the new-version notification only for an app id a Start menu
; shortcut carries, and groups the taskbar button with it (SEC-46).
Name: "{autoprograms}\SecretSpace"; Filename: "{app}\SecretSpace.exe"; AppUserModelID: "IrbixSecurity.SecretSpace"
Name: "{autodesktop}\SecretSpace"; Filename: "{app}\SecretSpace.exe"; AppUserModelID: "IrbixSecurity.SecretSpace"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}\cli"; Tasks: clipath; Check: NotOnPath
; Browser autofill (browser_register.py): where each browser of this user
; finds SecretSpace's helper. The app's Settings, Browser autofill,
; Connect browsers writes the same keys. Removed with the program.
Root: HKCU; Subkey: "Software\Google\Chrome\NativeMessagingHosts\io.github.usermanegermane.secretspace"; ValueType: string; ValueName: ""; ValueData: "{app}\cli\io.github.usermanegermane.secretspace.json"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Microsoft\Edge\NativeMessagingHosts\io.github.usermanegermane.secretspace"; ValueType: string; ValueName: ""; ValueData: "{app}\cli\io.github.usermanegermane.secretspace.json"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\io.github.usermanegermane.secretspace"; ValueType: string; ValueName: ""; ValueData: "{app}\cli\io.github.usermanegermane.secretspace.json"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Chromium\NativeMessagingHosts\io.github.usermanegermane.secretspace"; ValueType: string; ValueName: ""; ValueData: "{app}\cli\io.github.usermanegermane.secretspace.json"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Mozilla\NativeMessagingHosts\io.github.usermanegermane.secretspace"; ValueType: string; ValueName: ""; ValueData: "{app}\cli\io.github.usermanegermane.secretspace.firefox.json"; Flags: uninsdeletekey

[Run]
Filename: "{app}\SecretSpace.exe"; Description: "Start SecretSpace now"; Flags: nowait postinstall skipifsilent

[Code]
var
  MovePage: TInputOptionWizardPage;
  FromPage: TInputDirWizardPage;

{ Where the installed app's data is right now: SecretSpace, unless only the
  folder of the old name exists. Setup does not rename that folder - the app
  does, at its next start (vault.settle_home) - so vaults moved in here go
  where the others are and are renamed with them, never beside them. }
function DataHome: String;
var
  NewHome, OldHome: String;
begin
  NewHome := ExpandConstant('{userappdata}\SecretSpace');
  OldHome := ExpandConstant('{userappdata}\PassMan');
  if (not DirExists(NewHome)) and DirExists(OldHome) then
    Result := OldHome
  else
    Result := NewHome;
end;

function HasVaults(Dir: String): Boolean;
var
  FindRec: TFindRec;
begin
  Result := FindFirst(AddBackslash(Dir) + '*.vault.enc', FindRec);
  if Result then
    FindClose(FindRec);
end;

{ The folder that holds the *.vault.enc files of a portable copy in Dir:
  its vault folder, the older data folder, or Dir itself. '' if none. }
function VaultFolderIn(Dir: String): String;
begin
  Dir := RemoveBackslashUnlessRoot(Dir);
  if HasVaults(Dir + '\vault') then
    Result := Dir + '\vault'
  else if HasVaults(Dir + '\data') then
    Result := Dir + '\data'
  else if HasVaults(Dir) then
    Result := Dir
  else
    Result := '';
end;

{ Where the command line's folder is in the user's PATH, 0 = nowhere. }
function PathPosition(Path: String): Integer;
begin
  Result := Pos(';' + Lowercase(ExpandConstant('{app}\cli')) + ';',
                ';' + Lowercase(Path) + ';');
end;

function NotOnPath: Boolean;
var
  Path: String;
begin
  Result := not RegQueryStringValue(HKCU, 'Environment', 'Path', Path)
            or (PathPosition(Path) = 0);
end;

procedure RemoveFromPath;
var
  Path, Mine: String;
  At: Integer;
begin
  if not RegQueryStringValue(HKCU, 'Environment', 'Path', Path) then
    Exit;
  At := PathPosition(Path);
  if At = 0 then
    Exit;
  Mine := ExpandConstant('{app}\cli');
  { With the semicolon before it; the first entry has one after it. }
  if At > 1 then
    Delete(Path, At - 1, Length(Mine) + 1)
  else
    Delete(Path, 1, Length(Mine) + 1);
  RegWriteExpandStringValue(HKCU, 'Environment', 'Path', Path);
end;

{ An unlock session of the command line is a running program: its files
  could not be replaced. }
procedure EndSessions;
var
  Code: Integer;
  Exe: String;
begin
  Exe := ExpandConstant('{app}\cli\secretspace-cli.exe');
  if FileExists(Exe) then
    Exec(Exe, 'lock', '', SW_HIDE, ewWaitUntilTerminated, Code);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  EndSessions;
  Result := '';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    EndSessions;
    RemoveFromPath;
  end;
end;

procedure InitializeWizard;
begin
  MovePage := CreateInputOptionPage(wpSelectTasks,
    'Existing vaults', 'Have you used a portable copy before?',
    'This copy of SecretSpace keeps its vaults in your user profile:' + #13#10 +
    '    ' + DataHome + #13#10 + #13#10 +
    'If you have 2.x vaults next to an earlier portable program (it was ' +
    'called PassMan then), Setup can move ' +
    'them there now. They are moved, not copied, so you still have one ' +
    'copy. A vault that already exists in your profile is never ' +
    'overwritten.' + #13#10 + #13#10 +
    'Back up your vault folder first, as you would before any upgrade.',
    False, False);
  MovePage.Add('&Move my vaults from an earlier portable copy');

  FromPage := CreateInputDirPage(MovePage.ID,
    'Existing vaults', 'Where is your earlier portable copy?',
    'Choose the folder that contains the old program and its vault ' +
    'folder, then click Next.', False, '');
  FromPage.Add('');
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := (PageID = FromPage.ID) and not MovePage.Values[0];
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID = FromPage.ID then
  begin
    if VaultFolderIn(FromPage.Values[0]) = '' then
    begin
      MsgBox('There are no vaults (*.vault.enc) in that folder or in a ' +
             'vault folder inside it.', mbError, MB_OK);
      Result := False;
    end
    else if CompareText(VaultFolderIn(FromPage.Values[0]),
                        DataHome + '\vault') = 0 then
    begin
      MsgBox('Those vaults are already where this copy keeps them.',
             mbInformation, MB_OK);
      Result := False;
    end;
  end;
end;

function SameSize(A, B: String): Boolean;
var
  SizeA, SizeB: Int64;
begin
  Result := FileSize64(A, SizeA) and FileSize64(B, SizeB) and (SizeA = SizeB);
end;

{ Move one user's vault: <user>.vault.enc plus its .bak and .base, if there.
  Everything is copied and checked before any original is deleted; if a
  copy fails, the copies are removed again and the originals stay put. }
function MoveUser(Src, Dest, VaultName: String): Boolean;
var
  Names: array[0..2] of String;
  I: Integer;
begin
  Names[0] := VaultName;
  Names[1] := VaultName + '.bak';
  Names[2] := VaultName + '.base';
  Result := True;
  for I := 0 to 2 do
    if FileExists(Src + '\' + Names[I]) then
      if not (FileCopy(Src + '\' + Names[I], Dest + '\' + Names[I], True)
              and SameSize(Src + '\' + Names[I], Dest + '\' + Names[I])) then
        Result := False;
  for I := 0 to 2 do
    if FileExists(Src + '\' + Names[I]) then
      if Result then
        DeleteFile(Src + '\' + Names[I])
      else
        DeleteFile(Dest + '\' + Names[I]);
end;

procedure MoveVaults(FromDir: String);
var
  Src, Dest, User, Moved, Kept, Failed, Report: String;
  FindRec: TFindRec;
begin
  Src := VaultFolderIn(FromDir);
  if Src = '' then
    Exit;
  Dest := DataHome + '\vault';
  ForceDirectories(Dest);
  if FindFirst(Src + '\*.vault.enc', FindRec) then
  try
    repeat
      User := Copy(FindRec.Name, 1, Length(FindRec.Name) - Length('.vault.enc'));
      if FileExists(Dest + '\' + FindRec.Name) then
        Kept := Kept + #13#10 + '    ' + User
      else if MoveUser(Src, Dest, FindRec.Name) then
        Moved := Moved + #13#10 + '    ' + User
      else
        Failed := Failed + #13#10 + '    ' + User;
    until not FindNext(FindRec);
  finally
    FindClose(FindRec);
  end;

  { Preferences are not secret and the old copy may still be used: copy. }
  FromDir := RemoveBackslashUnlessRoot(FromDir);
  if FileExists(FromDir + '\config.json') and
     not FileExists(DataHome + '\config.json') then
    FileCopy(FromDir + '\config.json', DataHome + '\config.json', True);

  if Moved <> '' then
    Report := Report + 'Moved to ' + Dest + ':' + Moved + #13#10 + #13#10;
  if Kept <> '' then
    Report := Report + 'Left where they were, because a vault of the same ' +
              'name is already in your profile:' + Kept + #13#10 + #13#10;
  if Failed <> '' then
    Report := Report + 'Could not be moved, and were left untouched in ' +
              Src + ':' + Failed + #13#10 + #13#10;
  Log(Report);
  SuppressibleMsgBox(Report, mbInformation, MB_OK, IDOK);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  FromDir: String;
begin
  if CurStep <> ssPostInstall then
    Exit;
  FromDir := ExpandConstant('{param:MOVEVAULTS|}');
  if (FromDir = '') and MovePage.Values[0] then
    FromDir := FromPage.Values[0];
  if FromDir <> '' then
    MoveVaults(FromDir);
end;
