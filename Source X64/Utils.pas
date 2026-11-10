unit Utils;

interface

uses
  SysTypFunc;

{$SETPEFlAGS IMAGE_FILE_DEBUG_STRIPPED or IMAGE_FILE_LINE_NUMS_STRIPPED or IMAGE_FILE_LOCAL_SYMS_STRIPPED}
{$WARN SYMBOL_PLATFORM OFF}
{$WARN SYMBOL_DEPRECATED OFF}

CONST
  faReadOnly  = $00000001 platform;
  faHidden    = $00000002 platform;
  faSysFile   = $00000004 platform;
  faVolumeID  = $00000008 platform deprecated;
  faDirectory = $00000010;
  faArchive   = $00000020 platform;
  faSymLink   = $00000400;
  faAnyFile   = $000001FF;

TYPE
  TSearchRec = record
    Time: integer platform deprecated;
    Size: Int64;
    Attr: integer;
    Name: string;
    ExcludeAttr: integer;
    FindHandle: THandle platform;
    FindData: TWin32FindData platform;
  end;

var
  OS : byte; // Переменная условного номера версии ОС  

procedure FindClose(var F: TSearchRec);
procedure REPLACE(var PSTR: string; RSTR: string);
procedure GetOSVer;
function FindFirst(const Path: string; Attr: Integer; var  F: TSearchRec): Integer;
function FindNext(var F: TSearchRec): Integer;
function XPOS(Const SubStr, Str : String) : Integer;
function FindMatchingFile(var F: TSearchRec): Integer;
function GetDIR(const PROGDIR: string; PROFDIR: string; FULLPATCH : boolean): string;
function GetAPPDir(DIR : string): string;
function DirNameDistil(const Dir : string): string;
function GetModule(Const Module: PChar): THandle;
function Upper(Ch: AnsiChar): AnsiChar; overload; inline;
function Upper(Ch: WideChar): WideChar; overload; inline;

implementation

// Функция для определения версию ОС
procedure GetOSVer;
var
  OSINFO : TOSVersionInfo;
begin
  OSINFO.dwOSVersionInfoSize := SizeOf(OSINFO);
  GetVersionEx(OSINFO);
  OS := 2;
  if OSINFO.dwMajorVersion = 5 then OS := 1; // Windows XP
end; 

// Функция для получения идентификатора библиотеки
function GetModule(Const Module: PChar): THandle;
begin
  Result := GetModuleHandle(Module);                       // Получить идентификатор
  if Result = 0 then Result := LoadLibrary(Module);        // Если идентификатор не получен загрузить библиотеку
end;

// Удалить из имени директории последовательно все '..\' и '.'
function DirNameDistil(const Dir : string): string;
var
  DirName : string;
begin
  DirName := Dir;
  while XPOS('..\', DirName) <> 0 do DELETE(DirName, XPOS('..\', DirName), 3);
  while XPOS('.\', DirName) <> 0 do DELETE(DirName, XPOS('.\', DirName), 1);
  Result := DirName;
end;

// Функция для формирования пути к DATADIR и CACHEDIR
function GetDIR(const PROGDIR: string; PROFDIR: string; FULLPATCH : boolean): string;
var
  FName: PChar;
  Len: Integer;
  FileName: string;
  Buffer: array[0..MAX_PATH - 1] of Char;
begin
  Result := PROFDIR;
  if FULLPATCH = True then
  begin
    FileName:= PROGDIR + PROFDIR;
    Len := GetFullPathName(PChar(FileName), MAX_PATH, Buffer, FName);
    if Len <> 0 then SetString(Result, Buffer, Len)
  end;
end;

// Функция для определения пути к программе
function GetAPPDir(DIR : string): string;
var
  Len: INTEGER;
begin
  Len := Length(DIR);
  while (Len <> 0) and (DIR[Len] <> '\') do Dec(Len);
  Result := Copy(DIR, 0, Len);
end;

// Процедура для замены подстановочных строк
procedure Replace(var PSTR: string; RSTR: string);
var
  SETPOS : integer;
begin
  SETPOS := XPOS('%DATADIR%', PSTR);
  if SETPOS <> 0 then
  begin
    Delete(PSTR, SETPOS, 9);
    Insert(RSTR, PSTR, SETPOS);
  end;
end;

function Upper(ch: AnsiChar): AnsiChar;
begin
  Result := Ch;
  case Result of 'a'..'z':  Dec(Result, Ord('a') - Ord('A')); end;
end;

function Upper(Ch: WideChar): WideChar;
begin
  Result := Ch;
  case Ch of 'a'..'z': Result := WideChar(Word(Ch) and $FFDF); end;
end;

// -----------------------------------------------------
// Описание функций для поиска файлов и папок по шаблону
// -----------------------------------------------------
function FindMatchingFile(var F: TSearchRec): Integer;
begin
  with F do
  begin
    while FindData.dwFileAttributes and ExcludeAttr <> 0 do
      if not FindNextFile(FindHandle, FindData) then
      begin
        Result := GetLastError;
        Exit;
      end;
    Attr := FindData.dwFileAttributes;
    Name := FindData.cFileName;
  end;
  Result := 0;
end;

procedure FindClose(var F: TSearchRec);
begin
  if F.FindHandle <> INVHANDLE then
  begin
    SysTypFunc.FindClose(F.FindHandle);
    F.FindHandle := INVHANDLE;
  end;
end;

function FindFirst(const Path: string; Attr: Integer; var  F: TSearchRec): Integer;
const
  faSpecial = faHidden or faSysFile or faDirectory;
begin
  F.ExcludeAttr := not Attr and faSpecial;
  F.FindHandle := FindFirstFile(PChar(Path), F.FindData);
  if F.FindHandle <> INVHANDLE then
  begin
    Result := FindMatchingFile(F);
    if Result <> 0 then FindClose(F);
  end else
    Result := GetLastError;
end;

function FindNext(var F: TSearchRec): Integer;
begin
  if FindNextFile(F.FindHandle, F.FindData) then Result := FindMatchingFile(F) else Result := GetLastError;
end;

// Поиск позиции подстроки в строке не зависимо от регистра символов
function XPOS(Const SubStr, Str : String) : Integer;
var
  StrLen, SubStrLen : Integer;
  Compare : boolean;
  I, J : integer;
begin
  StrLen := Length(Str);
  SubStrLen := Length(SubStr);
  Result := 0;
  Compare := True;                                                   // Начальное значение флага cовпадения
  if (SubStrLen = 0) or (SubStrLen > StrLen) then Exit;
  for I := 0 to StrLen - SubStrLen do                                // Цикл поиска подстроки
  begin
    for J := 1 to SubStrLen do                                       // Цикл посимвольного сравнения
    begin
      Compare := Upper(Str[J+I]) = Upper(SubStr[J]);                 // Привести символы к верхнему регистру и сравнить
      if Compare = False then break;                                 // Если флаг сброшен выйти из цикла
    end;
    if Compare = True then                                           // Если все символы совпали тогда
    begin
      Result := I + 1;
      break;
    end;
  end;
end;

end.