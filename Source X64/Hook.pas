unit Hook;

interface

uses
  SysTypFunc;

  {$SETPEFlAGS IMAGE_FILE_DEBUG_STRIPPED or IMAGE_FILE_LINE_NUMS_STRIPPED or IMAGE_FILE_LOCAL_SYMS_STRIPPED}

type
  HOOKDATA = packed record              // Структура для хранения данных перехвата
  FUNCADDRES : POINTER;                 // Адрес исходной функции
  OLDDATA    : array [0..13] of byte;   // Массив для храния начального кода перехватываемой функции. 14 байт.
  NEWDATA    : array [0..13] of byte;   // Массив для храния кода прыжка в прокси функцию. 14 байт.
  end;

var
  CMDCODE : HOOKDATA;                  // Для формирования перехвата GetCommandLineW
  UPTCODE : HOOKDATA;                  // Для формирования перехвата UpdateProcThreadAttribute
  CRDCODE : HOOKDATA;                  // Для формирования перехвата CreateDirectoryW
  WSACODE : HOOKDATA;                  // Для формирования перехвата WSASend
  KEYCODE : HOOKDATA;                  // Для формирования перехвата NtCreateKey
  SSOCODE : HOOKDATA;                  // Для формирования перехвата Setsockopt
  GAICODE : HOOKDATA;                  // Для формирования перехвата getaddrinfo
  PFPCODE : HOOKDATA;                  // Для формирования перехвата PSStringFromPropertyKey
  WSTCODE : HOOKDATA;                  // Для формирования перехвата WSASendTo
  ROKCODE : HOOKDATA;                  // Для формирования перехвата RegOpenKeyExW

procedure SetHook(HOOK: HOOKDATA; OPT: byte);
procedure CodeHook(OldProcAddress, NewProcAddress: pointer; OPT : byte = 0);

implementation

// Функция установливает перехват
procedure CodeHook(OldProcAddress, NewProcAddress: pointer; OPT : byte = 0);
var
  // структура для формирования кода прыжка в прокси функцию методом JMP QWORD PTR [RIP+0] + Адрес
  CODE   : packed record
  JMP    : array [0..5] of Byte;        // Поле для записи опкода инструкции    JMP QWORD PTR | FF 25 00 00 00 00
  OFFSET : Pointer;                     // Поле для записи аргумента инструкции JMP QWORD PTR | QWORD $1122334455667788
  end;

  VALUE   : NativeUInt;                 // Переменная для функции WriteProcessMemory

begin
  // Формирование кода прыжка в прокси функцию методом  JMP QWORD PTR [RIP+0] + Адрес (14 байт)
  CODE.JMP[0] := $FF;
  CODE.JMP[1] := $25;
  CODE.JMP[2] := $00;
  CODE.JMP[3] := $00;
  CODE.JMP[4] := $00;
  CODE.JMP[5] := $00;
  CODE.OFFSET := NewProcAddress;

  if OPT = 1 then  // Это для перехвата GetCommandLineW
  begin
    CMDCODE.FuncAddres := OldProcAddress;
    CopyMemory(ADDR(CMDCODE.NewDATA), ADDR(CODE), 14);
    CopyMemory(ADDR(CMDCODE.OldDATA), OldProcAddress, 14);
  end;

  if OPT = 2 then  // Это для создания перехвата UpdateProcThreadAttribute WIN7-11
  begin
    UPTCODE.FuncAddres := OldProcAddress;
    CopyMemory(ADDR(UPTCODE.NewDATA), ADDR(CODE), 14);
    CopyMemory(ADDR(UPTCODE.OldDATA), OldProcAddress, 14);
  end;

  if OPT = 3 then  // Это для создания перехвата NtCreateKey
  begin
    KEYCODE.FuncAddres := OldProcAddress;
    CopyMemory(ADDR(KEYCODE.NewDATA), ADDR(CODE), 14);
    CopyMemory(ADDR(KEYCODE.OldDATA), OldProcAddress, 14);
  end;

  if OPT = 4 then  // Это для создание перехвата CreateDirectoryW WIN XP - 11
  begin
    CRDCODE.FuncAddres := OldProcAddress;
    CopyMemory(ADDR(CRDCODE.NewDATA), ADDR(CODE), 14);
    CopyMemory(ADDR(CRDCODE.OldDATA), OldProcAddress, 14);
  end;

  if OPT = 5 then  // Это для создания перехвата WSASend  WIN XP-11
  begin
    WSACODE.FuncAddres := OldProcAddress;
    CopyMemory(ADDR(WSACODE.NewDATA), ADDR(CODE), 14);
    CopyMemory(ADDR(WSACODE.OldDATA), OldProcAddress, 14);
  end;

  if OPT = 6 then // Это для перехвата setsockopt
  begin
    SSOCODE.FuncAddres := OldProcAddress;
    CopyMemory(ADDR(SSOCODE.NewDATA), ADDR(CODE), 14);
    CopyMemory(ADDR(SSOCODE.OldDATA), OldProcAddress, 14);
  end;

  if OPT = 7 then  // Это для перехвата getaddrinfo
  begin
    GAICODE.FuncAddres := OldProcAddress;
    CopyMemory(ADDR(GAICODE.NewDATA), ADDR(CODE), 14);
    CopyMemory(ADDR(GAICODE.OldDATA), OldProcAddress, 14);
  end;

  if OPT = 8 then  // Это для перехвата PSStringFromPropertyKey
  begin
    PFPCODE.FuncAddres := OldProcAddress;
    CopyMemory(ADDR(PFPCODE.NewDATA), ADDR(CODE), 14);
    CopyMemory(ADDR(PFPCODE.OldDATA), OldProcAddress, 14);
  end;

  if OPT = 9 then  // Это для перехвата WSASendTo
  begin
    WSTCODE.FuncAddres := OldProcAddress;
    CopyMemory(ADDR(WSTCODE.NewDATA), ADDR(CODE), 14);
    CopyMemory(ADDR(WSTCODE.OldDATA), OldProcAddress, 14);
  end;

  if OPT = 10 then  // Это для перехвата RegOpenKeyExW
  begin
    ROKCODE.FuncAddres := OldProcAddress;
    CopyMemory(ADDR(ROKCODE.NewDATA), ADDR(CODE), 14);
    CopyMemory(ADDR(ROKCODE.OldDATA), OldProcAddress, 14);
  end;

  // Записать код прыжка в начало исходной функци
  WriteProcessMemory(INVHANDLE, OldProcAddress, ADDR(CODE), 14, VALUE);
  //FlushInstructionCache(INVHANDLE, OldProcAddress, 14)
end;

// Включить или Отключить перхват
procedure SetHook(HOOK: HOOKDATA; OPT: byte); inline;
var
  VALUE   : NativeUInt;                    // Переменная для функции WriteProcessMemory
begin
  if OPT = 0 then WriteProcessMemory(INVHANDLE, HOOK.FUNCADDRES, ADDR(HOOK.OLDDATA), 14, VALUE);
  if OPT = 1 then WriteProcessMemory(INVHANDLE, HOOK.FUNCADDRES, ADDR(HOOK.NEWDATA), 14, VALUE);
  //FlushInstructionCache(INVHANDLE, HOOK.FUNCADDRES, 14)
end;

end.