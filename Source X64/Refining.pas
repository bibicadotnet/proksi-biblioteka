unit Refining;

interface

uses
  SysTypFunc,
  Hook,
  Parametrs,
  Utils;

{$SETPEFlAGS IMAGE_FILE_DEBUG_STRIPPED or IMAGE_FILE_LINE_NUMS_STRIPPED or IMAGE_FILE_LOCAL_SYMS_STRIPPED}

type

  // Запись для функции WSASend
  WSABUF = record
    len: Cardinal;
    buf: PAnsiChar;
  end;

  // Запись для функции WSASend
  WSAOVERLAPPED = record
    Internal: DWORD;
    InternalHigh : DWORD;
    Offset : DWORD;
    OffsetHigh : DWORD;
    hEvent : THANDLE;
  end;

  TSocket = Cardinal;

  SunB = packed record // Структура представления адреса
    B1: Byte; // в виде 4-х байт
    B2: Byte;
    B3: Byte;
    B4: Byte;
  end;

  SunW = packed record // Структура представления адреса
    W1: Word;          // в виде 2-х слов
    W2: Word;
  end;

  inaddr = record           // Структура для хранения IP-адреса
    case integer of         // Вариант представления адреса
      0: (SB: SunB);        // как последовательнось четырех байт
      1: (SW: SunW);        // как последовательность двух двухбайтных слов
      2: (Saddr: Cardinal); // как одно четырехбайтное слово
  end;
  TInAddr = inaddr;

  sockaddrin = record // Структура для сокета
    case Integer of                         // Вариант представления данных
      0: (
          sinfamily: Word;                  // Семейство адресов (2 байта)
          sinport: Word;                    // Номер порта (2 байта)
          sinaddr: TInAddr;                 // Структура с IP-адресом (4 байта)
          sinzero: array[0..7] of Byte      // Дополнение до размера структуры sockaddr (8 байт)
         );
      1: (
          safamily: Word;                   // Семейство адресов (2 байта)
          sadata: array[0..13] of Byte      // Данные (14 байт)
         )
  end;
  TSockAddrIn = sockaddrin;

  sockaddr = record
    sinfamily: Word;
    sinzero: array[0..13] of Byte;
  end;
  TSockAddr = sockaddr;

  PAddrInfo = Pointer;        // Нетипизированный указатель
  AddrInfo = packed record
    ai_flags: Integer;        // Флаги, указывающие параметры, используемые в функции getaddrinfo
    ai_family: Integer;       // Семейство адресов
    ai_socktype: Integer;     // Тип сокета
    ai_protocol: Integer;     // Тип протокола
    ai_addrlen: NativeUInt;   // Длина буфера в байтах, на который указывает элемент ai_addr
    ai_canonname: Pointer;    // Каноническое имя для хоста. Указатель PAnsiChar
    ai_addr: Pointer;         // Указатель на тип данных TSockAddrIn
    ai_next: PAddrInfo;       // Указатель PAddrInfo на следующую структуру типа AddrInfo
  end;

  TWSAOverlappedCompletionRoutine = procedure (dwError : DWORD; cbTransferred : DWORD; var lpOverlapped : WSAOVERLAPPED; dwFlags : DWORD);
  TGetaddrinfo = function(const Nodename: PAnsiChar; const Servname : PAnsiChar; const hints: PAddrInfo; var pResult: PAddrInfo): Integer; stdcall;
  TWSASend = function(
                      S: TSocket;	const lpBuffers: WSABuf; dwBufferCount: DWORD; var lpNumberOfBytesSent: DWORD; dwFlags: DWORD;
                      var lpOverlapped: WSAOverlapped;	lpCompletionRoutine: TWSAOverlappedCompletionRoutine
                      ): Integer; stdcall;
  TWSASendTo = function(
                        S: TSocket; const lpBuffers: WSABuf; dwBufferCount: DWORD; var lpNumberOfBytesSent: DWORD; dwFlags: DWORD;
                        const lpTo: TSockAddr; iTolen: Integer; var lpOverlapped: WSAOverlapped; lpCompletionRoutine: TWSAOverlappedCompletionRoutine
                        ): Integer; stdcall;
  TClosesocket = function(s: TSocket): Integer; stdcall;
  TSetsockopt = function(s: TSocket; level, optname: Integer; optval: PAnsiChar; optlen: Integer): Integer; stdcall;

VAR
  RAWWSASend : TWSASend;              // Оригинальная функция WSASend
  RAWWSASendTo : TWSASendTo;          // Оригинальная функция WSASendTo
  RAWSetsockopt : TSetsockopt;        // Оригинальная функция Setsockopt
  Closesocket : TClosesocket;         // Функция закрытия сокета
  RAWGetaddrinfo : Tgetaddrinfo;      // Функция получения адреса

function WSASend(
                 S: TSocket; const lpBuffers: WSABuf; dwBufferCount: DWORD; var lpNumberOfBytesSent: DWORD; dwFlags: DWORD;
                 var lpOverlapped: WSAOverlapped;	lpCompletionRoutine: TWSAOverlappedCompletionRoutine
                 ): Integer; stdcall;
function WSASendTo(S: TSocket; const lpBuffers: WSABuf; dwBufferCount: DWORD; var lpNumberOfBytesSent: DWORD; dwFlags: DWORD;
                   const lpTo: TSockAddr; iTolen: Integer; var lpOverlapped: WSAOverlapped; lpCompletionRoutine: TWSAOverlappedCompletionRoutine
                  ): Integer; stdcall;
function Setsockopt(s: TSocket; level, optname: Integer; optval: PAnsiChar; optlen: Integer): Integer; stdcall;

function Listen(s: TSocket; backlog: Integer): Integer; stdcall;
function Getaddrinfo(const Nodename: PAnsiChar; const Servname : PAnsiChar; const hints: PAddrInfo; var pResult: PAddrInfo): Integer; stdcall;

implementation

// *******************************************
// Реализация функций доступа к интернет
// *******************************************

// Функция поиска DNS записи в UDP запросах
function DNS(const Buf: PAnsiChar; Len: Cardinal; var Name : String; var HTTPS: boolean): boolean;
const
  SEARSH   : array [0..11] of Byte = ($FF,$FF,$01,$00,$00,$01,$00,$00,$00,$00,$00,$00); // ID + флаги
  SEARCHM  : array [0..11] of Byte = ($01,$01,$00,$00,$00,$00,$00,$00,$00,$00,$00,$00);
var
  Cmp : boolean;
  I : integer;
  X : integer;
  L : Cardinal;
  P : Cardinal;

begin
  Cmp := False;
  P := 0;

  if Len > 11 then                                  // Если размер данных больше 11
  begin
    for X := 0 to Len - 12 do                       // Цикл проверки буфера от начала
    begin
      for I := 0 to 11 do                           // Цикл проверки последовательности
      begin
        if SEARCHM[i] = $01 then Continue;
        Cmp := Byte(Buf[X + I]) = SEARSH[i];        // Сравнить байты
        if Cmp = False then Break;                  // Прервать цикл при первом же отличии
      end;
      if Cmp = True then 
      begin 
        P := X + 12;                                // Положение размера первой метки в данных
        Break;                                      // Прервать цикл
      end;
    end;

    if Cmp = True then                                                // Декодирование меток
    begin
      while (P < Len) do
      begin
        L := Byte(Buf[P]);                                            // Считать размер метки
        Inc(P, 1);                                                    // Перейти на позицию метки
        if (L = 0) then Break;                                        // Прервать цикл если метка нулевая или если конец меток
        if (L and $C0) <> 0 then Break;                               // Пропускать упакованные метки. Kernel Flow
        if P + L > Len then Break;                                    // Kernel Flow
        if (Name <> '') then  Name := Name + '.';                     // Добавить точку после каждой метки
        for I := P to P + L - 1 do Name := Name + Char(Buf[I]);       // Считать метку из буфера
        Inc(P, L);                                                    // Увеличить P на L (перейти на позицию размера следующей метки)
      end;
    end;

    if Cmp = True then             // Определение типа записи HTTPS
    begin
      if (Byte(Buf[Len-3]) = $41) and (Byte(Buf[Len-1]) = $01) then HTTPS := True else HTTPS := False;
    end;
  end;
  Result := Cmp;
end;

function ScanTCP(const Buf: PAnsiChar; Len: Cardinal; var AddrPos: Cardinal): boolean;
const
  CHSEARSH   : array [0..5] of Byte = ($16,$03,$01,$FF,$FF,$01); // Тип + Версия (3.1 , 3.2 , 3.3) + Размер + Тип сообщения
  CHSEARCHM  : array [0..5] of Byte = ($00,$00,$01,$01,$01,$00); // Маска поиска (любая версия, любой размер)

  HTSEARSH   : array [0..15] of Byte = ($48,$54,$54,$50,$2F,$31,$2E,$31,$0D,$0A,$48,$6F,$73,$74,$3A,$20); // HTTP/1.1 + перевод строки + Host: + пробел
  HTSEARCHM  : array [0..15] of Byte = ($00,$00,$00,$00,$00,$00,$00,$00,$00,$00,$01,$00,$00,$00,$00,$00); // Маска поиска

var
  i : integer;
  X : integer;
  ClientHello : boolean;
  Host : boolean;
begin

  AddrPos := 0;
  Result := False;
  ClientHello := False;
  Host := False;

  // --- Поиск ClientHello --- //
  if Len > 5 then
  begin
    for i := 0 to 5 do
    begin
      if CHSEARCHM[i] = $01 then Continue;         // Пропустить дальнейшие вычисления и начать сначала
      ClientHello := Byte(Buf[i]) = CHSEARSH[i];   // Прервать цикл
      if not ClientHello then Break;
    end;
  end;

  // --- Поиск HTTP-заголовка "Host: " после "HTTP/1.1" --- //
  if (Len > 15) and not ClientHello then
  begin
    for X := 0 to Len - 16 do                     // Цикл проверки буфера от начала
    begin
      for i := 0 to 15 do                         // Цикл проверки последовательности
      begin
        if HTSEARCHM[i] = $01 then Continue;
        Host := Byte(Buf[X + i]) = HTSEARSH[i];
        if not Host or (X > 512) then Break;      // Не проверять весь буффер если данных в нём больше 512 байт
      end;
      if Host = True then
      begin
        AddrPos := X + 16;                        // Положение адреса в данных
        Break;
      end;
    end;
  end;

  if ClientHello or Host then Result := True;
end;

// Модифицированная функция WSASend. Проверят содержимое буфера, закрывает сокет или отправляет данные в подключенный сокет.
function WSASend(
                 S: TSocket; const lpBuffers: WSABuf; dwBufferCount: DWORD; var lpNumberOfBytesSent: DWORD; dwFlags: DWORD;
                 var lpOverlapped: WSAOverlapped;	lpCompletionRoutine: TWSAOverlappedCompletionRoutine
                 ): Integer; stdcall;
Var
  I: integer;
  Cmp : boolean;
  X, Y: integer;
  AddrPos : Cardinal;
begin
  Cmp := False;
  // Врианты результата выполнения функции WSASend
  // 0 - выполнена без ошибок. 10050 - Сеть не работает. 10053 - Соединение прервано. 10057 - Сокет не подключен.
  Result := SOCETERROR;
  AddrPos := 0;

  if ScanTCP(lpBuffers.buf, lpBuffers.len, AddrPos) then
  begin
    // Цикл сравнения содержимого буфера со списком
    for I := 0 to REFINELISTNUM - 1 do
    begin
      if lpBuffers.Len < (REFINELIST[I].len + AddrPos) then Continue;         // Пропустить если имя домена длинней чем размер данных
      for X := AddrPos to lpBuffers.Len - REFINELIST[I].len do
      begin
        for Y := 0 to REFINELIST[I].len - 1 do
        begin
          Cmp := Upper(lpBuffers.Buf[X+Y]) = Upper(REFINELIST[I].buf[Y]);
          if Cmp = False then break;
        end;
        if Cmp = True then break;
      end;
      if Cmp = True then break;
    end;
  end;

  if Cmp = True then
  begin
    SetLastError(10054);    // 10054 - соединение сброшено удаленной стороной
    Exit;
  end;

  SetHook(WSACODE, 0);
  Result := RAWWSASend(S, lpBuffers, dwBufferCount, lpNumberOfBytesSent, dwFlags, lpOverlapped,	lpCompletionRoutine);
  SetHook(WSACODE, 1);
end;

// Функция WSASendTo используется в протоколах UDP
// В том числе в DNS запросах. Не используется если DNSOFF=1.
function WSASendTo(s: TSocket; const lpBuffers: WSABuf; dwBufferCount: DWORD; var lpNumberOfBytesSent: DWORD; dwFlags: DWORD;
                   const lpTo: TSockAddr; iTolen: Integer; var lpOverlapped: WSAOverlapped; lpCompletionRoutine: TWSAOverlappedCompletionRoutine
                  ): Integer; stdcall;
Var
  I: integer;
  Cmp : boolean;
  Name : String;
  HostName : String;
  HTTPS : boolean;
begin
  Cmp := False;
  HTTPS := False;
  // Врианты результата выполнения функции WSASendTo
  // 0 - выполнена без ошибок. 10050 - Сеть не работает. 10053 - Соединение прервано. 10057 - Сокет не подключен.
  Result := SOCETERROR;
  Name := '';
  HostName := '';
  lpCompletionRoutine := nil;

  if DNS(lpBuffers.buf, lpBuffers.len, HostName, HTTPS) then         // Если в данных DNS запрос
  begin
    for I := 0 to REFINELISTNUM - 1 do
    begin
      SetString(Name, PAnsiChar(REFINELIST[I].buf), REFINELIST[I].Len);
      if HostName <> '' then if XPOS(Name, HostName) <> 0 then Cmp := True;
      if Cmp = True then break;
    end;
    if ECHOFF = True then if HTTPS = True then Cmp := True;
  end;

  if Cmp = True then
  begin
    SetLastError(10054);    // 10054 - соединение сброшено удаленной стороной
    Exit;
  end;

  SetHook(WSTCODE, 0);
  Result := RAWWSASendTo(S, lpBuffers, dwBufferCount, lpNumberOfBytesSent, dwFlags, lpTo, iTolen, lpOverlapped,	lpCompletionRoutine);
  SetHook(WSTCODE, 1);
end;

// Функция задаёт парамтры сокета. level - это уровень, optname - это опция
function Setsockopt(s: TSocket; level, optname: Integer; optval: PAnsiChar; optlen: Integer): Integer; stdcall;
var
  Cmp : boolean;
begin
  Cmp := False;
  Result := SOCETERROR;

  if BCTOFF = True then               // Отключить широковещательную рассылку
  begin
    if (level = $FFFF) and (optname = $20) then Cmp := true;   // Не настраивать сокет для отправки широковещательных данных
    if (level = $0) and (optname = $9) then Cmp := true;       // Не назначать интерфейс для многоадресной рассылки
    if (level = $0) and (optname = $C) then Cmp := true;       // Не присоединять сокет к предоставленной группе многоадресной рассылки
    if level = $29 then Cmp := true;                           // Не использовать семейство адресов IP6
  end;

  if Cmp = True then
  begin
    SetLastError(10050);    // 10054 - соединение сброшено удаленной стороной
    Exit;
  end;

  SetHook(SSOCODE, 0);
  Result := RAWSetsockopt (s, level, optname, optval, optlen);
  SetHook(SSOCODE, 1);
end;

// Функция Listen переводит сокет в режим ожидания запросо от клиентов
function Listen(s: TSocket; backlog: Integer): Integer; stdcall;
begin
  Closesocket(s);
  Result := 0;
end;

// Функция getaddrinfo для получения IP адреса узла из его имени
function GetAddrInfo(const Nodename: PAnsiChar; const Servname : PAnsiChar; const hints: PAddrInfo; var pResult: PAddrInfo): Integer; stdcall;
var
  Cmp : boolean;
  I: integer;
  Name: String;
begin
  Cmp := False;
  Result := 11001;                    // 11001 - Узел не найден. 11004 - Нет данных.
  for I := 0 to REFINELISTNUM - 1 do  // Цикл сравнения имени со списком
  begin
    Name := '';
    SetString(Name, PAnsiChar(REFINELIST[I].buf), REFINELIST[I].Len);
    if (Nodename <> nil) and (Nodename <> '') then if XPOS(Name, String(Nodename)) <> 0 then Cmp := True;
    if Cmp = true then Break;
  end;

  if Cmp = True then Exit;

  SetHook(GAICODE, 0);
  Result := RAWGetaddrinfo(Nodename, Servname, hints, pResult);
  SetHook(GAICODE, 1);
end;

end.
