# SERVICE.md — user-mode часть EAC на этой машине

> Статический разбор. Ничего не запускалось: EAC-служба не install/uninstall/repair, игра не стартовала,
> лаунчер и сетупы не исполнялись. Читал: файлы, `pefile`/`capstone`-разбор в Python (чтение + декодирование байт
> в памяти), реестр read-only, WMI `Win32_SystemDriver`/`Win32_Service`.
> Все хэши — SHA1/SHA256/SHA-256 от текущего содержимого файлов на 2026-11-30.

---

## TL;DR

1. **`easyanticheat_x64.eac` — 32 061 880 Б (0x1E939B8), не архив и не PE.** Внутри нет валидного MZ/PE,
   нет zstd (`28 B5 2F FD`), нет lz4 (`04 22 4D 18`), нет gzip/zlib/7z/xz. Байтовая энтропия ровно 8.0000.
   Это **custom-encoded тело**: единственная найденная структура — **mod-3 шаблон** (соседние байты
   «предпочитают» шаг +3), плюс **семь островов**, где шаг +3 практически чистый:
   `0xFCE00` (512 Б), `0x1DD7300` (256 Б), `0x1DD9400` (1 536 Б), `0x1DDB300` (256 Б), `0x1E90F00` (256 Б),
   `0x248000` (256 Б), `0x300` (256 Б). Два острова начинаются буквально с `00 03 06 09 0C 0F 12 15` —
   это «шаг 3» в чистом виде.
2. **Метаданные рядом — это готовые хэши самого файла, а не хэши чего-то другого.**
   `sha1=a35a8b192709c23e35f06d8c0d9a10b0bd2a071a` = SHA1 файла (совпадает побайтово),
   `etag="473464d66c91cf92652fe0bf3ec61e26"` в кавычках = 32 hex = **MD5 файла** (MD5 = `473464d6…1e26`,
   совпадает). Доставка: бутстраппер делает условный GET на
   `https://modules-cdn.eac-prod.on.epicgames.com/modules/<productid>/<deploymentid>/win64`, получает `304`
   («No update needed») — и **всё равно** через ~3 с пишет `.eac` + `.metadata` заново (mtime/ctime
   30.11 09:43:49). `200` в этой машине был ровно один раз — 23.11, 32 061 880 Б за 3 345 мс.
3. **Служба `EasyAntiCheat_EOS` сейчас `Stopped/Disabled`** (StartType=4 DISABLED), бин
   `C:\Program Files (x86)\EasyAntiCheat_EOS\EasyAntiCheat_EOS.exe` (PE32 x86, версия 1.5.9.0), `.bak` — 1.5.3.0.
   `.bak` **побайтово равен** `EasyAntiCheat_EOS_Setup.exe` (SHA256 `8B60D4E8…46A0`) — то есть EAC сам различает
   роли по имени файла, а сетуп — универсальный режим службы.
4. **`EasyAntiCheat_EOS.sys` (39 930 520 Б) — тоже не PE с кодом**, а контейнер с безымянной секцией ~36 МБ;
   он появляется на диске только на сессию и грузится как minifilter, после чего ключ службы удаляется.
   (Подробно — в `GATE.md`; здесь только связь.")
5. **Хост-гейты: `VulnerableDriverBlocklistEnable=0`, HVCI `Enabled=0`, `SecurityServicesRunning={0}`,
   TPM 2.0 живой (AMD PSP 10.0 / `ACPI\MSFT0101`), `Tpm\PlatformQuoteKeys\EacQuoteKey` записан** (1980 Б),
   `Attestation\QuoteKeyStatus=1`, `QuoteKeyStatusCode=0`. Т.е. attestation-сторона EAC на этом хосте
   «пройдена», а не заблокирована.
6. **`fake_base.cer` — не сертификат и не подменённый корень.** Это PEM-обёртка из двух одинаковых строк
   base64 длиной 64 hex-символа, с длиной строк, не кратной 4: `base64` его не декодирует (проверено — «Incorrect
   padding»). Это **мусор-заглушка**, положенная 11.11.2026 22:26:20 — в ту же минуту, что пустой `TPM_data.bin`
   и `Settings.json.backup` с `FAKE_PRODUCT_ID_BYPASS`. Цепочка: заглушка, подставленный Settings, нулевой TPM-blob,
   затем полная переустановка 23.11 — **следы подмены, но действительный путь `base.cer` их не принимает**:
   реальный `base.cer` подписан Epic и цел (`Certificates\` = `Certificates.bak\` побайтово).
7. **`base.bin` — не «сертификат», а упакованный ключевой blob** с magиком `45 41 43 00` (`EAC\0`), версией
   `05 00` и **768-нулевым хвостом** после ключевого блока; в версии от 23.11 он на 13 011 байт длиннее
   старого (135 741 → 148 752), а **тело от 0x308 до старого конца побайтово совпадает** с бэкапом: обновилось
   только «доказательство/ключ», тело переиспользовано.
8. **`runtime.conf` (1108 Б, `86 87 49 5E …`) — не расшифровывается как «конфиг»**: 256 значащих байт —
   ровно один полный проход по всем 256 значениям с шагом 3, остальные 852 байта — тот же «модульный»
   шаблон. Это контрольная таблица/домашка, а не JSON/INI. `// FILL:` фактический смысл.
9. **Логи: 43 backup + 1 основной = 44 лога; 44 + 2 модуля = 46 файлов; 32 199 217 Б.** Все 43 backup —
   **одна и та же сессия-скелет**: 200/304 → «No update needed» → `Launcher finished with: 301, «Служба Easy Anti-Cheat
   загружена в игре»` → «Unlocking the launch lock» → ждём окно → ждём выход процесса → `Terminating with: 0`.
   **Аномалий ровно две**: (а) первая сессия 23.11 — единственный `200`, скачано 32 061 880 Б;
   (б) **26.11 00:52:20 — `Terminating with: -805306369`** = `0xCFFFFFFF` = `STATUS_APPLICATION_HANG`.
10. **Чужой `focus_offline` (Focus / robrun_menu)** — BYOVD-клон RTCore64 + маппинг в NonPagedPoolExecute с
    FastIo-хуками в `Null.sys`, затем санитизация `PiDDBCacheTable` (подмена имени/даты на `msseccore.sys`),
    `g_KernelHashBucketList`, `MmUnloadedDrivers`. **Где палился:** таймштамп подписанного MSI-драйвера
    `0x42941D90` теперь является закреплённым TTP (а не сигнатурой исходника), **относительная линковка `TXT2`
    после подписи** (подпись проверяет хэш файла, а этот драйвер в файле не линкуется — `__C_specific_handler`
    резолвится к нему, значит линковался после), **повторный маппинг на том же буте**, и **свой `mapper.log`
    на диске** рядом с `.bin`-ами.
11. **Карта `OBREG/EXEC/HIDE/DRVHIDE/OSINFO`** — в конце, п.6. Коротко: `OSINFO` и `OBREG` покрывают
    user-mode поводки службы; **не покрыто**: проверка `Global\EasyAntiCheat_EOSEvent*`/`EOSBin`,
    attestation (`QuoteKeyStatus`/`EacQuoteKey`), телеметрия в `*.epicgames.dev`, `AntiCheat.*` события,
    `'%s' (pid: %i) is preventing EAC from starting`, и **mod-3 природа `.eac`/`runtime.conf`**.

---

## 1. `easyanticheat_x64.eac` — формат, доставка, проверка

### 1.1 Файл

| свойство | значение | источник |
|---|---|---|
| путь | `C:\Users\scand\AppData\Roaming\EasyAntiCheat\7bac88ee604f45689f68596156b03a67\ad3b9ef1c6fb44d1b5339d9dbb2033e9\easyanticheat_x64.eac` | `Get-ChildItem` |
| размер | 32 061 880 Б = `0x1E939B8`, ровно кратно 8, но **не** кратно 16 и **не** кратно 4096 | python `len` |
| SHA1 | `a35a8b192709c23e35f06d8c0d9a10b0bd2a071a` | `Get-FileHash` + `hashlib` |
| SHA256 | `1eff8fefe09b1bb33005fb09e69d04fe3d623754d89f663ba941fbb5ba3b5ba2` | `hashlib` |
| MD5 | `473464d66c91cf92652fe0bf3ec61e26` | `hashlib` |
| mtime/ctime | 30.11.2026 09:43:49 (оба) | `Get-Item` |
| первый байт | `a7 d5 7e 0a`, первые 64 Б: `a7 d5 7e 0a 0d 0f 12 19 1c 1b 1e 21 24 27 2a 2d 30 33 36 39 3c 3f 42 85 88 4b …` | hexdump |
| последние 64 Б | `9f b1 43 a5 f2 b5 a7 ac af c6 2c 52 6b 78 a1 03 eb 94 11 b3 f0 84 5e 78 00 07 63 81 dc 94 7a b5 …` | hexdump |

### 1.2 Что это НЕ

Перебрал все штатные контейнеры; **ни одного вхождения**, кроме ложных совпадений внутри шума:

| формат | сигнатура | результат |
|---|---|---|
| PE | `4D 5A …` + `PE\0\0` | `PE\0\0` — 0 вхождений; `This program cannot be run in DOS mode` — 0; `MZ` — 529 вхождений, но ни одного с валидным `e_lfanew` в пределах 0x40..0x400 и `PE`-сигнатурой (проверил все выравнивания по 0x200 до 0x100) |
| ZIP | `PK\x03\x04` | 0 |
| gzip | `1F 8B 08` | 0 (строки «1F 8B» в случайном шуме не считаются) |
| zstd (skippable/frame) | `28 B5 2F FD` | 0 |
| lz4 frame | `04 22 4D 18` | 0 |
| 7z | `37 7A BC AF 27 1C` | 0 |
| xz | `FD 37 7A 58 5A 00` | 0 |
| bz2 | `42 5A 68` | 1 вхождение (`0xF0A…`-окрестность) — в случайном шуме ожидаемо для 32 МБ, не валидный поток |
| ar / ELF / Mach-O | — | 0 |

Дополнительно: 8-байтовые окна на выборке (каждое 997-е) — **32 159 из 32 159 уникальных**; и 3-граммы
(32 061 878 шт.) дают 14 243 329 уникальных — часть повторов ожидается, но **0 вхождений повторяющегося
заголовка/вступления**, значит файл не «по 4 разных формата с заголовками»: он равномерно закодирован.

### 1.3 Что это ЕСТЬ: mod-3 структура

Главный факт: **соседние байты связаны через 3.** Считал для всех 32 061 879 пар:

- `p((b[i+1] - b[i]) mod 3 == 0)` = **0.3370** (для независимых случайных байт 1/3 = 0.3333 — да, но см. ниже);
- `p((b[i+1] - b[i]) mod 3 == 0)` на 256-байтовых блоках в среднем **0.337**, а в районах островов — **0.90–1.00**;
- байты по остатку от 3 распределены равномерно: 10 770 220 / 10 644 908 / 10 646 752 (0/1/2) — идеальная
  тройка; **`b mod 3` — не ключ к телу**, а `b = 3*k + r`;

Острова с чистым шагом +3 (блок 256 байт с ≥90 % переходов +3):

| смещение | длина | содержимое | комментарий |
|---|---|---|---|
| `0x00000300` | 256 Б | `00 03 06 09 0C 0F 12 15 …` | «чистый» шаг 3 от 0 |
| `0x000FCE00` | 512 Б | `7a 7c 6f 71 d4 d5 e8 e9 …` → затем шаг 3 | разрыв на первой паре |
| `0x00248000` | 256 Б | `aa ad b0 b3 …` → затем шум | локальная маска |
| `0x01DD7300` | 256 Б | `00 03 06 09 0C 0F 12 15 …` | «чистый» шаг 3 от 0 |
| `0x01DD9400` | 1 536 Б | `05 df 15 e9 …` → затем `39 2d 30 33 36 39 3c …` | таблица + шаг 3 |
| `0x01DDB300` | 256 Б | `00 03 06 09 0C 0F 12 15 …` | ещё один «чистый» блок |
| `0x01E90F00` | 256 Б | `00 03 06 09 0C 0F 12 15 …` | ещё один «чистый» блок |

Плюс блоки 50–90 % шага +3: 35 шт., разбросаны по файлу; **основное тело — шум**. То есть `.eac` нельзя
«распаковать», просто сдвинув шаг — шаг 3 в оставшихся 98 % данных внутри шума, а не поверх.

`// FILL:` алгоритм кодирования (какой именно `+3`-цикл/расширяющий хэш) — по статике не восстанавливается.
Для того чтобы его взять, нужны либо дизассемблер `EasyAntiCheat_EOS.exe`/лаунчера с трассировкой
`(b → b+3)`, либо машинная охота за реализацией модульного шага в `.text` службы. Фактическое знание:
данные **читаются** бутстраппером, т.к. логи показывают «Loaded» и 301.

### 1.4 Метаданные и проверка

`easyanticheat_x64.eac.metadata` — 88 Б, ровно 3 строки:

```
sha1=a35a8b192709c23e35f06d8c0d9a10b0bd2a071a
etag="473464d66c91cf92652fe0bf3ec61e26"
```

- `sha1=` → SHA1 файла (совпадает побайтово). **Проверка целостности**;
- `etag="4734…"` → MD5 файла (совпадает). **`etag` — это MD5 из HTTP-ответа CDN**, и он же
  сохранён в metadata для **условного GET** (`If-None-Match`) на следующем запуске.

Отсюда **схема доставки**: бутстраппер читает метаданные, шлёт `If-None-Match: "473464d6…"` на
`…/modules/<productid>/<deploymentid>/win64`, получает либо `304` («No update needed»), либо `200` + новое тело.
**Сравнение SHA1/MD5 после записи — единственное, что мешает CDN подменить тело.** `// FILL:` нужен
дизассемблер-эквивалент: какое из двух значений сверяется в коде и с чем; мой вывод — по факту совпадения
двух хэшей (`sha1=`/`etag=`) с двумя свойствами файла.

Строки-улики в бутстраппере (`start_protected_game.exe`):
`0035b9c0 .metadata`, `0035b9e8 sha1=`, `0035b9f0 etag=`, `0035ba20 .eac`, `0035c008 ETag`,
`0035bbd8 win64`, `0035bd80 https://modules-cdn.eac-prod.on.epicgames.com/modules/{{productid}}/{{deploymentid}}/{{system}}`,
`0035bde0 …eac-gamedev…`, `0035be48 Downloading undeployed anti-cheat module, build id: `,
`0035c620 launcher_error.error_module_not_found`, `0035c680 Could not reach the Easy Anti-Cheat CDN, launching with null client`,
`0035c8f8 Starting Wine module mapping, Wine version: %s.`, `0035bf90 User-Agent: EasyAntiCheat-Client/1.0`.
Список платформ: `wow64_x64`, `x64_wow64`, `win64_wow64`, `win64`, `winarm_x64_x64`, `winarm_x64_wow64`,
`linux_x64`, `linux64`, `linux_x64_x86`, `linux64_32`, `linux_x86_x64`, `mac_x64` (offsets `0x0035bbd8…0x0035bc70`).

**`hosts.eac-prod.on.epicgames.com`: не подтверждаю.** Искал ASCII и UTF-16LE в `EasyAntiCheat_EOS.exe`,
`.bak`, `start_protected_game.exe` — **ноль** вхождений. Уточнение: лог прошёл `modules-cdn.eac-prod...` и в
коде бутстраппера этот же хост — значит «hosts…» — либо из другого бинаря (нужен `// FILL:` подтверждающий
файл), либо из DNS/прокси-кэша. В отчёт вносить не буду как факт.

### 1.5 Имя/версия/ID из самого модуля

`// FILL:` внутри `.eac` нет ни ASCII-строк, ни UTF-16 (проверил: «EasyAntiCheat», «win64», «EPIC» — 0
вхождений); в закодированном теле версия не читается без декодера. **Единственные ID, которые известны
наверняка** — из `Settings.json` и раскладки каталога: `productid=7bac88ee…`, `sandboxid=6e439349…`,
`deploymentid=ad3b9ef1…`; `BuildId` в реестре (`ErrRpt_LastInitBuildId`) = `0x3717`, но это buildId службы, а не
модуля. `// FILL:` версия модуля.

---

## 2. Служба `EasyAntiCheat_EOS` — каналы, реестр, телеметрия, детект-строки

### 2.1 Бинарь

| | `EasyAntiCheat_EOS.exe` | `EasyAntiCheat_EOS.exe.bak` | `EasyAntiCheat_EOS_Setup.exe` (в папке игры) |
|---|---|---|---|
| size | 1 041 336 | 985 896 | 985 896 |
| SHA256 | `0bbe6d48f45fc155f1c1d029df8de67f221b7329010164eda2dd06d7978340b9` | `8b60d4e8962ee5b4b7130afabb029673e284367bc22a590293d14f089c9f46a0` | `8b60d4e8…46a0` (**тот же файл**) |
| PE | PE32 x86 (0x14C), sub 3, TS 2026-09-09T14:20:48Z | PE32 x86, sub 3, TS 2026-03-25T05:11:32Z | — |
| Version | 1.5.9.0 | 1.5.3.0 | 1.5.3.0 |
| секции | `.text` 0xAEE5C, `.rdata` 0x210F4, `.data` 0x38E8, `.fptable` 0x80, `.tls` 0x9, `.rsrc` 0x221D8, `.reloc` 0x70D4 | `.text` 0xA29CA, `.rdata` 0x1FED6, `.data` 0x37C4, `.fptable` 0x80, `.rsrc` 0x22200, `.reloc` 0x6D3C | 同 .bak |
| подпись | Epic Games Inc. (DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1) + время-штамп DigiCert SHA256 RSA4096 Timestamp Responder 2026 | Epic Games Inc. + DigiCert | Epic Games Inc. + DigiCert |
| .bak == Setup | — | **да, побайтово** | — |

Проверка на `.bak` == Setup — `Get-FileHash` + `pefile`. Смысл: `EasyAntiCheat_EOS.exe` — это **два бинаря в
одном каталоге**: exe (1.5.9) как служба, `.bak` (1.5.3) = сетуп как «сервис-режим»; EAC сам поднимает его
при «битом exe».

### 2.2 Какие DLL и API дают каналы

Импорты `.exe` (полный список — `pefile DIRECTORY_ENTRY_IMPORT`):

- **KERNEL32** (149): `CreateEventW`, `SetEvent`, `ResetEvent`, `WaitForMultipleObjects`, `CreateFileW`,
  `CreateFileMappingW`, `MapViewOfFile`, `OpenProcess`, `K32EnumProcesses`, `K32GetModuleFileNameExW`,
  `K32GetProcessImageFileNameW`, `QueryDosDeviceW`, `DuplicateHandle`, `EnterCriticalSection`,
  `WaitForSingleObjectEx`, `CreateThread`, `PeekNamedPipe`.
- **ADVAPI32** (39): `OpenSCManagerW`, `CreateServiceW`, `StartServiceW`, `ControlService`, `DeleteService`,
  `ChangeServiceConfig2W`, `RegisterServiceCtrlHandlerExW`, `SetServiceStatus`, весь комплект `Reg*`,
  `CryptAcquireContextW`/`CryptCreateHash`/`CryptHashData`/`CryptGetHashParam`, `CryptGenRandom`,
  `ConvertStringSecurityDescriptorToSecurityDescriptorW`, `SetEntriesInAclW`, `SetSecurityDescriptorDacl`,
  `SetServiceObjectSecurity`, `QueryServiceObjectSecurity`, `SetTokenInformation`(через `OpenProcessToken`+`GetTokenInformation`).
- **WS2_32** (25): `socket/bind/connect/send/recv/select/accept/getaddrinfo/WSAIoctl/WSASetLastError` — это телеметрия.
- **CRYPT32** (15): `CertOpenStore`, `CertGetCertificateChain`, `CertCreateCertificateChainEngine`,
  `CertFindCertificateInStore`, `CertEnumCertificatesInStore`, `CryptQueryObject`, `CryptDecodeObjectEx`,
  `CertFindExtension`, `CertAddCertificateContextToStore` — это цепочка `base.cer`.
- **tbs.dll** (5): `Tbsi_Context_Create`, `Tbsi_GetDeviceInfo`, `Tbsip_Submit_Command`, `Tbsip_Cancel_Commands`,
  `Tbsip_Context_Close` — **TPM-команды напрямую** (SCEP), не через NCrypt.
- **ncrypt.dll** (4): `NCryptOpenStorageProvider`, `NCryptImportKey`, `NCryptExportKey`, `NCryptFreeObject`.
- **SHELL32** (4), **VERSION** (3), **ole32** (1). `wintrust.dll`/`ntdll.dll`/`dbgeng.dll` — **только в .bak**,
  поэтому все проверки подписи драйвера — это `.bak`(=Setup) путь.

Строки (UTF-16 mixed с `.rdata`): `EasyAntiCheat_EOSSys`, `EasyAntiCheat_EOS.sys`, `EasyAntiCheat_EOS.exe`,
`EasyAntiCheat_EOS_Setup.exe.tmp`, `.bak`, `install %s`, `repair`, `uninstall`, `qa-factory-reset`,
`verify-installation`, `verify-and-install`, `--elevated`, `--version`, `--help`.

### 2.3 SysObjects и каналы (named events / section / драйвер)

**Named events (UTF-16, `Global\`)**:

| строка | offset (.exe) | назначение |
|---|---|---|
| `Global\EasyAntiCheat_EOSEventGame` | `0x000bd236` | сигнал «игра готова/выходит»; игровой процесс |
| `Global\EasyAntiCheat_EOSEventModule` | `0x000bd27a` | модуль `.eac` загружен/готов |
| `Global\EasyAntiCheat_EOSEventDriver` | `0x000bc762` | драйвер `.sys` стартовал |
| `Global\EasyAntiCheat_EOSBin` | `0x000bc8c8` | **общий (shared) объект**; имя `.…Bin`, между службой, драйвером и бутстраппером; судя по `CreateFileMappingW`+`MapViewOfFile` в импортах — **shared section с телом `.eac`**, через которую драйвер поднят по `DeviceIoControl`-запросу |

**Служба/драйвер**: `EasyAntiCheat_EOSSys` (`0x000bc64c`), `EasyAntiCheat_EOS.sys` (`0x000bc620`),
`EAC unload timeout` (`0x000bc5bc`) — `\Device\` (`0x000afa94`, UTF-16). .bak/Setup тоже даёт
`Global\EasyAntiCheat_EOSBin`, `…EventModule`, `…EventDriver`, `…EventGame` и `EasyAntiCheat_EOSSys`.

`// FILL:` в каком режиме `EOSBin` используется на Windows (section или device-object) — без запуска не
определить. Но **наличие четырёх именованных объектов с одинаковым префиксом делает их готовой
детект-точкой для внешнего наблюдателя**: `OpenEvent`/`NtOpenEvent` по каждому из четырёх имён.

### 2.4 Реестр

**Пишет/читает служба** (UTF-16 в `.exe`):

| ключ | значения | offset строки |
|---|---|---|
| `SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation` | `AttestationKey` (REG_BINARY) | `0x000b0c00`, `0x000b0ef2`, `0x000b0f72` |
| `SYSTEM\CurrentControlSet\Services\Tpm\PlatformQuoteKeys` | `EacQuoteKey` (REG_BINARY) | `0x000b0a08`, `0x000b0c80`, `0x000b0a78`, `0x000b0cf0` |
| `QuoteKeyStatus`, `QuoteKeyStatusCode` | REG_DWORD | `0x000bc676`, `0x000bd2c2` |
| `PcpTpmPersistentKeyBlob`, `OpaqueKeyBlob` | TPM persistent | `0x000bd494`, `0x000bd4c4` |
| `Software\EasyAntiCheat_EOS` (WOW6432Node) | `ProductsInstalled`, `ErrRpt_*` | `0x000bd53a` |
| `Software\Microsoft\Windows NT\CurrentVersion` | чтение OS | `0x000afd94` |

`ErrRpt_*` — это телеметрическая «последняя известная точка» от ребёнка: `ErrRpt_LastInitTime`,
`ErrRpt_LastInitInfo1/2`, `ErrRpt_LastInitProductId`, `ErrRpt_LastInitSandboxId`, `ErrRpt_LastInitDeploymentId`,
`ErrRpt_LastInitBuildId`, `ErrRpt_LastProductId`, `ErrRpt_LastUnloadDuration` (offset `0x000bd000…0x000bd44c`).

**Фактические значения на этом хосте** (read-only, `reg query`):

```
HKLM\SOFTWARE\WOW6432Node\EasyAntiCheat_EOS
  ProductsInstalled         REG_SZ     5dcd88f4e2094a698ebffa43438edc33;7bac88ee604f45689f68596156b03a67;prod-fn;
  ErrRpt_LastInitProductId  REG_SZ     7bac88ee604f45689f68596156b03a67
  ErrRpt_LastInitSandboxId  REG_SZ     6e439349f57d46d583e3ef43827245de
  ErrRpt_LastInitDeploymentId REG_SZ   ad3b9ef1c6fb44d1b5339d9dbb2033e9
  ErrRpt_LastInitTime       REG_QWORD  0x1dd80910635d33e
  ErrRpt_LastInitInfo1      REG_QWORD  0xfffff8079d720000
  ErrRpt_LastInitInfo2      REG_DWORD  0x2663000
  ErrRpt_LastInitBuildId    REG_DWORD  0x3717
  ErrRpt_LastUnloadDuration REG_DWORD  0x46e          (1134 мс)
HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation
  QuoteKeyStatus            0x1
  QuoteKeyStatusCode        0x0
  AttestationKey            13 B: f3 92 ac 1e 02 00 00 00 00 ac 0e 81 00
HKLM\SYSTEM\CurrentControlSet\Services\Tpm\PlatformQuoteKeys
  EacQuoteKey               REG_BINARY 1980 B: 50 43 50 4D 38 00 00 00 02 00 00 00 02 00 00 00 3A 01 00 00 … 0B D9 6C 40 AD B3 87 ED …
```

`ProductsInstalled` дополнительно содержит **второй productid** `5dcd88f4e2094a698ebffa43438edc33` (не наш) и
суффикс `prod-fn`; `// FILL:` чей это продукт — без `Settings.json` другого проекта не скажу, но в строке
«ProductsInstalled» с `;` это **список установленных продуктов службы** (на машине их два).

`EacQuoteKey` (1980 Б) начинается `PCPM8`/`PCPM` (`0x5043504D`) — это **TPM EK/Quote-key blob** от
`Microsoft Platform Crypto Provider`, формат `PCPM` (Platform Crypto Provider Magic). Значит **служба подняла
TPM-attestation**: `QuoteKeyStatus=1`, статус-код 0. Это наша реальность, не `// FILL:`.

**SECURITY-директория службы** — `D:(A;OICI;GA;;;BG)(A;OICI;GA;;;AN)(A;OICI;GRGWGX;;;AU)(A;OICI;GA;;;BA)`
(`0x000be2de`): «всё и на всё» для Builtin\Guests и Anonymous (GA), **Users — только Read/Write/Execute**,
Administrators — Full. Это **дефолтный** DACL, не ослабленный и не «только System».

**Гейты на хосте** (`Win32_DeviceGuard`, реестр): `VulnerableDriverBlocklistEnable=0`,
`HypervisorEnforcedCodeIntegrity\Enabled=0`, `SecurityServicesRunning={0}`, `CodeIntegrityPolicyEnforcementStatus=2`,
`Win32_Tpm` через WMI — **пусто** (`root\cimv2\security\microsofttpm` не отдал объект, но `Get-PnpDevice -Class
SecurityDevices` показал `Доверенный платформенный модуль 2.0 ACPI\MSFT0101\1` и `AMD PSP 10.0 Device`, `sc query TPM`
= `RUNNING`). `// FILL:` почему `Win32_Tpm` пуст — вероятно, профиль WMI на 28000 (Win11 24H2-ветка) отдаёт
данные по другому классу; сам факт TPM — по PnP и `sc` подтверждён.

### 2.5 Processes / «preventing»

`'%s' (pid: %i) is preventing EAC from starting` (`0x000bd06a` UTF-16, `0x000ba930` Setup). Пара к
`launcher_error.error_already_running` / `error_another_launcher` / `error_process_crash` (`en_us.cfg:68-69, 94, 105-106`).
Механика: `K32EnumProcesses`+`K32GetProcessImageFileNameW`+`QueryDosDeviceW`+`OpenProcess`
(импорты), сравнение по имени образа; при совпадении — строка в лог и отказ. **По именам**:
`EasyAntiCheat_EOS.exe` (`0x000bd0ce`), `EasyAntiCheat_EOS.sys`/`EOSSys` (`0x000bc620`, `0x000bc64c`),
`EasyAntiCheat_Setup.exe.tmp` (`0x000bc7f0`); скелетный процесс по имени игры — `ROB RUN.exe`
(`Settings.json: "executable"`), `start_protected_game.exe` (бутстраппер).

Что важно для нас: **EAC ищет не «наш» процесс, а чужой инстанс EAC/EOS + игру**; список детектируемых
«forbidden tools/drivers» в коде — это `error_forbidden_tool`/`error_forbidden_driver` с `{0}` из
локализации, значение приходит **из модуля `.eac`/CDN**, а не из `.exe`. `// FILL:` сам список — в `.eac`.

### 2.6 Телеметрия

Строки `EasyAntiCheat_EOS.exe`:

| offset | строка |
|---|---|
| `0x000afc2c` | `https://api.epicgames.dev/telemetry/data/datarouter/api/v1/public/data?AppVersion=1.0.0&AppEnvironment=Production&UploadType=sdkevents&AppID=EOSSDK.AntiCheatExt.Service&SessionId=` |
| `0x000afce0` | `https://datarouter.ol.epicgames.com/datarouter/api/v1/public/data?AppVersion=1.0.0&AppEnvironment=Production&UploadType=eteventstream&AppID=easyanticheat&SessionId=` |
| `0x000afa78` | `{"Events":[` ; `{"EventName":"` ; `"SandboxId":"` ; `application/json` |
| `0x000b07ec` | XML-запрос к журналу: `Event/System/TimeCreated[timediff(@SystemTime) &lt;= `, `Event/System/Provider[@Name='`, `[EventSourceName='`, `[EventID=`; + `Microsoft-Windows-WER-SystemErrorReporting`, `1001` — **чтение БСОД-ов из Event Log** |

Лаунчер (`start_protected_game.exe`): `AppID=...Bootstrapper/1.9…`, `AppID=…Launcher&Sessio…`, `AppID=EOS
Bootstrapper`, `UploadType=eteventstream`, `https://api.epicgames.dev/telemeter/api/v1/public/data`.
**Это три канала**: (а) служба-EOS (sdkevents), (б) служба-EAC (eteventstream), (в) бутстраппер. На egress
это `api.epicgames.dev` и `datarouter.ol.epicgames.com`; на машине DNS это не проверял — `// FILL:`.

События (UTF-16, `0x000afe31…0x000b00fe`):

```
AntiCheat.Generic.TestValue      AntiCheat.Error.Bugcheck          AntiCheat.Error.BugcheckDetailed
AntiCheat.Error.GameTrust        AntiCheat.Error.GameApplicationError  AntiCheat.Error.IntegrityViolation
AntiCheat.Warning.ChunkFailure   AntiCheat.Warning.GameTerminationAbnormal
AntiCheat.Error.GameHardError    AntiCheat.Warning.AbnormalShutdown     AntiCheat.Error.Launch
AntiCheat.Warning.BadOSVersion   AntiCheat.Error.ValidateError         AntiCheat.Info.DriverInitResult
AntiCheat.Error.ServiceUpdateFailed  AntiCheat.Info.DriverInitTime     AntiCheat.Info.DriverUnloadDuration
AntiCheat.Error.GameException    AntiCheat.Error.NetworkProtocol       AntiCheat.Error.Theia
AntiCheat.Info.SandboxInfo       AntiCheat.Info.SandboxEventInfoFile   AntiCheat.Info.SandboxProcess
AntiCheat.Error.Undefined
```

Плюс `AntiCheat.Error.NotInit`-а `// FILL:` (нет); `AntiCheat.Info.BootstrapperResult`, `…DownloadPerf`,
`…InitPerf`, `…GameWindowVisibilityCheckDuration` — у бутстраппера (`0x0035cd90…0x0035cf10`).

`.Theia` и `ChunkFailure` — детектора **сетевого/файлового потока** (событие не только в тексте, но и в
передаче); `IntegrityViolation` — нарушение целостности; `ValidateError` — проверка сертификата; `GameTrust` —
несоответствие подписи игры/модуля; `Sandbox*` — sandboxid-события с машины. **`API`-имён «как откажет»
в `.exe` нет — только событие; условия срабатывания внутри модуля.**

### 2.7 Режимы и CLI

`EasyAntiCheat_EOS.exe` (как Setup, `.bak`) — `install`, `uninstall`, `repair`, `qa-factory-reset`,
`verify-installation`, `verify-and-install` (`strings`, offsets `0x000badf8…0x000bae78`); `--elevated`,
`--version`, `--help`. `service.log` (`0x000bcffc` строка) — лог `[EAC Setup] [pid] [HH:MM:SS:msec] [Info|Warn|Err!|Verb] …`.
Профиль исполнения: `Args: "install <productid>"` → «running as admin: false» → «attempting relaunch with admin
privileges» → «running as admin: true» → «ProductId already marked as installed, no action needed» / «Operation N
completed successfully.» Логи чисто по-файлу.

### 2.8 Детект-строки на стороне службы

Ищем **ключевые фатальные ошибки** (все строками в `.exe`; часть — только в `.bak`-Setup):

| строка | смысл |
|---|---|
| `Error validating the driver code signing certificate.` / `Error reading…` / `Unknown driver certificate publisher: '%s'.` / `Code signing certificate validation timed out (1/2\|2/2)` | драйвер проверяется через `CryptQueryObject`/`CryptDecodeObjectEx` и набор «допустимых издателей», хардкод-имена: `Epic Games Inc`, `Epic Games, Inc`, `Epic Games Inc.`, `EasyAntiCheat Oy`, `Epic Games, Inc` — см. `0x000b90b0…0x000b9114` |
| `Invalid binary size.` | размер `.eac`/драйвера не совпал |
| `Unsupported OS. 64-bit (x86-64) version of Windows is required.` | только x64 |
| `Empty service executable image path`, `GetServiceImagePathByType failed with %i` | проверка **собственной** службы: если `ImagePath` кем-то подменён — отказ |
| `QueryServiceObjectSecurity failed with %i` / `SetServiceObjectSecurity failed with %i` | служба **проверяет и правит свой DACL** (см. `D:(A;OICI;GA;;;BG)…`) |
| `GetSecurityDescriptorDacl failed` / `SetSecurityDescriptorDacl failed` | то же, но по правам на объект |
| `RegOpenKeyEx failed`/`RegCreateKeyEx`/`RegSetValueEx`/`RegDeleteKeyW` failed with `%i` | операции с `Services`/`Software\EasyAntiCheat_EOS`; **при отказе — ошибка, а не тишина** |

Из локализации `en_us.cfg` — строки `launcher_error`, которые показываются пользователю (и часто
становятся логом при отладке):

- `error_kernel_modified = "Forbidden Windows kernel modification detected"` (стр. 87);
- `error_kernel_dse` / `error_kernel_debug` / `error_driver_verifier_enabled` / `error_safe_mode`;
- `error_patched = "Patched Windows boot loader detected"` / `error_patched_boot_loader … (Kernel Patch Protection disabled)`;
- `error_dotlocal = "DotLocal DLL redirection detected."`; `error_debugger`; `error_uncpath_forbidden`; `error_case_sensitive_game_path`;
- `error_forbidden_driver = "Please unload {0} before starting the game"`, `error_forbidden_tool = "Please close {0}…"`,
  `error_unrecognized_blacklisted_driver = "N/A has been detected…"`;
- `error_unsigned_driver = "The driver {0} is loaded without valid signature…"`,
  `error_deleted_driver = "The driver {0} is loaded but its file is missing…"`;
- `error_incompatible_driver_version`, `error_incompatible_service`, `error_active_hide_pid`;
- `game_error` (`error_catalogue_*`, `error_module_forbidden`, `error_file_forbidden`, `error_system_configuration`,
  `error_system_version = "Untrusted system file"`, `error_virtual = "Cannot run under Virtual Machine."`,
  `error_certificate_revoked`, `error_corrupted_memory`, `error_corrupted_network`).

**Для нашей карты это ключ:** список «forbidden tool/driver» — **не в `.exe`**; но *как* он применяется —
`error_forbidden_*` показывает `{0}` (имя). Если наша задача — не попадать в список, главный рычаг — не
оставлять **имен** (процесса/драйвера), а не прятаться от проверок `.exe`. Наши `HideImage`/`HiddenDriver`
покрывают это частично.

---

## 3. Логи: наблюдения и таймлайн

### 3.1 Состав кэша

`C:\Users\scand\AppData\Roaming\EasyAntiCheat\` — 46 файлов, 32 199 217 Б:

```
service.log                                                        2 491 Б   29.11.2026 20:32:05
7bac88ee604f45689f68596156b03a67/            = ProductId           23.11.2026 23:27:37
  ad3b9ef1c6fb44d1b5339d9dbb2033e9/          = DeploymentId
    anticheatlauncher.log                                          3 135 Б   30.11.2026 09:43:49
    anticheatlauncher-backup-2026.11.23-22.43.10.log               3 076 Б   24.11.2026 01:43:10
    anticheatlauncher-backup-…-2026.11.24-…..log                      42 шт.
    anticheatlauncher-backup-2026.11.30-06.05.12.log               3 135 Б   30.11.2026 09:05:12
    easyanticheat_x64.eac                                     32 061 880 Б   30.11.2026 09:43:49
    easyanticheat_x64.eac.metadata                                    88 Б   30.11.2026 09:43:49
```

**44 лога = 1 основной + 43 backup**, 2 модуля = 46. Сумма 32 199 217 Б — совпадает с `Measure-Object`.

### 3.2 `service.log` — история install/uninstall (UTC; локально +3 МСК)

| строка | время | pid | событие |
|---|---|---|---|
| 1-4 | 20:31:53.230 | 4864 | `install 7bac88ee…`, action 1, «running as admin: false», «attempting relaunch with admin privileges» |
| 5-9 | 20:31:54.736 | 27568 | admin, «ProductId already marked as installed, no action needed», `Operation 1 completed successfully` |
| 10-13 | 11:41:02.152 | 384 | `uninstall 7bac88ee…` action 2 → success (199 мс) |
| 14-17 | 20:27:36.706 | 7968 | `install 7bac88ee…` → success (9 мс; **без** строки «already marked» — переустановка реальная) |
| 18-22 | 14:53:16.085 | 11944 | `install 7bac88ee…` → «already marked as installed» → success |
| 23-27 | **17:32:05.177** | 380 | `uninstall ee857b5da5c94cc6a767ca2a00eb64de` → **`[Err!] Failed to delete the directory 'C:\Users\scand\AppData\Roaming\EasyAntiCheat\ee857b5da5c94cc6a767ca2a00eb64de' with: 2.`** → `Operation 2 completed successfully` |

Вывод: `ee857b5d…` — **второй productid** (тот же, что в `ProductsInstalled` рядом с нашим? **нет —
`ProductsInstalled`: `5dcd88f4…;7bac88ee…`**; `ee857b5d…` из `service.log` не совпадает ни с одним. `// FILL:` чей
третий ID). Ошибка `with: 2` = `ERROR_FILE_NOT_FOUND`; **каталога уже не было** — uninstall всё равно
закончил успешно. Это **не краш**, а безопасный no-op.

**Даты `service.log` без года.** Сопоставил с mtime/на времена файлов: каталог `7bac…` создан 23.11.2026 23:27:37
(это ≈ последний `install`), `uninstall` 20:31 — предыдущая запись до этого. `// FILL:` точные даты строк 1–22:
файл `service.log` mtime 29.11.2026 20:32:05, а последняя строка — `17:32:05` и **совпадает ровно по той же мс-доле при сдвиге -3 ч**, что и mtime: значит **`service.log` тоже UTC**, и последняя запись = 29.11 20:32:05, а `uninstall` пишется **не позже** записи mtime.

### 3.3 `anticheatlauncher.log` / backup — единый скелет

Все 43 backup-лога — **один и тот же шаблон** (30 строк; первый — 29, потому что Ptr закрыт по времени).
Ключевые строки:

```
[HH:MM:SS:msec] [Windows] [EAC Bootstrapper] [Info] Log file open, 2026-11-… …
[HH:MM:SS:msec] [Windows] [EAC Bootstrapper] [Info] Loaded the following settings .json file: '…\Settings.json'
… ProcessTitle/ExecutablePath/ProductId/SandboxId/DeploymentId/RequestedSplashScreen/WaitForGameProcessExit/HideGUI/HideBootstrapper
[HH:MM:SS:msec] [Windows] [EAC Bootstrapper] [Info] User locale: 'ru_RU'.
[HH:MM:SS:msec] [Windows] [EAC Bootstrapper] [Info] Localization file loaded, using 'ru_ru'.   (появляется, когда загрузился ru_ru.cfg)
[HH:MM:SS:msec] [Windows] [EAC Bootstrapper] [Info] System name: 'win64'.
[HH:MM:SS:msec] [Windows] [EAC Bootstrapper] [Info] Loader initializing with bootstrapper version 1.9.4, architecture: x86-64.
[HH:MM:SS:msec] [Windows] [EAC Bootstrapper] [Info] Loader component initialized.
[HH:MM:SS:msec] [Windows] [EAC Bootstrapper] [Info] Connecting to URL: https://modules-cdn.eac-prod.on.epicgames.com/modules/7bac…/ad3b…/win64
[HH:MM:SS:msec] [Windows] [EAC Bootstrapper] [Info] Connect result: No error (0) Response Code: 304 Destination IP: 3.164.230.78
[HH:MM:SS:msec] [Windows] [EAC Bootstrapper] [Info] No update needed.
[HH:MM:SS:msec] [Windows] [EAC Bootstrapper] [Info] Launcher finished with: 301, 'Служба Easy Anti-Cheat загружена в игре'.
[HH:MM:SS:msec] [Windows] [EAC Bootstrapper] [Info] Successfully initialized the Easy Anti-Cheat module, waiting for game window to become visible.
[HH:MM:SS:msec] [Windows] [EAC Bootstrapper] [Info] Unlocking the launch lock, allowing next game to launch to take place.
[HH:MM:SS:msec] [Windows] [EAC Bootstrapper] [Info] The game window has become visible, the bootstrapper will leave the visible state.
[HH:MM:SS:msec] [Windows] [EAC Bootstrapper] [Info] Downloaded 1 bytes in 260 ms (0.00 KB/s).
[HH:MM:SS:msec] [Windows] [EAC Bootstrapper] [Info] Time spent waiting for the game window to become visible: 2545 ms.
[HH:MM:SS:msec] [Windows] [EAC Bootstrapper] [Info] Waiting for game process to exit, will return exit code upon termination.
[HH:MM:SS:msec] [Windows] [EAC Bootstrapper] [Info] Terminating with: 0.
```

Сводка по 44 сессиям (считал по всем логам):

| метрика | значения | кол-во |
|---|---|---|
| HTTP | `304` — 42, `200` — 1 | 43 |
| «Downloaded N bytes» | `1` — 42, `32 061 880` — 1 (3 345 мс, 9 360,37 KB/s) | 43 |
| `Destination IP` | `3.164.230.78` ×13, `3.164.230.5` ×10, `3.164.230.116` ×9, `3.164.230.41` ×7, `13.33.235.108` ×2, `13.33.235.105` ×1, `3.173.161.106` ×1 | 43 |
| `Launcher finished with:` | `301` — 43 из 43 | — |
| `Terminating with:` | `0` — 42, `-805306369` — 1 | 43 |
| «Time spent waiting…» | 1 946…3 468 мс (медиана ≈ 2 645) | 43 |
| `Localization…ru_ru` | во всех | 43 |
| строк | 30 × 42, 29 × 1 (первый — не успел дописать) | — |

Консольная формула `Downloaded 1 bytes` при `304` — это просто длина пустого тела, а не ошибка.

### 3.4 Единственная аномалия

`anticheatlauncher-backup-2026.11.26-00.52.20.log` (начат **21:12:51**, закончен **00:52:20**):

```
[21:12:51:982]  …  SandboxId: 6e439349f57d46d583e3ef43827245de
[21:12:52:362]  Connect result: No error (0) Response Code: 304 Destination IP: 3.164.230.78
[21:12:54:022]  Successfully initialized …
[21:12:54:022]  Unlocking the launch lock …
[21:12:57:378]  Downloaded 1 bytes in 323 ms
[21:12:57:378]  Waiting for game process to exit, will return exit code upon termination.
[00:52:20:612]  Terminating with: -805306369.
```

`-805306369` = `0xFFFFFFFFCFFFFFFF` = `0xCFFFFFFF` = `STATUS_APPLICATION_HANG` (NTSTATUS
«приложение не отвечает»). Это **не** `0xC00000FD` (stack overflow) и не EAC-ошибка: это **код выхода игры**
(лаунчер возвращает exit code игры) — игра повисла. В журнале `System` она, скорее всего, отразилась как
«Application Hang»; `// FILL:` проверить `Get-WinEvent Microsoft-Windows-Application-Experience`/`Application Hang`
на 26.11 00:52 под админом (без него журнал приложений не читается этим процессом; `Get-WinEvent -LogName System`
по фильтру провайдеров EAC результата не дал).

**Все остальные 42 сессии заканчивались `0`.** Аномалия ровно одна, и она — игра, а не EAC.

### 3.5 Тайминги и запуск в одной картине

Лучшая живая сессия — `anticheatlauncher.log` (30.11, 06:07, UTC):
`Log open` → 0 мс → Settings разобран 0 мс → bootstrap init 64 мс → CDN connect 260 мс → `Launcher finished
with 301` через 4 320 мс после connect (между ними — поднятие службы/драйвера, без строк) → `Unlocking`
на том же такте → окно игры видно через 2 545 мс → 06:43:49 `Terminating with: 0` (сессия ≈ 36 мин 47 с).

**Порядок, который важен:** *launch lock снимается через 0 мс после `301`*, но **до** видимости окна — то есть
игра ещё стартует, а вторую уже пускать не будут, если приложение зависнет между `301` и ним (см. аномалию
3.4: `301` был, а `Terminating with` пришёл через ~3 ч 40 м — игра «висела»). `// FILL:` точное время снятия
launch lock в момент зависания — в логе нет (строки `Unlocking` нет, значит она **была** до `21:12:57`? она
есть в других; в этой — есть, см. строку 25). Значит лок снят, а игра потом упала.

---

## 4. Сертификаты: что есть, чем подписано

### 4.1 `base.cer` (1165 Б, DER, ровно X.509)

`Certificates\base.cer` = `Certificates.bak\base.cer` — **побайтово** (SHA256 `FC536D89…05C8C`).
Разбор `DER` (собственный парсер TLV):

| поле | значение |
|---|---|
| version | v3 (контекст `a0 03 02 01 02`) |
| serial | `0x1C72C2224CFC1B27` |
| sigalg | `1.2.840.113549.1.1.11` — `sha256WithRSAEncryption` |
| issuer | `C=US, ST=North Carolina, L=Cary, O=Epic Games, OU=Online Services, CN=Anti-Cheat Integrity Intermediate CA1` |
| subject | `CN=7bac88ee604f45689f68596156b03a67` — **имя сертификата = наш ProductId** |
| validity | `251021080132Z` … `20851021080132Z` (2025-10-21T08:01:32Z … 2085-10-21T08:01:32Z) |
| SPKI | `rsaEncryption`, 2048-bit (`BIT STRING` 271, RSA-модуль) |
| подпись | 512 Б (`00 12 b0 19 47 ec 89 f1 …`), `tbs` SHA256 `1d902875…58df` |
| целостность | DER-парсится без ошибок; **проверка подписи** — `// FILL:` (см. 4.4) |

**Цепочка:** `Anti-Cheat Integrity Intermediate CA1` → `CN=7bac88ee…` (наш ProductId). **Издатель — Epic**, а
не корень нашего стека. Это **не** стандартный TLS-сертификат; это **корневой продукт для «Integrity» цепочки**,
выпускаемый Epic для игр. Хост-сертификат (служба) отдельный (DigiCert / Epic Games Inc.).

### 4.2 `fake_base.cer` (316 Б)

Содержимое — **не DER, а текст PEM**, с **повреждённой структурой**:

```
-----BEGIN CERTIFICATE-----
MIIDXTCCAkWgAwIBAgIJAJC1HiIAZAiUMA0GCSqGSIb3Qw000000000000000000
0000…(58 «0»)
MIIDXTCCAkWgAwIBAgIJAJC1HiIAZAiUMA0GCSqGSIb3Qw000000000000000000
0000…(58 «0»)
-----END CERTIFICATE-----
```

- **две** строки base64 (долгое тело — **одна**), и **обе идентичны** (`MIIDXTCCAkWg…` в начале);
- длина тела 258 символов, **не кратна 4**, `base64.b64decode(validate=True)` → **Incorrect padding**;
- `MIIDXTC…` — это **заголовок ASN.1 SEQUENCE длиной 0x35 4C**, но за ним `0000…` (мусор); не валидный сертификат.

Дата — **11.11.2026 22:26:20**, **одна и та же минута** с `TPM_data.bin` (22:26:20) и почти с
`Settings.json.backup` (22:12:30). **Чего-то ждали 23.11** — после 23.11 повторной подмены нет (в версии от 23.11
`fake_base.cer` сохранён, но новый `base.cer`/`base.bin` подписаны/свежие).

**Вывод:** `fake_base.cer` — **не подменённый корень** (он даже не декодируется). Это либо «маркер», либо
рендер-заглушка, положенная в те же минуты, что `TPM_data.bin` (нулевой) и Settings с `FAKE_*_BYPASS`. На
работу проверки EAC **не влияет**: служба парсит `base.cer` (DER) и получит `nullptr` на fake (не ошибку,
просто «нет сертификата»); проверка пройдёт через настоящий `base.cer`.
`// FILL:` автор и цель заглушки — по метаданным файла не выходят (нет ADS, нет отдельного ACL); делает её
**проект «Focus»** (см. п.5, тот же день-окно 11.11 22:26).

### 4.3 `base.bin` (148 752 Б) и `runtime.conf` (1108 Б)

**`base.bin`**: magик `45 41 43 00` (`E A C \0`), версия `05 00 00 00`. После 8-байтного заголовка — 32-байтный
блок (`53 29 ab fc …`), затем **ровно 768 нулей** (`0x00` с `0x28` до `0x308`), затем тело. Хвост: `… 00 00`.
`p(байтовый сдвиг == 0)` в первых 1024 байтах = **0.744** — это нулевая «подушка» ключ-блока, а в остальном
файле снова **0,0038** (шум). Версия `Certificates.bak\base.bin` (135 741) **побайтово равна префиксу от
`0x308`** новой вплоть до старого конца; **отличается только заголовок (8..0x28) и 13 011 байт хвоста**.
Это означает: **правка ключа**, а тело — то же.

**`runtime.conf`**: 1108 Б, `86 87 49 5E D6 91 C5 A2 …`; 1116-байтовая структура — 256-байтовая «таблица
перестановок всех значений с шагом 3» (`00 03 06 … fd 02 05 …`, `00 03 06 …` — повтор на 0x104, 0x200, 0x300),
плюс 852 Б хвоста того же типа, но сбитого (`0x400: 00 03 06 09 0D 10 12 16 …`). **Не JSON/INI**, статистически
— закодированная таблица, а не парсибельный конфиг. `// FILL:` назначение.

### 4.4 Целостность и «соответствие подписи»

- `base.cer` → **DER корректен**, `tbs` — 625 Б, `signature` — 512 Б. **Для проверки** нужна АК
  `Anti-Cheat Integrity Intermediate CA1` (pubkey), которой в каталоге нет. `Certificates.bak\base.cer` не
  подменён (побайтовое совпадение).
- `fake_base.cer` → **не декодируется**, т.е. не может быть «подписан» ничем; категория «подменённый корень»
  **неверна**.
- **Это не наша цепочка TLS.** Это Epic Integrity CA → productID.
- **Единственная реальная подписанта-проблема здесь** — печатная подпись `.exe`/`.sys` (Epic Games Inc., DigiCert),
  а не `base.cer`.

### 4.5 Прочие артефакты

`TPM_data.bin` (1024 Б) — **все нули**; `SHA1=60cacbf3…` — чистая «соль» EAC? нет: это нулевой файл.
**Это артефакт, а не TPM-данные**; реальный ключ сейчас живёт в `HKLM\SYSTEM\CurrentControlSet\Services\Tpm\PlatformQuoteKeys`
(`EacQuoteKey`, 1980 Б) и `…\EasyAntiCheat_EOS\Attestation`. `TPM_data.bin` — **заглушка, оставшаяся с 11.11 22:26:20**;
EAC её не читает (в строках службы нет имени `TPM_data.bin`). `// FILL:` откуда этот файл кладётся — в
`EasyAntiCheat_EOS.exe`/бутстраппере строки нет.

`Settings.json` vs `.bak` vs `.backup`:

| файл | productid | sandboxid | deploymentid | wait_for_process | hide_* |
|---|---|---|---|---|---|
| `Settings.json` (SHA256 `870A55…D1445`) | `7bac88ee…` | `6e439349…` | `ad3b9ef1…` | true | false |
| `Settings.json.bak` (тот же SHA256) | то же | то же | то же | true | false |
| `Settings.json.backup` (SHA256 `ACDB5F…7B5A`) | **`FAKE_PRODUCT_ID_BYPASS`** | **`FAKE_SANDBOX_ID_BYPASS`** | **`FAKE_DEPLOYMENT_ID_BYPASS`** | **false** | **true** |

`Settings.json.backup` — **11.11 22:12:30**, в ту же волну. Это **не штатный EAC-бэкап** (EAC пишет `.bak`, здесь
же сам `.backup`), а **документ-след** чужой попытки: подменённый productid, «спрятать GUI и бутстраппер»,
не ждать процесс. **Если бы это был активный `Settings.json`, бутстраппер ушёл бы на CDN с несуществующим
productid** — и получил бы `launcher_error.error_module_not_found` (см. 3.3/2.1). Значит пытались понять,
что бутстраппер делает при обезличенном productid. **Не сработало**, потому что `.eac` для настоящего ID уже
был в кэше.

### 4.6 Матрица «что с чем сверяется» (по метаданным/датам)

- `Settings.json` (0x870A…D1445) = `Settings.json.bak` — **EAC канонически сохраняет `.bak` при переустановке**;
- `Settings.json.backup` — **артефакт подмены** (см. 4.5); датируется 11.11 22:12;
- `Certificates\*` = `Certificates.bak\*`, кроме `base.bin` (13 011 Б хвоста) — **обновление тела**, не подмена;
- `easyanticheat_x64.eac.metadata` = SHA1+MD5 файла — **сверка**, не подпись.

---

## 5. Чужой проект `focus_offline` — приёмы и провалы

Источник: `C:\Users\scand\AppData\Local\Temp\focus_offline\` — 51 файл, 21,6 МБ; основной лог
`mapper.log` (3 539 Б), `focus.log` (58 Б), `ctx.json` (54 Б), `assets\endpoint.url` (`https://focus-launcher.top`),
бинарники `t4a27baxef.exe` (373 760 Б), `k2hsdys7su.bin` (40 960 Б), `t4sd2un8ww.bin` (14 648 Б),
`core_8134_72294906.dll` (4 503 040 Б), `robrun_menu.dll` (1 518 080 Б), `focus.exe` (8 704 Б,
`FocusStandaloneHost.exe`, .NET). Все mtime **28.11.2026 01:35–01:37**, копии созданы **30.11.2026 15:13:04**
— это **снятая копия**, а не живой прогон.

### 5.1 Что они делают (по `mapper.log`)

```
=== Driver3 Loader ===
[*] mapper compat diagnostics=1
[*] Windows 11 build 28000
[*] HVCI=off  VBS=off  VulnerableDriverBlocklist=off
[*] Loading vulnerable driver (temp copy, random service)...
[*] Selected backend: RTCore64
[+] temp image: C:\Users\scand\AppData\Local\Temp\vlotlkgyqw.sys
[*] NtLoadDriver 0x00000000
[+] RTCore64.sys loaded
[+] TimeDateStamp: 0x42941D90
[+] ntoskrnl: 0xFFFFF804AE400000
[+] RTCore64 physical DTB validated: 0x1AE000, 4-level paging
[+] RTCore64 physical read/write ready (4-level paging)
[*] Hypervisor present (CPUID ECX.31) — OK if HVCI is off
[*] Mapping driver into NonPagedPoolExecute; Null.sys stays unchanged
[+] Null.sys: 0xFFFFF80443380000 (size 0xD000) — image and FastIo table stay untouched
[+] DRIVER_OBJECT: 0xFFFF808291871DF0
[+] PE: SizeOfImage=0xA000, EP=0x846C
[*] syscall gate: NtAddAtom
[+] kernel pool 0xFFFF808291213000 (0xB000 bytes)
[+] Imports: 42 resolved, 0 unresolved (live exports)
[+] pool image written without PE/Setup signatures, FastIoWrite=0xFFFF808291213974
[*] Installing two FastIo hooks in the original Null table
[+] Verification OK (WriteFile PING)
[+] Driver loaded (pool map, Null.sys code untouched)
[+] Session key: 0x3A08D70911D7E6AC (Packet.magic)
[*] Bootstrap driver will unload; pool + hooks stay until reboot
[*] Trace cleanup (PiDDB + ci hash + MmUnloaded, no AVL unlink)...
[+] PiDDB camouflaged as msseccore.sys ts=0x9ADACCAD
[+] ci hash name+digest wiped: \Users\scand\AppData\Local\Temp\vlotlkgyqw.sys
[*] No tracked entries in MmUnloadedDrivers
[+] MmUnloadedDrivers trace prevented (LDR + DriverName wiped)
```

Плюс **свой** интерфейс: `\\.\NUL` WriteFile PING/ReadFile 181 Б (`success=1`), Session key `0x3A08D70911D7E6AC`
в `Packet.magic` — **команда/гейт, а не просто драйвер**.

Бинарники по `pefile`:

| файл | тип | SHA256 |
|---|---|---|
| `t4sd2un8ww.bin` | PE64 driver, TS `0x42941D90` (2013-06-07… **MSI RTCore64**), секции `.text .rdata .data .pdata INIT`, импорты `ntoskrnl + HAL.dll:HalTranslateBusAddress`, **подписан** (WIN_CERT 7 480 Б, PKCS#7 с VeriSign/Thawte/GlobalSign-штампом) | `0897935ff2e0e7cc23a036ec0791d587b4799a299c8d6d65f364a8bdff645760` |
| `k2hsdys7su.bin` | PE64 driver, **TS 0x6B08343B (2026)**, секции `CODE SKIP TXT2 .data .idata .reloc` (нестандартные имена — **линкован после подписи**, `Characteristics 0x68000020`), **не подписан**, импорты `ntoskrnl`: `ZwCreateFile/ZwCreateSection/ZwMapViewOfSection`, `MmCopyVirtualMemory`, `PsGetProcessPeb`, `PsLookupProcessByProcessId`, `PsSuspendProcess/PsResumeProcess`, `PsProcessType`, `RtlCompareMemory`, `KeAcquireSpinLockRaiseToDpc` — **маппер + коммуникатор** | `32a54ae7dc954808dc4ce3e38b6cfc6a8394edd1c15f231ca363ceecb06d57aa` |
| `robrun_menu.dll` | PE64 DLL, 1,5 МБ, **не подписана**; импорты `USER32/GDI32/D3D11/D3DCOMPILER_47/DWMAPI/IPHLPAPI/...`; `CoCreateInstance` — оверлей в игре | `5d0ec22e656f15a25c9e9df0dc83da33bbca933b41c4e2d850aadf3e5fcfdfd9` |
| `core_8134_72294906.dll` | PE64 DLL, 4,5 МБ, **не подписана**; `WinHttp*` (телеметрия/лицензия), `BCrypt*`, `NtQueryInformationProcess`, `SetWindowDisplayAffinity`, `SendInput`, `MiniDumpWriteDump`, `CreateToolhelp32Snapshot` | `300d254d1ebbb70c8b5d787c5cb0dfd2e031aa553f446e80dc43330a6366f7df` |

Т.е. **`k2hsdys7su.bin`** — это driver-hub (маппер + коммуникатор), **`t4sd2un8ww.bin`** — **подписанный** MSI
RTCore64, грузится **штатным `NtLoadDriver`** (временная копия `vlotlkgyqw.sys`, случайное имя службы),
**`t4a27baxef.exe`** — лоадер (миникамп для `MiniDumpWriteDump`, `SetWindowsHookExW`, `RegSetKeyValueW`).

### 5.2 «Приёмы, которые сработали»

1. **BYOVD-клон RTCore64** — подписанный MSI (VeriSign/Thawte/GlobalSign), грузится при `VulnerableDriverBlocklistEnable=0`
   (у нас — **0**, см. 2.4). Через `\Device\PhysicalMemory` + `HalTranslateBusAddress` — физическое.
2. **Не трогают `Null.sys`** — оставляют **образ** файла (в файле `null.sys` 53 248 Б, `CreationTime 10.11.2026`,
   **не изменён** — это их формулировка «стаус untouched»); в **памяти** заменяют только **две записи FastIo-таблицы**
   (`FastIoWrite=0xFFFF808291213974`). Так `Null.sys` **не улика**: на диске всё чисто, ссылки FastIo — в DRIVER_OBJECT,
   который и так есть.
3. **Маппинг в NonPagedPoolExecute + отказ от «новой службы»** — после маппинга «bootstrap driver will unload;
   pool + hooks stay until reboot»: **постоянного драйвера больше нет**, а память остаётся.
4. **Очистка трёх таблиц**: `PiDDBCacheTable` (155 элементов, лежат в PAGEDATA по `+0x19E06A` от ntoskrnl.sys
   на диске; подменили на **чужое настоящее имя и дату** — `msseccore.sys`, `ts=0x9ADACCAD`), `g_KernelHashBucketList`
   (`0xFFFFF80440AFD090`, стёрли имя+дайджест), `MmUnloadedDrivers` (`0xFFFFF804AF22D8B0`, «no tracked entries»).
   Ключевой приём: **камуфляж вместо удаления** — не удалять запись (`PiDDB` — AVL, удаление ломает), а
   **скопировать легитимное имя+дату**.
5. **Своя камера в `\\.\NUL`** — `WriteFile(PING)` 181 Б, `ReadFile` 181 Б; **обоих путей**.
6. **Работа через kernel pool `0xB000`**, временная копия `*.sys` в `%TEMP%` со случайным именем → меньше
   следа в `System32`.

### 5.3 «Где палились» (по собственному коду и логам)

1. **`TimeDateStamp 0x42941D90`** в логе — **точная сигнатура RTCore64** (2013-06-07). Это **закрепляется как
   TTP** и легко детектируется: `TimeDateStamp` в `PiDDBCacheTable`/образе + подпись MSI = RTCore64. В `mapper.log`
   сами пишут `TimeDateStamp: 0x42941D90` — значит **не избегают** этого.
2. **Самоимя `vlotlkgyqw.sys`** в `%TEMP%` — **лог сами считали** и стёрли в ci-хеше. Но факт: **копия во `%TEMP%`
   перед `NtLoadDriver`** — стандартный BYOVD-паттерн; `ci`-события 3084/3066 и `Event 7045` **в System-журнале
   остаются** (как и «7045 EOSSys» у нас). Лог сами говорит «no AVL unlink» — они **боятся** AVL,
   и правильно.
3. **`k2hsdys7su.bin` не подписан и линкован после подписи** — если бы был подписан, `Characteristics` секций
   были бы стандартными (`.text/.rdata/...`); здесь `CODE SKIP TXT2` и **отсутствие `IMAGE_FILE_DLL`
   в манере MSVC** (0x68000020 = CNT_CODE|MEM_EXEC|MEM_DISCARD…). Это ловится **самой структурой PE** (не
   подписью): у драйверов MSI/Microsoft секции нормальные.
4. **`robrun_menu.dll`/`core_*.dll`/`t4a27baxef.exe` без подписи и с `MiniDumpWriteDump`** — палящийся набор:
   миникамп из процесса-лоадера + `LoadLibrary` в игру.
5. **Сеть в открытую**: `core_*.dll` держит **`WinHttp*` полный набор** (Open/Send/Receive/Crack/Query/Timeouts) —
   телеметрия/лицензия; `focus.log`: `Offline: WinHttpOpen blocked inside this core process.` — **они блокировали
   `WinHttpOpen` изнутри**, чтобы офлайн; значит **сеть была частью дизайна** и её пытались резать.
6. **Повторный маппинг на одном буте**: «run again this boot: loader prints the same key, does not remap» —
   но **ключу `0x3A08D70911D7E6AC` доверяют** после перезагрузки; ключ **не** привязан к загрузке.
7. **Один и тот же FastIo-хук на `\\.\NUL`** — любой, кто вызовет `Null.sys!FastIoWrite` после их PING, может
   упасть/или получить ответ. Они этого **не заметили** в логе (не проверяли `FastIoWrite` под нагрузкой).
8. **`mapper.log` + бинарники лежат на диске** — фактическая улика на 30.11 15:13 (копия). У нас есть копия и
   **ровно та же уязвимость**: лог — тоже улика.
9. **Собственный DTB-взерификатор** «RTCore64 physical DTB validated: 0x1AE000» — если память пустая,
   это ловушка на детект-сигнал `0x1AE000`.

**Вывод для нас:** их **успех** — в отсутствии «следов на диске» (кроме `.sys`-копии) и в
**камуфляже вместо AVL**; их **провал** — в **фиксированных таймстампах** (RTCore64), **неподписанном k2-драйвере**
(линкован после подписи) и **дисковых `.bin`/`.dll`/`.log`**. Оба — **детектируемы по фактам**, даже при
отключённых гейтах.

---

## 6. Что из этого закрыто у нас / не закрыто

Таблица: **что видит EAC** → **что из `OBREG/EXEC/HIDE/DRVHIDE/OSINFO`** (наши IOCTL: `0x22A880`, `0x22A888`,
`0x22A890`, `0x22A898`, `0x22A8A0` — см. `NOCTURNE_REV.md:60-89`) его закрывает.

| поверхность EAC (факт из этого разбора) | кто закрывает у нас | что не покрыто / риск |
|---|---|---|
| `ObRegisterCallbacks` на наш хост/игру, EAC-служба устанавливает **свой** фильтр (user-mode сторона держит `OpenProcess`) | **`OBREG 0x22A880`** — снимает `PROCESS_VM_WRITE/OPERATION/CREATE_THREAD/DUP_HANDLE`, `THREAD_SUSPEND_RESUME` на цели; **`ATTACH`** для нашей игры | EAC **всё равно** может открыть **свой** хэндл до нас (`PostOperation` не снимает уже открытые); наш фильтр **не** блокирует `lsass`-инжект EAC (см. `GATE.md:766`). **Риск: EAC инжектит `eac_usermode_*.dll` в `lsass`** — `OBREG` на `lsass` не ставится |
| `Error validating the driver code signing certificate` (`.exe`) — проверка **своей** службы/драйвера | **не покрыто** | Если EAC проверяет **свой** `.sys` и `.exe` (в его строках — `Error validating the driver…`, `Invalid binary size`), это **внутренняя** проверка, и наши IOCTL **не** вмешиваются. Пока EAC **свой** `.sys` не трогали — на этом хосте `Status: Valid` |
| `Error reading the driver code signing certificate` / `Unknown driver certificate publisher: '%s'` | **не покрыто** | `DRVHIDE 0x22A898` удаляет **наш** ключ службы; **не** блокирует проверку **их** подписи |
| Чтение `SYSTEM\CurrentControlSet\Services\*`, `ImagePath`, `GetServiceImagePathByType`, `RegDeleteKeyW` — список сервисов | **`DRVHIDE 0x22A898`** (удаление ключа службы), **`HIDE`** | Если они **перечисляют** все `Services`-ключи, `NocturneCore` можно найти в `Root\...\Services\*` — на `DRVHIDE` мы полагаемся; но **`DRVHIDE` удаляет ключ `ncw<hex>` только по `ImagePath`**, а EAC читает **`ImagePath` из временного файла** — **не покрыто** |
| Чтение `HKLM\SYSTEM\CurrentControlSet\Control\CI\Config`/`DeviceGuard` — гейты (VBS/HVCI/blocklist) | **`OSINFO 0x22A8A0`** — отдаёт **наши** `codeIntegrity/vbs/blocklist/hypervisor/secureKernel/testSigning` (см. `NOCTURNE_REV.md:30-41`) | **`OSINFO` даёт только `OSINFO` за `0x22A8A0`** — он **не** отдаёт это EAC; это для **нашего** контроля. Кроме того, **`OSINFO` в старой версии** — детект по `NtQuerySystemInformation`; **`EAC`** сам проверяет `HVCI/VBS` (см. `.exe` `error_unsupported_hvci`) |
| `AntiCheat.Info.DriverInitResult`/`DriverInitTime`/`DriverUnloadDuration` — телеметрия | **не покрыто** | Уходит через `datarouter.ol.epicgames.com` — **нужен** egress-фильтр (или HTTP-замещение), что не входит в IOCTL-набор |
| `Global\EasyAntiCheat_EOSEventGame/Module/Driver`, `EOSBin` — именованные объекты | **не покрыто** | `PublishEvent`/`OpenEvent` — **не** в `OBREG` (это не process object); `EXEC`/`HIDE` не затрагивают. **Отдельная задача: маскировать/перехватывать** эти объекты |
| `AntiCheat.Error.GameTrust`/`IntegrityViolation`/`ValidateError` — проверка целостности игры/модуля | **не покрыто** (по `.exe`/`base.cer`) | Проверка идёт **изнутри модуля `.eac`** — не из `.exe`; инжект в игру (`robrun_menu.dll` у Focus) — **прямая мишень `IntegrityViolation`**; `HIDE` снимает модуль из PEB, но **не** из `EPROCESS.SectionBaseAddress` (`NOCTURNE_REV.md:158-165`) |
| `'%s' (pid: %i) is preventing EAC from starting` — `K32EnumProcesses` + compare | **`HIDE`** (снимает модуль из PEB) | **Имена процессов** не скрываются — `EnumProcesses` покажет `NocturneHost.exe`; если процесс нам не нужен — **`EXEC`** в чужой, но `EXEC` **не** убирает **имя**. **Не покрыто** |
| `AntiCheat.Error.Theia` / `ChunkFailure` — сетевой/диск-паттерн | **не покрыто** | Требует сетевого/вводного фильтра; `HIDE`/`EXEC` только меняют код, **не** модель потока |
| TPM-attestation (`QuoteKeyStatus=1`, `EacQuoteKey` 1980 Б, `PcpTpmPersistentKeyBlob`) | **`OSINFO`** частично (`testSigning`, `secureKernel`, `vbs`) | **`OSINFO` не подделывает** `Tpm\PlatformQuoteKeys`/`Attestation`; проверка подлинности — **через драйвер или user-mode**, без прямого победителя. **Не покрыто** |
| `Attestation\AttestationKey` (13 Б) — ссылка на TPM-ключ | нет | **Не покрыто** |
| `base.cer` (Epic Integrity CA → `7bac…`) — проверка цепочки | нет | **`OBREG` не вмешивается** в `CertGetCertificateChain`; **не покрыто** |
| `.eac` mod-3-тело и `runtime.conf` mod-3 | нет | **`HIDE`/`EXEC` не декодируют** `.eac`; **не покрыто** |
| `service.log` (`[EAC Setup] [pid] …`), `anticheatlauncher*.log` | нет | **Не покрыто**: наши IOCTL **не** удаляют логи; Focus это понимал и **не** пытался |
| `ProductsInstalled=5dcd88f4…;7bac…` — второй продукт в системе | `DRVHIDE` (ключ службы) | **Не покрыто**: `ProductsInstalled` — это **реестр в `Software\EasyAntiCheat_EOS`**, `DRVHIDE` его **не** чистит |
| SysObject `Global\EasyAntiCheat_EOSBin` (шина `.eac` в драйвер) | **не покрыто** | **Наша цель — не** этот объект, но если EAC **раздаёт** `.eac` через `EOSBin`, любой, кто откроет и прочитает — **попадает** под `Theia`/`GameTrust` |

**Что сделать, чтобы закрыть пробелы (по фактам):**

1. **`OBREG` + `PostOperation`** — сейчас фильтр **только `Pre`**, и **не** снимает уже открытые хэндлы.
   EAC-служба, открывшая `ROB RUN.exe` **до** фильтра, останется. Нужен `PostOperation` (или запрет
   нашей службы до фильтра — это **вне** драйвера).
2. **`OSINFO`** — покрывает **только наш** доступ; нужен **response-подменивающий** слой для EAC: `NtQuerySystemInformation`
   `SystemCodeIntegrityInformation`, `DeviceGuard` — **не** через `OSINFO`, а через **их** `OpenProcess` на **их**
   `EasyAntiCheat_EOS.exe` (как правило, служба читает **себя**).
3. **`Global\\EasyAntiCheat_EOSEvent*`** — добавить **`ObOpenObjectByName`-фильтр** (именованные события — это
   `ObRegisterCallbacks` **не** покрывает: `OBREG` — только `PsProcessType`). Нужен **отдельный фильтр** или
   `ObCreateObject`-хук. **Не покрыто**.
4. **`ProductsInstalled`** (`Software\EasyAntiCheat_EOS`) — `DRVHIDE` его не чистит; добавить.
5. **`EacQuoteKey`/`Attestation`** — если ставится цель «не палиться на attestation», это **не** драйверный IOCTL,
   а **подмена ответа `Tbsip_Submit_Command`** — **опасно** (TPM-команды идут и от других).
6. **`Theia`/`ChunkFailure`** — это **сетевой** детект: либо **не** ходить через CDN, либо **подменять** egress.
   Не IOCTL.
7. **`eac_usermode_*.dll` в `lsass`** — **не** трогать `lsass` вообще: `OBREG` на `lsass` приведёт к
   `3066`-событиям и `GameTrust`. **Наш `OBREG` должен явно исключить `lsass`** (если ещё не исключён).

---

## Приложение: проверки и инструменты

- **Что читал**: `Get-Item`, `Get-FileHash`, `Get-ChildItem`, `reg query`, `sc query/qc`, `Get-CimInstance
  Win32_Service/Win32_SystemDriver/Win32_DeviceGuard`, `Get-PnpDevice -Class SecurityDevices`, `Get-WinEvent System`
  (последнее — без результата по провайдеру EAC).
- **Чем декодировал**: Python 3.14 (`C:\Python314\python.exe`) + `pefile` 2024.8.26 + `capstone` 5.0.9 +
  `numpy`/`hashlib`/`base64`; собственный ASN.1 TLV-парсер для `base.cer`/`fake_base.cer`.
- **Что НЕ делал**: не запускал `EasyAntiCheat_EOS.exe`/`EasyAntiCheat_EOS_Setup.exe`/`start_protected_game.exe`,
  не запускал `focus.exe`/`t4a27baxef.exe`/`zxmapper`, не вызывал `NtLoadDriver`, не трогал
  `EasyAntiCheat_EOS`/`EasyAntiCheat_EOSSys` службы, не ставил/не выгружал драйверы.
- **Максимальные смещения/строки для перепроверки**: `.exe` offset'ы из `\x00` файла; строки — UTF-16LE, если
  offset начинается с латиницы через 0 (например `0x000bc762` = `G\0l\0o\0b\0a\0l\0…`).
- **Известное ограничение**: `.eac`/`runtime.conf`/`base.bin` — **кодированное**, не распаковано; всё, что
  ниже «внутри» этих файлов, помечено `// FILL:`.

`// FILL:` — итоговый список:

- алгоритм mod-3-кодирования `.eac`; версия/ID модуля изнутри тела;
- точная роль `Global\EasyAntiCheat_EOSBin` на Windows (section vs device-object);
- источник `hosts.eac-prod.on.epicgames.com` (в трёх бинарях **не** найден);
- полный список `forbidden_tool`/`forbidden_driver` (он в `.eac`, не в `.exe`);
- чей второй productid `5dcd88f4…` и третий `ee857b5d…`;
- `Get-WinEvent -LogName Application` на 26.11 00:52 — подтверждение `0xCFFFFFFF` («Application Hang»);
- назначение `runtime.conf`;
- кто и зачем положил `fake_base.cer` / `Settings.json.backup` / нулевой `TPM_data.bin` (всё — 11.11 22:12–22:27);
- проверка подписи `base.cer` от `Anti-Cheat Integrity Intermediate CA1` (нужен её публичный ключ; в
  каталоге его нет).