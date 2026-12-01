# Сборка

## Что нужно

```
Windows 10/11 x64
Visual Studio 2026 (MSVC 14.51)            cl.exe, link.exe, dumpbin.exe
Windows SDK 10.0.26100                    заголовки и библиотеки
Windows Driver Kit 10.0.26100             km\x64\ntoskrnl.lib для драйвера
PowerShell 5.1+
```

Пути к MSVC и SDK прописаны в каждом скрипте. Если стоят другие версии —
поправьте `$msvcRoot`, `$sdkInc`, `$sdkLib` в начале файла; при отсутствии
MSVC 14.51 скрипт попробует найти старшую версию сам.

## Порядок

```
1  src\driver\build.ps1        → src\driver\NocturneCore.sys
2  пересобрать образ в заголовке (см. ниже)
3  src\loader\build-loader.ps1 → src\loader\bin\Umbral.exe и мапперы
4  src\overlay\build.ps1       → src\overlay\bin\Overlay.exe
5  src\tools\build.ps1         → src\tools\bin\il2cpdump.exe, il2cpscan.exe
```

## Образ драйвера внутри маппера

Мапперы носят драйвер в себе: `src\loader\UmbralResources.h` содержит два массива
байт — дверь (`kByovdImage`, iqvw64e) и полезную нагрузку (`kDriverImage`,
NocturneCore.sys). Если правите драйвер — заголовок надо перегенерировать, иначе
маппер увезёт старую копию. Формат заголовка простой:

```c
static const uint8_t  kDriverImage[N] = { 0x4D, 0x5A, ... };
static const uint32_t kDriverImage_size = N;
```

Сгенерировать можно любым скриптом, который печатает байты файла в массив.
Проверка, что образ внутри совпадает с файлом, — сравнение `kDriverImage` с
`NocturneCore.sys` побайтно.

## Требования на машине

```
администратор                        обязательно: NtLoadDriver, DACL устройства
VulnerableDriverBlocklistEnable=0    иначе дверь не загрузится
HVCI выключен                        иначе неподписанные исполняемые страницы
                                     в ядре не запустятся и маппинг не сработает
```

Проверка состояния:

```powershell
(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config').VulnerableDriverBlocklistEnable
(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity').Enabled
```

## Проверка сборки драйвера

`src\driver\verify.ps1` разбирает готовый `.sys`: проверяет число импортов, что
все они разрешаются в ntoskrnl, что нет paged-секций и что точка входа — ожидаемая.
Запускать после каждой сборки драйвера.

## Быстрая проверка после сборки

```
1  Umbral.exe от администратора
2  [T] — самотест: ожидается «8 checks, 0 failed»
3  [U] — снятие канала: «device dropped, name is free, code stays»
4  [Q] — выход
```

`[T]` проверяет ATTACH, READ, READ_DIRECT, чтение ntoskrnl, MODULE, BATCH_READ,
WRITE с обратным чтением и CALL с проверкой возврата — то есть весь канал, на
котором держится остальное.
