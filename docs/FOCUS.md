# Focus — как устроен публичный чит для ROB RUN

Разбор сделан по их же файлам, без догадок. Ниже — что нашли, чем это отличается
от нашего подхода и почему их сборка получала бан примерно за две секунды.

## Что лежит у пользователя

```
%LOCALAPPDATA%\GovnoLeaks\cheats\focus-new\vault.glc   41 986 476 Б
%LOCALAPPDATA%\GovnoLeaks\cheats\focus\vault.glc      743 835 316 Б
%APPDATA%\Focus\                                      конфиги: focus5.autosave, aim\
%TEMP%\focus_offline\                                 рабочая копия при запуске
%TEMP%\focus_robrun.log + .log.prev (37 МБ)            их собственный лог
```

Контейнер `vault.glc` — это `GLC2` плюс **DPAPI-блоб**: файл зашифрован на учётную
запись Windows, а не на пароль, поэтому распаковывается тем же пользователем за
один вызов `CryptUnprotectData` (скрипт — `src/tools/unvault.rs`).

## Состав сборки

```
t4a27baxef.exe        373 760   маппер
k2hsdys7su.bin         40 960   их драйвер (PE32+ x64, 6 секций)
t4sd2un8ww.bin         14 648   второй блоб
focus.exe               8 704   .NET-хост
robrun.core.dll     4 503 040   ядро: чтение игры + оверлей (D3D11)
robrun.menu.dll     1 518 080   меню
start.bat               7 468   вся цепочка запуска
assets\                 ~13 МБ  иконки, скины, карты, Inter, lucide, fa-solid
```

Копии ядра — `core_robrun.dll`, `core_8134_72294906.dll`, `robrun.core.dll` —
**один и тот же файл** (sha 300d254d1ebbb70c). Копии для маскировки.

## Как они поднимают свой код в ядро

Это самая интересная часть. По строкам маппера:

```
1  RTCore64.sys            уязвимый подписанный драйвер MSI Afterburner.
                           Даёт примитив: произвольные чтение/запись физической
                           и виртуальной памяти ядра.
   [+] RTCore64 physical read/write ready (4-level paging)
   [+] RTCore64 physical DTB validated

2  null.sys                легитимный драйвер Microsoft, грузится через
                           NtLoadDriver и используется как ХОСТ.
   [*] Null.sys pages present (0x0-0x7000)
   [*] Null.sys page +0x%X not present (PTE bit 0 = 0)

3  PTE STOMP               переписывают таблицы страниц null.sys и подкладывают
                           туда свой образ: страницы подписанного модуля теперь
                           содержат чужой код.

4  подмена DRIVER_OBJECT   DriverStart и FastIoDispatch указывают на их код.
   [!] DRIVER_OBJECT.DriverStart 0x%llX != Null.sys 0x%llX

5  чистка следов           MmUnloadedDrivers, PiDDB (подделка записей),
                           хеши в ci.dll
```

Дальше клиент открывает `\\.\NUL` и шлёт IOCTL — обрабатывает их **их** драйвер,
лежащий в страницах `null.sys`.

Ключевой момент: уязвимый драйвер используется не для чтения игры, а **как
примитив загрузки**. Чтение и запись идут через их собственный код внутри
чужого подписанного модуля.

## Как устроен их оверлей

Снято из импортов:

```
robrun.core.dll   CreateWindowExW · SetWindowPos · GetClientRect · ClientToScreen
                  D3D11CreateDevice · UpdateLayeredWindowIndirect
                  DwmGetCompositionTimingInfo
robrun.menu.dll   CreateWindowExW · SetWindowPos · UpdateLayeredWindow
                  D3D11CreateDevice · DwmSetWindowAttribute
```

То есть отдельное **слоистое окно** над клиентской областью игры, без инжекта и
без хуков. Рендер в D3D11, презент — `UpdateLayeredWindowIndirect`: D3D11-текстура
копируется в DIB, DIB отдаётся оконному менеджеру с попиксельной альфой.

Позиционирование: `GetClientRect` + `ClientToScreen` + `SetWindowPos`. Поиск окна
игры — по классу `UnityWndClass`:

```
[overlay] no window of class UnityWndClass: the game's window of class '%s' is used
[overlay] made over the game's picture: %dx%d at (%d,%d)
EXCLUSIVE full screen - the overlay's picture may not show over it:
           set the game to borderless (windowed full screen)
```

## Что они читают из игры

Их лог (37 МБ за рабочую сессию) показывает подход: `GameAssembly.dll` →
`global-metadata.dat` → поиск классов и статических полей → объекты в куче.

```
[boot] pid=19288 GameAssembly=0x7FF9A8E40000 images=216 classes=189
       pointers counted from 0x4BD01312D0 (47 ms)
13434 candidate heap pointers in GameAssembly data
12018 candidates readable, 189 classes
[class] world=… chr=… camModel=… brain=…
[people] id=11929 hp=70~/100 name=… role=settler …
[weapon] no recoil 0, no spread 1 (46 values held)
```

То есть: перечисление образов, скан кучи по указателям на данные `GameAssembly`,
привязка классов, затем чтение сущностей — игроки, роли, HP, оружие, транспорт,
лут, инвентарь. Плюс запись (no recoil / no spread) через тот же канал.

## Почему их банило за две секунды

Три независимые сигнатуры в одном запуске:

```
1  чужой код в страницах подписанного null.sys
   → хеш .text модуля не совпадает с образом на диске
2  загруженный RTCore64
   → он в списке уязвимых драйверов Microsoft и в списке EAC
3  DriverStart, не совпадающий с образом
   → объект драйвера указывает в пул, файла за ним нет
```

Достаточно любой одной. Плюс запись в защищённый процесс игры внешним кодом —
отдельный признак.

Их схема громче, чем кажется по названию: она не «прячется в подписанном
модуле», а **выдаёт себя за него**, и проверка целостности этого модуля ловит
подмену сразу.

## Чем наш подход отличается

| | Focus | UMBRAL |
|---|---|---|
| чужие подписанные модули | портит `null.sys` (PTE stomp + подмена диспетчера) | **не трогает** |
| уязвимый драйвер | `RTCore64` + `iqvw64e` | `iqvw64e` |
| образ в ядре | внутри страниц `null.sys` | свой пул, заголовки затёрты |
| следы загрузки | подделка `PiDDB`, чистка хешей `ci.dll`, `MmUnloadedDrivers` | имя не подделываем, запись цела |
| канал во время игры | `\\.\NUL` живёт всю сессию | своё устройство, снимается до старта игры |
| оверлей | D3D11 + `UpdateLayeredWindowIndirect` | то же окно, растр на CPU |
| итог | бан ≈ 2 секунды | работало под EAC, пока мы сами не уронили игру |

Наш вариант чище по подходу: мы не подменяем чужой подписанный код. Но это не
делает нас невидимыми — образ в пуле без файла на диске остаётся структурным
признаком, и он не лечится подписью.

## Что это дало нам

1. Поняли, что классические BYOVD-схемы (RTCore64, null.sys stomp) мертвы: EAC
   ловит их по хешу и по списку уязвимых драйверов.
2. Поняли архитектуру оверлея и повторили её: слоистое окно, презент через
   `UpdateLayeredWindow`, следование за клиентской областью игры.
3. Поняли, что читать игру можно и без инжекта: их ядро тоже работает внешне,
   через драйвер, и не вставляет DLL в процесс игры.

Полный технический разбор, включая строки и хеши, — `docs/FOCUS_ANALYSIS.md`.
