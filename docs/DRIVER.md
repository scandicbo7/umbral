# Интерфейс драйвера NocturneCore

Все запросы — `DeviceIoControl` на `\\.\NocturneCore<24 случайные буквы>`.
Полный путь пишется в `%TEMP%\umbral.device` при старте маппера.

DACL устройства: `D:P(A;;GA;;;SY)(A;;GA;;;BA)` — SYSTEM и Administrators, protected
от наследования.

## Коды

| код | IOCTL | вход | выход |
|---|---|---|---|
| 0x226804 | READ | `{u64 addr; u32 size; u32 0}` 16 Б | header 12 Б + данные |
| 0x226806 | READ_DIRECT | то же, METHOD_OUT_DIRECT | данные напрямую в буфер |
| 0x226807 | READ_MDL | то же, через MDL | данные |
| 0x226810 | WRITE | header 16 Б + данные | header 12 Б |
| 0x226811 | WRITE_DIRECT | то же | header 12 Б |
| 0x22A800 | ATTACH | `{u32 pid; u32 0}` 8 Б | — |
| 0x22A808 | DETACH | `{u32 pid; u32 0}` 8 Б | — |
| 0x22A810 | BATCH_BEGIN | — | — |
| 0x22A814 | BATCH_END | — | — |
| 0x22A822 | BATCH_READ | `{u32 count; u32 0}` + items | header + статусы + данные |
| 0x22A824 | READ_MULTI | `{u32 count; u32 0}` + items | data по абсолютным offset'ам |
| 0x22A830 | ALLOC | `{u64 size; u32 protect; u32 flags}` | `{u32 status; u32 nt; u64 addr}` |
| 0x22A834 | FREE | `{u64 addr; u32 size; u32 flags}` | `{u32 status; u32 nt; u64 0}` |
| 0x22A840 | MODULE | `{u32 pid; u32 nameHash; u32 0}` | `{u32 status; u32 size; u64 base}` |
| 0x22A850 | QUERY | `{u64 addr}` | `{u64 base; u64 size; u32 prot; u32 state; u32 type; u32 0}` |
| 0x22A860 | DIAG | — | 24 счётчика |
| 0x22A870 | CALL | 48 Б, см. ниже | `{u32 status; u32 nt; u64 result}` |
| 0x22A878 | APCCALL | — | — |
| 0x22A880 | OBREG | — | — |
| 0x22A888 | EXEC | — | — |
| 0x22A890 | HIDE | — | — |
| 0x22A898 | DRVHIDE | `{u32 sessionId; u32 0}` | `{4 × u32}` |
| 0x80002010 | UNLOAD | — | — |

## Структуры

```c
typedef struct { ULONG64 Address; ULONG Size; ULONG Reserved; } WH_READ_REQ;   /* 16 */
typedef struct { ULONG64 Address; ULONG Size; ULONG Reserved; } WH_WRITE_REQ;  /* 16 */
typedef struct { ULONG Status; ULONG Copied; ULONG Reserved; }  WH_HEADER;     /* 12 */

typedef struct {
    ULONG   Count;          /* 1..64 для BATCH, до 64 для MULTI */
    ULONG   Reserved;
} WH_BATCH_HDR;

typedef struct { ULONG64 Address; ULONG Size; ULONG Reserved; }  WH_BATCH_ITEM;
typedef struct { ULONG Status; ULONG Copied; }                   WH_BATCH_RES;
typedef struct { ULONG64 Address; ULONG Size; ULONG OutOffset; }  WH_MULTI_ITEM;

typedef struct { ULONG ProcessId; ULONG NameHash; ULONG Flags; } WH_MODULE_REQ;  /* 12 */
typedef struct { ULONG Status; ULONG Size; ULONG64 Base; }       WH_MODULE_OUT;   /* 16 */

typedef struct {
    ULONG   ProcessId;      /* 0 = процесс, к которому сделан ATTACH */
    ULONG   Flags;          /* бит0 WAIT, бит1 NEW_THREAD */
    ULONG64 FunctionAddress;/* адрес внутри целевого процесса */
    ULONG64 Arg1, Arg2, Arg3;
    ULONG   WaitMs;
    ULONG   Reserved;       /* 0 */
} WH_CALL_REQ;              /* 48 */

typedef struct { ULONG Status; ULONG NtStatus; ULONG64 Result; } WH_CALL_OUT;    /* 16 */
```

`MODULE.NameHash` — FNV-1a по `BaseDllName` модуля, ASCII в нижнем регистре,
расширение сохраняется (`GameAssembly.dll`). `0` означает главный образ процесса.

## Статусы

```
0 WH_ST_OK
1 WH_ST_PARTIAL        часть скопирована, хвост недоступен
2 WH_ST_BAD_ADDRESS    0 / адрес ядра там, где ждали user / переполнение
3 WH_ST_NO_PROCESS     нет ATTACH для этого хендла
4 WH_ST_TOO_BIG        size 0, больше лимита, короткий выходной буфер
5 WH_ST_NOT_FOUND      MODULE: имя/база не найдены в PEB списке
6 WH_ST_FAILED         вызов ядра отклонён (причина в NtStatus)
7 WH_ST_INVALID_ARGUMENT
8 WH_ST_TIMEOUT        CALL: поток не завершился за WaitMs
9 WH_ST_PENDING        CALL: поток запущен, без ожидания
```

## Ограничения, которые стоит знать

```
READ (legacy)      до 1 МБ за вызов, METHOD_BUFFERED
READ_DIRECT        быстрее, без промежуточной копии
BATCH_READ         64 элемента, суммарно до 1 МБ
CALL               функция исполняется на потоке, созданном драйвером.
                   Для чистых функций это работает; IL2CPP такой поток
                   не принимает (нет ThreadContext) и роняет процесс.
UNLOAD             символическая ссылка удаляется синхронно внутри IOCTL,
                   объект устройства — на work item следом
```
